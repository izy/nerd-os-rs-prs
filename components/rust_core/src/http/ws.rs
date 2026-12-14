//! The log over the web socket (port of `main/http_server/http_websocket.cpp`):
//! after the handshake on `/api/ws` every log line also goes to that socket
//! (one client at a time, the newest). A task takes the lines from a queue
//! of 128 (full: dropped) and has the httpd task send them (see
//! [`send_work`]). The `vprintf` hook that formats the lines is C
//! (`ws_log.c`: Rust cannot take a `va_list`).

use crate::idf::idf_const;
use core::ffi::{c_char, c_int, c_void, CStr};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Mutex, OnceLock};

use crate::idf::httpd::{self, Request};
use crate::idf::{EspErr, ESP_OK};
use crate::log::log;

const TAG: &CStr = c"http_websocket";
/// `MESSAGE_QUEUE_SIZE`
const QUEUE_SIZE: usize = 128;
/// Lines waiting for the httpd task at most (more: dropped).
const OUTBOX_LINES: usize = 32;
/// A send queued this long ago and not run yet is queued again (the work
/// item's control message can be lost; a second run finds nothing to do).
/// Also the wait after a failed queueing (its warning is a log line too).
const REQUEUE_US: i64 = 5_000_000;
/// Work items of ours at most in the httpd task's control socket, which
/// holds 6 (`CONFIG_LWIP_UDP_RECVMBOX_SIZE`): a handler that runs long (an
/// OTA upload) must not fill it, or other work, such as closing a session,
/// is lost. Two lost in a row stop the forwarding until the next handshake.
const MAX_QUEUED: usize = 2;
/// How long the log task waits for a line before it queues a send for the
/// lines that wait (their work item lost, or its queueing failed).
const IDLE_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
idf_const!(WS_TEXT: u32 = httpd_ws_type_t_HTTPD_WS_TYPE_TEXT, 1);
idf_const!(WS_CLOSE: u32 = httpd_ws_type_t_HTTPD_WS_TYPE_CLOSE, 8);
idf_const!(WS_CLIENT_WEBSOCKET: u32 = httpd_ws_client_info_t_HTTPD_WS_CLIENT_WEBSOCKET, 2);

#[cfg(target_os = "espidf")]
pub use crate::idf::raw::httpd_ws_frame_t as WsFrame;
#[cfg(not(target_os = "espidf"))]
/// `httpd_ws_frame_t` (host model)
#[repr(C)]
pub struct WsFrame {
    pub final_: bool,
    pub fragmented: bool,
    pub type_: u32,
    pub payload: *mut u8,
    pub len: usize,
}

#[cfg(target_os = "espidf")]
mod sys {
    pub use crate::idf::raw::{
        httpd_queue_work, httpd_ws_get_fd_info, httpd_ws_recv_frame, httpd_ws_send_frame_async,
    };
    extern "C" {
        pub fn ws_log_install();
        pub fn ws_log_uninstall();
    }
}

#[cfg(not(target_os = "espidf"))]
mod sys {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    thread_local! {
        /// what httpd_ws_get_fd_info() answers
        pub static FD_INFO: Cell<u32> = const { Cell::new(0) };
        /// the frames sent: (fd, payload)
        pub static SENT: RefCell<Vec<(c_int, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
        /// the control socket: the arguments of the work items in it, in
        /// order (run or lost by the test, as with the httpd task)
        pub static CTRL: RefCell<VecDeque<usize>> = const { RefCell::new(VecDeque::new()) };
        /// httpd_queue_work() calls
        pub static TRIED: Cell<usize> = const { Cell::new(0) };
        /// httpd_queue_work() fails
        pub static QUEUE_FAILS: Cell<bool> = const { Cell::new(false) };
        /// runs as a failing httpd_queue_work() is called (the httpd task
        /// meanwhile)
        pub static ON_FAIL: Cell<Option<fn()>> = const { Cell::new(None) };
    }

    pub unsafe fn httpd_ws_recv_frame(_: *mut httpd::Req, _: *mut WsFrame, _: usize) -> EspErr {
        crate::idf::ESP_FAIL
    }
    pub unsafe fn httpd_ws_send_frame_async(
        _: httpd::Handle,
        fd: c_int,
        f: *mut WsFrame,
    ) -> EspErr {
        let f = &*f;
        let payload = core::slice::from_raw_parts(f.payload, f.len).to_vec();
        SENT.with(|s| s.borrow_mut().push((fd, payload)));
        ESP_OK
    }
    pub unsafe fn httpd_ws_get_fd_info(_: httpd::Handle, _: c_int) -> u32 {
        FD_INFO.get()
    }
    pub unsafe fn httpd_queue_work(
        _: httpd::Handle,
        _: Option<unsafe extern "C" fn(*mut c_void)>,
        arg: *mut c_void,
    ) -> EspErr {
        TRIED.set(TRIED.get() + 1);
        if QUEUE_FAILS.get() {
            if let Some(f) = ON_FAIL.get() {
                f();
            }
            return crate::idf::ESP_FAIL;
        }
        CTRL.with(|c| c.borrow_mut().push_back(arg as usize));
        ESP_OK
    }
    pub unsafe fn ws_log_install() {}
    pub unsafe fn ws_log_uninstall() {}
}

/// The log socket, -1: none (written by the httpd task, read by the log
/// task).
static FD: AtomicI32 = AtomicI32::new(-1);

/// A log line (with its newline).
struct Line(Vec<u8>);

static TX: OnceLock<SyncSender<Line>> = OnceLock::new();

/// The lines for the httpd task to send, and the work items for them: each
/// carries its number, and the control socket keeps their order, so one
/// queued before the newest that ran has run or was lost.
struct Outbox {
    lines: Vec<Vec<u8>>,
    /// when the newest work item was queued (None: it ran)
    queued_us: Option<i64>,
    /// the number of the newest work item queued
    queued: usize,
    /// the number of the newest work item that ran
    ran: usize,
}

impl Outbox {
    /// Work items queued and not run (or lost) yet.
    fn waiting(&self) -> usize {
        self.queued.wrapping_sub(self.ran)
    }

    /// Work item `n` runs.
    fn run(&mut self, n: usize) {
        // newer than the newest that ran (an older one: run after a
        // handshake, which counts it as lost)
        if self.queued.wrapping_sub(n) < self.waiting() {
            self.ran = n;
        }
        if self.ran == self.queued {
            self.queued_us = None;
        }
    }

    /// A new log client: the work items not run by now count as lost (if
    /// they were not, they run soon, and the count is right again once a
    /// newer one runs).
    fn reset(&mut self) {
        self.ran = self.queued;
        self.queued_us = None;
    }
}

static OUTBOX: Mutex<Outbox> = Mutex::new(Outbox {
    lines: Vec::new(),
    queued_us: None,
    queued: 0,
    ran: 0,
});

fn outbox() -> std::sync::MutexGuard<'static, Outbox> {
    OUTBOX.lock().unwrap_or_else(|e| e.into_inner())
}

/// Stops the forwarding if `fd` is (still) the log socket: a stale reset
/// must not stop the forwarding to a newer one.
fn reset_fd(fd: c_int) {
    if fd >= 0
        && FD
            .compare_exchange(fd, -1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        // the normal log output again
        // SAFETY: restores the previous C vprintf hook; no arguments
        unsafe { sys::ws_log_uninstall() };
    }
}

/// The httpd close callback.
pub fn on_close(fd: c_int) {
    if fd == FD.load(Ordering::Acquire) {
        log!(Info, TAG, "resetting websocket {fd}");
    }
    reset_fd(fd);
}

/// The `/api/ws` handler: the handshake starts the forwarding, a CLOSE
/// frame stops it.
pub fn handler(req: &mut Request) -> EspErr {
    if req.method() as httpd::Method == httpd::method::GET {
        log!(Info, TAG, "Handshake done, the new connection was opened");
        // SAFETY: installs the C vprintf hook
        unsafe { sys::ws_log_install() };
        FD.store(req.sockfd(), Ordering::Release);
        outbox().reset();
        return ESP_OK;
    }
    // the header only (opcode, length)
    // SAFETY: an all-zero frame is valid (no payload)
    let mut pkt: WsFrame = unsafe { core::mem::zeroed() };
    // SAFETY: the live request; max_len 0: no payload is written
    let ret = unsafe { sys::httpd_ws_recv_frame(req.raw(), &mut pkt, 0) };
    if ret != ESP_OK {
        return ret;
    }
    if pkt.type_ == WS_CLOSE {
        log!(Info, TAG, "WebSocket closed, disabling log forwarding");
        reset_fd(req.sockfd());
    }
    ESP_OK
}

/// Sends the waiting lines to the log socket, one frame each. Runs on the
/// httpd task (`httpd_queue_work`), which opens and closes the sessions:
/// sent from another task, the session could close and its socket number
/// go to a new connection between the check and the send (the frame would
/// go to that connection, or `httpd_ws_send_frame_async` would call the
/// send function of a session being set up).
unsafe extern "C" fn send_work(n: *mut c_void) {
    let lines = {
        let mut o = outbox();
        o.run(n as usize);
        core::mem::take(&mut o.lines)
    };
    let fd = FD.load(Ordering::Acquire);
    let server = crate::http::server::HTTP_SERVER.load(Ordering::Acquire);
    if lines.is_empty() || server.is_null() || fd < 0 {
        return;
    }
    // SAFETY: the running server's handle, on its own task
    if unsafe { sys::httpd_ws_get_fd_info(server, fd) } != WS_CLIENT_WEBSOCKET {
        reset_fd(fd);
        return;
    }
    for mut line in lines {
        // SAFETY: an all-zero frame is valid (no payload)
        let mut pkt: WsFrame = unsafe { core::mem::zeroed() };
        pkt.payload = line.as_mut_ptr();
        pkt.len = line.len();
        pkt.type_ = WS_TEXT;
        // SAFETY: as above; `pkt` points to `line`, which outlives the
        // (synchronous) send
        if unsafe { sys::httpd_ws_send_frame_async(server, fd, &mut pkt) } != ESP_OK {
            // dead: the rest is dropped
            reset_fd(fd);
            return;
        }
    }
}

/// A line (None: none) for the log socket: into the outbox, with a work
/// item for the httpd task unless one is queued already. Runs on the log
/// task only.
fn forward(line: Option<Vec<u8>>) {
    let server = crate::http::server::HTTP_SERVER.load(Ordering::Acquire);
    if server.is_null() {
        return;
    }
    let now = crate::util::cutil::now_us();
    let n = {
        let mut o = outbox();
        if let Some(line) = line {
            if o.lines.len() < OUTBOX_LINES {
                o.lines.push(line);
            }
        }
        let due = !o.lines.is_empty()
            && o.waiting() < MAX_QUEUED
            && o.queued_us.map_or(true, |t| now - t >= REQUEUE_US);
        if !due {
            return;
        }
        o.queued_us = Some(now);
        o.queued = o.queued.wrapping_add(1);
        o.queued
    };
    // SAFETY: the running server's handle; send_work takes the item's
    // number, not a pointer
    let err = unsafe { sys::httpd_queue_work(server, Some(send_work), n as *mut c_void) };
    if err != ESP_OK {
        // not queued (no other was since: only this task queues): again
        // after REQUEUE_US, not with the next line (the failure logs a
        // warning, a line itself). A handshake meanwhile counted it as
        // queued and lost: then none waits.
        let mut o = outbox();
        let before = n.wrapping_sub(1);
        if o.ran == n {
            o.ran = before;
        }
        o.queued = before;
        o.queued_us = Some(now);
    }
}

/// Takes the next line, or waits `wait` for one; false: the queue is gone.
fn pump(rx: &Receiver<Line>, wait: std::time::Duration) -> bool {
    let line = match rx.recv_timeout(wait) {
        Ok(Line(line)) => Some(line),
        // the lines that wait (their work item lost, or its queueing
        // failed) are not left for the next line
        Err(RecvTimeoutError::Timeout) => None,
        Err(RecvTimeoutError::Disconnected) => return false,
    };
    if FD.load(Ordering::Acquire) < 0 {
        // no socket: dropped
        if line.is_some() {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        return true;
    }
    forward(line);
    true
}

unsafe extern "C" fn task(_: *mut c_void) {
    let Some(rx) = task_rx().lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return;
    };
    while pump(&rx, IDLE_WAIT) {}
}

/// The queue and the sending task.
pub fn start() {
    let (tx, rx) = sync_channel(QUEUE_SIZE);
    let _ = TX.set(tx);
    // the task takes the receiver
    *task_rx().lock().unwrap_or_else(|e| e.into_inner()) = Some(rx);
    crate::idf::task::spawn_psram(task, c"websocket_log_handler", 4096, 0, 2);
}

/// The receiver until the task takes it.
fn task_rx() -> &'static Mutex<Option<Receiver<Line>>> {
    static RX: Mutex<Option<Receiver<Line>>> = Mutex::new(None);
    &RX
}

pub(crate) mod api {
    use super::*;

    /// A formatted log line for the socket (copied; the caller keeps its
    /// buffer); false if the queue is full or not there. Must not log.
    ///
    /// # Safety
    /// `line` holds `len` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn ws_log_enqueue(line: *const c_char, len: usize) -> bool {
        let Some(tx) = TX.get() else {
            return false;
        };
        // SAFETY: `len` bytes (caller contract), copied at once
        let bytes = unsafe { core::slice::from_raw_parts(line as *const u8, len) };
        tx.try_send(Line(bytes.to_vec())).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::MutexGuard;
    use std::time::Duration;

    /// The tests share the outbox and the socket.
    static SERIAL: Mutex<()> = Mutex::new(());

    /// A log client on socket 7, nothing waiting.
    fn setup() -> MutexGuard<'static, ()> {
        let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let server = core::ptr::NonNull::dangling().as_ptr();
        crate::http::server::HTTP_SERVER.store(server, Ordering::Release);
        FD.store(7, Ordering::Release);
        sys::FD_INFO.set(WS_CLIENT_WEBSOCKET);
        sys::SENT.with(|s| s.borrow_mut().clear());
        sys::CTRL.with(|c| c.borrow_mut().clear());
        sys::TRIED.set(0);
        sys::QUEUE_FAILS.set(false);
        sys::ON_FAIL.set(None);
        let mut o = outbox();
        o.lines.clear();
        o.reset();
        serial
    }

    fn done() {
        FD.store(-1, Ordering::Release);
        crate::http::server::HTTP_SERVER.store(core::ptr::null_mut(), Ordering::Release);
    }

    /// The frames sent so far.
    fn sent() -> Vec<(c_int, Vec<u8>)> {
        sys::SENT.with(|s| std::mem::take(&mut *s.borrow_mut()))
    }

    /// The work items in the control socket.
    fn waiting() -> usize {
        sys::CTRL.with(|c| c.borrow().len())
    }

    /// The httpd task runs the oldest work item.
    fn run_work() {
        let n = sys::CTRL.with(|c| c.borrow_mut().pop_front());
        // SAFETY: send_work takes the item's number
        unsafe { send_work(n.expect("a work item") as *mut c_void) };
    }

    /// The oldest work item is lost (the control socket was full).
    fn lose_work() {
        let n = sys::CTRL.with(|c| c.borrow_mut().pop_front());
        assert!(n.is_some());
    }

    /// The newest work item was queued REQUEUE_US ago.
    fn long_ago() {
        outbox().queued_us = Some(crate::util::cutil::now_us() - REQUEUE_US);
    }

    fn line(s: &[u8]) {
        forward(Some(s.to_vec()));
    }

    #[test]
    fn the_log_lines_are_sent_on_the_httpd_task() {
        const HTTP: u32 = 1;
        let _serial = setup();

        // the log task sends nothing: one work item for both lines
        line(b"a\n");
        line(b"b\n");
        assert_eq!(waiting(), 1);
        assert!(sent().is_empty());
        run_work();
        assert_eq!(sent(), [(7, b"a\n".to_vec()), (7, b"b\n".to_vec())]);

        // closed before the work ran (the close callback resets FD)
        line(b"c\n");
        on_close(7);
        run_work();
        assert!(sent().is_empty());

        // a work item not run for a while is queued again; a second run
        // finds nothing to send
        FD.store(7, Ordering::Release);
        line(b"d\n");
        line(b"e\n");
        assert_eq!(waiting(), 1);
        long_ago();
        line(b"f\n");
        assert_eq!(waiting(), 2);
        run_work();
        run_work();
        assert_eq!(sent().len(), 3);

        // the socket number now a plain HTTP connection's: nothing sent
        sys::FD_INFO.set(HTTP);
        line(b"g\n");
        run_work();
        assert!(sent().is_empty());
        assert_eq!(FD.load(Ordering::Acquire), -1);

        // a busy httpd task: the outbox keeps 32 lines
        FD.store(7, Ordering::Release);
        sys::FD_INFO.set(WS_CLIENT_WEBSOCKET);
        for _ in 0..40 {
            line(b"x\n");
        }
        run_work();
        assert_eq!(sent().len(), OUTBOX_LINES);
        done();
    }

    #[test]
    fn at_most_two_work_items_wait() {
        let _serial = setup();

        // the httpd task held up (an OTA upload): two at most
        for _ in 0..3 {
            line(b"y\n");
            long_ago();
        }
        assert_eq!(waiting(), 2);

        // it runs the first: the second still waits, one more at most
        run_work();
        assert_eq!(sent().len(), 3);
        for _ in 0..3 {
            line(b"y\n");
            long_ago();
        }
        assert_eq!(waiting(), 2);
        run_work();
        run_work();
        assert_eq!(sent().len(), 3);

        // none waits: the next line queues one at once
        line(b"y\n");
        assert_eq!(waiting(), 1);
        run_work();
        assert_eq!(sent().len(), 1);
        done();
    }

    #[test]
    fn a_lost_work_item_is_queued_again() {
        let _serial = setup();

        // lost: queued again after REQUEUE_US; the newer one runs, and the
        // lost one no longer counts
        line(b"a\n");
        lose_work();
        line(b"b\n");
        assert_eq!(waiting(), 0);
        long_ago();
        line(b"c\n");
        assert_eq!(waiting(), 1);
        run_work();
        assert_eq!(sent().len(), 3);
        line(b"d\n");
        assert_eq!(waiting(), 1);
        run_work();
        assert_eq!(sent().len(), 1);

        // two lost in a row: none queued until the next handshake
        line(b"e\n");
        lose_work();
        long_ago();
        line(b"f\n");
        lose_work();
        long_ago();
        line(b"g\n");
        assert_eq!(waiting(), 0);
        outbox().reset();
        line(b"h\n");
        assert_eq!(waiting(), 1);
        run_work();
        assert_eq!(sent().len(), 4);

        // one counted as lost at a handshake runs after all: the count is
        // right again once the newer one runs
        line(b"i\n");
        outbox().reset();
        line(b"j\n");
        assert_eq!(waiting(), 2);
        run_work();
        assert_eq!(sent().len(), 2);
        line(b"k\n");
        assert_eq!(waiting(), 1);
        run_work();
        assert_eq!(sent().len(), 1);
        line(b"l\n");
        assert_eq!(waiting(), 1);
        run_work();
        done();
    }

    #[test]
    fn waiting_lines_are_not_left_for_the_next_line() {
        let _serial = setup();
        let (tx, rx) = sync_channel(4);

        // queueing fails: tried again after REQUEUE_US, not with the next
        // line (the failure's warning is one)
        sys::QUEUE_FAILS.set(true);
        tx.send(Line(b"a\n".to_vec())).unwrap();
        assert!(pump(&rx, IDLE_WAIT));
        tx.send(Line(b"b\n".to_vec())).unwrap();
        assert!(pump(&rx, IDLE_WAIT));
        assert_eq!(sys::TRIED.get(), 1);
        assert_eq!(outbox().waiting(), 0);
        sys::QUEUE_FAILS.set(false);

        // no more lines: queued once REQUEUE_US is over
        assert!(pump(&rx, Duration::ZERO));
        assert_eq!(waiting(), 0);
        long_ago();
        assert!(pump(&rx, Duration::ZERO));
        assert_eq!(waiting(), 1);
        run_work();
        assert_eq!(sent().len(), 2);

        // none waits: none queued
        assert!(pump(&rx, Duration::ZERO));
        assert_eq!(waiting(), 0);
        drop(tx);
        assert!(!pump(&rx, Duration::ZERO));
        done();
    }

    #[test]
    fn a_handshake_while_queueing_fails_does_not_stop_the_lines() {
        let _serial = setup();

        // the handshake runs on the httpd task between the count and the
        // failed queueing
        sys::QUEUE_FAILS.set(true);
        sys::ON_FAIL.set(Some(|| outbox().reset()));
        line(b"a\n");
        assert_eq!(sys::TRIED.get(), 1);
        assert_eq!(outbox().waiting(), 0);
        sys::QUEUE_FAILS.set(false);
        sys::ON_FAIL.set(None);

        // queued again after REQUEUE_US
        line(b"b\n");
        assert_eq!(waiting(), 0);
        long_ago();
        line(b"c\n");
        assert_eq!(waiting(), 1);
        run_work();
        assert_eq!(sent().len(), 3);
        done();
    }
}
