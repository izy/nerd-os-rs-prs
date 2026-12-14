//! The Stratum v1 connection loop (port of `StratumTaskV1::protocolLoop()`
//! and the send/receive loops of `StratumApi`): setup requests, receiving
//! lines, handing them to the manager. The socket is reached through [`Io`];
//! the task's flags and the manager through [`Hooks`].
//!
//! Behaviour notes:
//! * a stop or reconnect request is noticed on every receive timeout, not
//!   only when the pool sends a line,
//! * a send gives up after [`MAX_SEND_STALLS`] attempts without progress,
//!   a share submit after one ([`submit`]).

use super::lines::LineBuffer;
use super::session::Session;
use crate::log::log;

const TAG: &core::ffi::CStr = c"stratum_api";

/// Consecutive sends without progress (each a transport timeout of 30 s on
/// the device) before a send fails.
pub const MAX_SEND_STALLS: u32 = 3;
/// The same for a share submit: it runs on the ASIC result task, which must
/// not wait for a pool that stopped reading.
pub const SUBMIT_STALLS: u32 = 1;
/// Pause between retries, as in the C++ code.
const RETRY_DELAY_MS: u32 = 10;
/// A pool that sends no line for this long is dropped, as a receive error:
/// it may keep the connection (and answer TCP keepalives) without sending
/// anything. Pools send a `mining.notify` every 30-60 s; one that sends only
/// per block costs at most a reconnect after a long block.
pub const IDLE_LIMIT_MS: u64 = 10 * 60 * 1000;
/// EAGAIN (= EWOULDBLOCK) on newlib and Linux
const EAGAIN: i32 = 11;

/// Result of one transport call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    Bytes(usize),
    /// recv: the peer closed the connection; send: no progress
    Zero,
    /// a negative errno
    Error(i32),
}

impl Transfer {
    pub fn from_raw(r: i32) -> Self {
        match r {
            r if r > 0 => Transfer::Bytes(r as usize),
            0 => Transfer::Zero,
            r => Transfer::Error(-r),
        }
    }
    fn retryable(self) -> bool {
        matches!(self, Transfer::Zero | Transfer::Error(EAGAIN))
    }
}

/// The socket.
pub trait Io {
    fn send(&mut self, data: &[u8]) -> Transfer;
    fn recv(&mut self, buf: &mut [u8]) -> Transfer;
    fn is_connected(&mut self) -> bool;
    fn delay_ms(&mut self, ms: u32);
    /// A monotonic clock for the idle limit.
    fn now_ms(&mut self) -> u64 {
        crate::util::cutil::now_us().max(0) as u64 / 1000
    }
}

/// The task and the manager.
pub trait Hooks {
    /// stop flag or power shutdown
    fn stop_requested(&mut self) -> bool;
    fn reconnect_requested(&mut self) -> bool;
    /// for the log message when the socket drops
    fn keepalive_enabled(&mut self) -> bool;
    /// the first valid line arrived: the connection works
    fn connected(&mut self);
    fn dispatch(&mut self, line: &[u8]);
    /// the manager found the connection unusable (bad subscribe response)
    fn setup_failed(&mut self) -> bool;
}

/// The request as logged: the password of `mining.authorize` as `***`
/// (the log can be read over the web socket without OTP).
fn loggable(data: &[u8]) -> Vec<u8> {
    let shown = data.strip_suffix(b"\n").unwrap_or(data);
    let Ok(doc) = crate::util::ajson::deserialize(shown) else {
        return shown.to_vec();
    };
    if doc.get("method").as_cstr() != Some(b"mining.authorize") {
        return shown.to_vec();
    }
    let id = doc.get("id").as_int().unwrap_or(0);
    let user = doc.get("params").at(0).as_cstr().unwrap_or_default();
    let masked = super::request::authorize(id, user, b"***");
    masked.strip_suffix(b"\n").unwrap_or(&masked).to_vec()
}

/// Sends all of `data`; false on an error or after `max_stalls` consecutive
/// sends without progress.
pub fn send_all(io: &mut impl Io, data: &[u8], max_stalls: u32) -> bool {
    log!(
        Info,
        TAG,
        "tx: {}",
        String::from_utf8_lossy(&loggable(data))
    );
    if !io.is_connected() {
        log!(Info, TAG, "Socket not connected. Cannot send message.");
        return false;
    }
    let mut rest = data;
    let mut stalls = 0;
    while !rest.is_empty() {
        match io.send(rest) {
            Transfer::Bytes(n) => {
                rest = &rest[n.min(rest.len())..];
                stalls = 0;
            }
            t if t.retryable() => {
                stalls += 1;
                if stalls >= max_stalls {
                    log!(
                        Error,
                        TAG,
                        "Socket not writable for {stalls} attempts, giving up"
                    );
                    return false;
                }
                io.delay_ms(RETRY_DELAY_MS);
            }
            Transfer::Error(e) => {
                log!(Error, TAG, "Error writing to socket: errno {e}");
                return false;
            }
            _ => unreachable!(),
        }
    }
    true
}

/// Why receiving a line ended without one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecvEnd {
    /// error, peer closed, socket gone or buffer full (buffer cleared)
    Failed,
    /// `interrupted()` returned true during a receive timeout
    Interrupted,
    /// nothing arrived before the deadline
    Idle,
}

/// The next line, reading from the socket as needed (port of
/// `StratumApi::receiveJsonRpcLine`). `interrupted` is asked on every
/// receive timeout, and the line must arrive before `deadline_ms`
/// ([`Io::now_ms`]).
pub fn receive_line(
    io: &mut impl Io,
    lines: &mut LineBuffer,
    mut interrupted: impl FnMut() -> bool,
    deadline_ms: u64,
) -> Result<Vec<u8>, RecvEnd> {
    loop {
        if let Some(line) = lines.take_line() {
            return Ok(line);
        }
        let space = lines.space();
        if space.is_empty() {
            log!(Error, TAG, "Buffer full without newline. Flushing buffer.");
            lines.clear();
            return Err(RecvEnd::Failed);
        }
        match io.recv(space) {
            Transfer::Bytes(n) => lines.commit(n),
            Transfer::Zero => {
                log!(Info, TAG, "Remote closed the connection.");
                lines.clear();
                return Err(RecvEnd::Failed);
            }
            Transfer::Error(EAGAIN) => {
                if !io.is_connected() {
                    log!(Error, TAG, "Socket is not connected anymore.");
                    lines.clear();
                    return Err(RecvEnd::Failed);
                }
                if interrupted() {
                    return Err(RecvEnd::Interrupted);
                }
                if io.now_ms() >= deadline_ms {
                    return Err(RecvEnd::Idle);
                }
                io.delay_ms(RETRY_DELAY_MS);
            }
            Transfer::Error(e) => {
                log!(Error, TAG, "Error in recv: errno {e}");
                lines.clear();
                return Err(RecvEnd::Failed);
            }
        }
    }
}

/// What the setup sends.
pub struct Setup<'a> {
    pub device: &'a [u8],
    pub asic: &'a [u8],
    pub version: &'a [u8],
    pub user: &'a [u8],
    pub password: &'a [u8],
    pub difficulty: u32,
    pub extranonce_subscribe: bool,
}

/// Why the connection loop ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    SetupSendFailed,
    SocketDisconnected,
    ReceiveFailed,
    ReconnectRequested,
    InvalidJson,
    StopRequested,
    SetupFailed,
}

/// Requests longer than this were rejected by the C++ request buffer.
const REQUEST_LIMIT: usize = 1023;

fn send_request(io: &mut impl Io, request: Vec<u8>, max_stalls: u32) -> bool {
    if request.len() > REQUEST_LIMIT {
        log!(
            Error,
            TAG,
            "Stratum request does not fit into {} bytes, not sent.",
            REQUEST_LIMIT + 1
        );
        return false;
    }
    send_all(io, &request, max_stalls)
}

/// Formats a request in the session and sends it ([`send_all`]); a request
/// that is not sent for being too long is not left pending.
pub fn send_tracked(
    io: &mut impl Io,
    session: &std::sync::Mutex<Session>,
    max_stalls: u32,
    request: impl FnOnce(&mut Session) -> Vec<u8>,
) -> bool {
    let bytes = {
        let mut s = session.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = request(&mut s);
        if bytes.len() > REQUEST_LIMIT {
            s.untrack_last();
        }
        bytes
    };
    // not under the lock: the connection task parses while a share is sent
    send_request(io, bytes, max_stalls)
}

/// What a share submit did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    Sent,
    /// not sent (too long, or no socket), the connection as it was
    NotSent,
    /// the socket failed, or took nothing (or part of the line) in one
    /// transport timeout: the pool may have stopped reading, and later
    /// shares would wait the same. The caller drops the connection.
    ConnectionFailed,
}

/// Sends a share (`mining.submit`, formatted by `request`) from the ASIC
/// result task: at most one transport timeout without progress
/// ([`SUBMIT_STALLS`]), not [`MAX_SEND_STALLS`].
pub fn submit(
    io: &mut impl Io,
    session: &std::sync::Mutex<Session>,
    request: impl FnOnce(&mut Session) -> Vec<u8>,
) -> Submitted {
    let mut io = Watched { io, failed: false };
    if send_tracked(&mut io, session, SUBMIT_STALLS, request) {
        Submitted::Sent
    } else if io.failed {
        Submitted::ConnectionFailed
    } else {
        Submitted::NotSent
    }
}

/// A socket that notes a send without progress or with an error.
struct Watched<'a, I> {
    io: &'a mut I,
    failed: bool,
}

impl<I: Io> Io for Watched<'_, I> {
    fn send(&mut self, data: &[u8]) -> Transfer {
        let t = self.io.send(data);
        self.failed |= !matches!(t, Transfer::Bytes(_));
        t
    }
    fn recv(&mut self, buf: &mut [u8]) -> Transfer {
        self.io.recv(buf)
    }
    fn is_connected(&mut self) -> bool {
        self.io.is_connected()
    }
    fn delay_ms(&mut self, ms: u32) {
        self.io.delay_ms(ms)
    }
    fn now_ms(&mut self) -> u64 {
        self.io.now_ms()
    }
}

/// The connection loop: sends the setup requests, then hands every line to
/// the manager until the connection ends.
pub fn run(
    io: &mut impl Io,
    hooks: &mut impl Hooks,
    setup: &Setup,
    session: &std::sync::Mutex<Session>,
    lines: &mut LineBuffer,
) -> Exit {
    let lock = || session.lock().unwrap_or_else(|e| e.into_inner());
    lock().reset();
    lines.clear();

    // subscribe (ID 1), configure (2), authorize (3), suggest_difficulty (4),
    // optionally extranonce.subscribe (5); each formatted right before sending
    let send = |io: &mut _, request: &dyn Fn(&mut Session) -> Vec<u8>| {
        send_tracked(io, session, MAX_SEND_STALLS, request)
    };
    let sent = send(io, &|s| {
        s.subscribe(setup.device, setup.asic, setup.version)
    }) && send(io, &|s| s.configure_version_rolling())
        && send(io, &|s| s.authorize(setup.user, setup.password))
        && send(io, &|s| s.suggest_difficulty(setup.difficulty))
        && (!setup.extranonce_subscribe || send(io, &|s| s.extranonce_subscribe()));
    if !sent {
        log!(Error, TAG, "Error sending Stratum setup commands!");
        return Exit::SetupSendFailed;
    }

    let mut connected = false;
    loop {
        if !io.is_connected() {
            if hooks.keepalive_enabled() {
                log!(
                    Warn,
                    TAG,
                    "Socket disconnected — possible TCP KeepAlive timeout (enabled)"
                );
            } else {
                log!(Warn, TAG, "Socket disconnected — no KeepAlive active");
            }
            return Exit::SocketDisconnected;
        }

        let deadline = io.now_ms() + IDLE_LIMIT_MS;
        let line = receive_line(
            io,
            lines,
            || hooks.reconnect_requested() || hooks.stop_requested(),
            deadline,
        );
        if hooks.reconnect_requested() {
            log!(Info, TAG, "reconnect requested ...");
            return Exit::ReconnectRequested;
        }
        let line = match line {
            Ok(line) => line,
            Err(RecvEnd::Interrupted) => return Exit::StopRequested,
            Err(RecvEnd::Idle) => {
                log!(
                    Error,
                    TAG,
                    "No data from the pool for {} s, reconnecting ...",
                    IDLE_LIMIT_MS / 1000
                );
                return Exit::ReceiveFailed;
            }
            Err(RecvEnd::Failed) => {
                log!(
                    Error,
                    TAG,
                    "Failed to receive JSON-RPC line, reconnecting ..."
                );
                return Exit::ReceiveFailed;
            }
        };
        log!(Info, TAG, "rx: {}", String::from_utf8_lossy(&line));

        // valid JSON before the connected callback runs
        if !super::parse::is_json(&line) {
            log!(Error, TAG, "Unable to parse JSON");
            return Exit::InvalidJson;
        }
        if !connected {
            hooks.connected();
            connected = true;
        }
        if hooks.stop_requested() {
            return Exit::StopRequested;
        }
        hooks.dispatch(&line);
        // without a valid subscribe result there is no extranonce to build
        // jobs with: treat it as a pool error instead of mining on
        if hooks.setup_failed() {
            return Exit::SetupFailed;
        }
    }
}

mod api {
    use super::*;
    use core::ffi::{c_int, c_void};

    /// `stratum_io_t`: the C++ transport.
    #[repr(C)]
    pub struct CIo {
        pub ctx: *mut c_void,
        /// bytes sent, 0 for no progress, or a negative errno
        pub send: unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int,
        /// bytes received, 0 when the peer closed, or a negative errno
        pub recv: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int,
        pub is_connected: unsafe extern "C" fn(*mut c_void) -> bool,
        pub delay_ms: unsafe extern "C" fn(*mut c_void, u32),
    }

    impl Io for &CIo {
        fn send(&mut self, data: &[u8]) -> Transfer {
            // SAFETY: the C++ side provides valid callbacks for its context.
            Transfer::from_raw(unsafe { (self.send)(self.ctx, data.as_ptr(), data.len()) })
        }
        fn recv(&mut self, buf: &mut [u8]) -> Transfer {
            // SAFETY: as above; writes at most buf.len() bytes.
            Transfer::from_raw(unsafe { (self.recv)(self.ctx, buf.as_mut_ptr(), buf.len()) })
        }
        fn is_connected(&mut self) -> bool {
            // SAFETY: as above.
            unsafe { (self.is_connected)(self.ctx) }
        }
        fn delay_ms(&mut self, ms: u32) {
            // SAFETY: as above.
            unsafe { (self.delay_ms)(self.ctx, ms) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Scripted socket: recv returns the queued results in order, then
    /// timeouts; send records what it accepts.
    #[derive(Default)]
    struct FakeIo {
        incoming: VecDeque<Transfer>,
        data: VecDeque<u8>,
        sent: Vec<u8>,
        send_script: VecDeque<Transfer>,
        disconnected_after_timeouts: Option<usize>,
        timeouts: usize,
    }

    impl FakeIo {
        fn feed(&mut self, bytes: &[u8]) {
            self.data.extend(bytes);
            self.incoming.push_back(Transfer::Bytes(bytes.len()));
        }
    }

    impl Io for FakeIo {
        fn send(&mut self, data: &[u8]) -> Transfer {
            let t = self
                .send_script
                .pop_front()
                .unwrap_or(Transfer::Bytes(data.len()));
            if let Transfer::Bytes(n) = t {
                self.sent.extend(&data[..n.min(data.len())]);
            }
            t
        }
        fn recv(&mut self, buf: &mut [u8]) -> Transfer {
            match self.incoming.pop_front() {
                Some(Transfer::Bytes(n)) => {
                    let n = n.min(buf.len());
                    for b in &mut buf[..n] {
                        *b = self.data.pop_front().unwrap();
                    }
                    Transfer::Bytes(n)
                }
                Some(t) => {
                    if t == Transfer::Error(EAGAIN) {
                        self.timeouts += 1;
                    }
                    t
                }
                None => {
                    self.timeouts += 1;
                    Transfer::Error(EAGAIN)
                }
            }
        }
        fn is_connected(&mut self) -> bool {
            self.disconnected_after_timeouts
                .map_or(true, |n| self.timeouts < n)
        }
        fn delay_ms(&mut self, _ms: u32) {}
        /// every receive timeout takes 30 s, as on the device
        fn now_ms(&mut self) -> u64 {
            self.timeouts as u64 * 30_000
        }
    }

    #[derive(Default)]
    struct FakeHooks {
        dispatched: Vec<Vec<u8>>,
        connected: usize,
        reconnect_after: Option<usize>,
        stop: bool,
        fail_setup_after: Option<usize>,
        polls: usize,
    }

    impl Hooks for FakeHooks {
        fn stop_requested(&mut self) -> bool {
            self.stop
        }
        fn reconnect_requested(&mut self) -> bool {
            self.polls += 1;
            self.reconnect_after.is_some_and(|n| self.polls > n)
        }
        fn keepalive_enabled(&mut self) -> bool {
            false
        }
        fn connected(&mut self) {
            self.connected += 1;
        }
        fn dispatch(&mut self, line: &[u8]) {
            self.dispatched.push(line.to_vec());
        }
        fn setup_failed(&mut self) -> bool {
            self.fail_setup_after
                .is_some_and(|n| self.dispatched.len() >= n)
        }
    }

    fn setup(extranonce_subscribe: bool) -> Setup<'static> {
        Setup {
            device: b"NerdQAxe+",
            asic: b"BM1370",
            version: b"rs-test",
            user: b"bc1q.worker",
            password: b"x",
            difficulty: 1000,
            extranonce_subscribe,
        }
    }

    fn run_with(io: &mut FakeIo, hooks: &mut FakeHooks, extranonce_subscribe: bool) -> Exit {
        let session = std::sync::Mutex::new(Session::default());
        let mut lines = LineBuffer::default();
        run(
            io,
            hooks,
            &setup(extranonce_subscribe),
            &session,
            &mut lines,
        )
    }

    #[test]
    fn setup_requests_then_lines() {
        let mut io = FakeIo {
            disconnected_after_timeouts: Some(1),
            ..Default::default()
        };
        io.feed(b"{\"id\":1,\"result\":[[],\"0800\",4],\"error\":null}\n{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[512]}\r\n");
        let mut hooks = FakeHooks::default();
        assert_eq!(run_with(&mut io, &mut hooks, true), Exit::ReceiveFailed);

        let sent = String::from_utf8(io.sent).unwrap();
        let methods: Vec<&str> = sent.lines().map(|l| l.split('"').nth(5).unwrap()).collect();
        assert_eq!(
            methods,
            [
                "mining.subscribe",
                "mining.configure",
                "mining.authorize",
                "mining.suggest_difficulty",
                "mining.extranonce.subscribe"
            ]
        );
        assert!(sent.starts_with("{\"id\": 1, \"method\": \"mining.subscribe\", \"params\": [\"NerdQAxe+/BM1370/rs-test\"]}\n"));
        assert_eq!((hooks.connected, hooks.dispatched.len()), (1, 2));
    }

    #[test]
    fn invalid_json_ends_before_connected() {
        let mut io = FakeIo::default();
        io.feed(b"not json\n");
        let mut hooks = FakeHooks::default();
        assert_eq!(run_with(&mut io, &mut hooks, false), Exit::InvalidJson);
        assert_eq!((hooks.connected, hooks.dispatched.len()), (0, 0));
    }

    /// A reconnect request is noticed while the pool is quiet.
    #[test]
    fn reconnect_while_idle() {
        let mut io = FakeIo::default();
        let mut hooks = FakeHooks {
            reconnect_after: Some(5),
            ..Default::default()
        };
        assert_eq!(
            run_with(&mut io, &mut hooks, false),
            Exit::ReconnectRequested
        );
        assert!(io.timeouts >= 1);
    }

    /// A pool that keeps the connection but sends nothing is dropped after
    /// the idle limit; every line starts the limit again.
    #[test]
    fn a_silent_pool_is_dropped() {
        let limit = (IDLE_LIMIT_MS / 30_000) as usize;
        let mut io = FakeIo::default();
        let mut hooks = FakeHooks::default();
        assert_eq!(run_with(&mut io, &mut hooks, false), Exit::ReceiveFailed);
        assert_eq!((io.timeouts, hooks.connected), (limit, 0));

        // a line after 5 quiet minutes, then silence: dropped a full limit
        // after that line
        let mut io = FakeIo::default();
        for _ in 0..limit / 2 {
            io.incoming.push_back(Transfer::Error(EAGAIN));
        }
        io.feed(b"{\"id\":1,\"result\":[[],\"0800\",8],\"error\":null}\n");
        let mut hooks = FakeHooks::default();
        assert_eq!(run_with(&mut io, &mut hooks, false), Exit::ReceiveFailed);
        assert_eq!(hooks.connected, 1);
        assert_eq!(io.timeouts, limit / 2 + limit);
    }

    #[test]
    fn stop_while_idle_and_setup_failure() {
        let mut io = FakeIo::default();
        let mut hooks = FakeHooks {
            stop: true,
            ..Default::default()
        };
        assert_eq!(run_with(&mut io, &mut hooks, false), Exit::StopRequested);

        let mut io = FakeIo::default();
        io.feed(b"{\"id\":1,\"result\":[[],\"0800\",99],\"error\":null}\n");
        let mut hooks = FakeHooks {
            fail_setup_after: Some(1),
            ..Default::default()
        };
        assert_eq!(run_with(&mut io, &mut hooks, false), Exit::SetupFailed);
    }

    #[test]
    fn peer_close_and_full_buffer() {
        let mut io = FakeIo::default();
        io.incoming.push_back(Transfer::Zero);
        assert_eq!(
            run_with(&mut io, &mut FakeHooks::default(), false),
            Exit::ReceiveFailed
        );

        let mut io = FakeIo::default();
        io.feed(&vec![b'x'; super::super::lines::CAPACITY]);
        assert_eq!(
            run_with(&mut io, &mut FakeHooks::default(), false),
            Exit::ReceiveFailed
        );
    }

    #[test]
    fn send_retries_partial_writes_and_gives_up_on_stalls() {
        let mut io = FakeIo::default();
        io.send_script.extend([
            Transfer::Bytes(3),
            Transfer::Error(EAGAIN),
            Transfer::Bytes(2),
            Transfer::Zero,
        ]);
        assert!(send_all(&mut io, b"0123456789", MAX_SEND_STALLS));
        assert_eq!(io.sent, b"0123456789");

        // No endless retry.
        let mut io = FakeIo::default();
        io.send_script
            .extend([Transfer::Error(EAGAIN); MAX_SEND_STALLS as usize]);
        assert!(!send_all(&mut io, b"abc", MAX_SEND_STALLS));
        let mut io = FakeIo::default();
        io.send_script.push_back(Transfer::Error(104));
        assert!(!send_all(&mut io, b"abc", MAX_SEND_STALLS));
    }

    #[test]
    fn oversized_request_is_neither_sent_nor_pending() {
        let session = std::sync::Mutex::new(Session::default());
        let mut io = FakeIo::default();
        let long = vec![b'x'; 2000];
        assert!(!send_tracked(&mut io, &session, MAX_SEND_STALLS, |s| {
            s.submit(&long, b"j", b"00", 1, 2, 3)
        }));
        assert!(io.sent.is_empty());
        // the ID was given back
        assert!(send_tracked(&mut io, &session, MAX_SEND_STALLS, |s| {
            s.submit(b"u", b"j", b"00", 1, 2, 3)
        }));
        assert!(io.sent.starts_with(b"{\"id\": 1,"));
    }

    #[test]
    fn a_share_waits_for_the_socket_once() {
        let session = std::sync::Mutex::new(Session::default());
        let share = |s: &mut Session| s.submit(b"u", b"j", b"00", 1, 2, 3);
        let mut io = FakeIo::default();
        assert_eq!(submit(&mut io, &session, share), Submitted::Sent);
        assert!(io.sent.starts_with(b"{\"id\": 1,"));

        // the socket takes nothing in one timeout: no second wait, and the
        // connection is to be dropped
        let mut io = FakeIo::default();
        io.send_script
            .extend([Transfer::Error(EAGAIN), Transfer::Zero]);
        assert_eq!(
            submit(&mut io, &session, share),
            Submitted::ConnectionFailed
        );
        assert_eq!(io.send_script, [Transfer::Zero]);
        // or part of the line, or fails
        let mut io = FakeIo::default();
        io.send_script.extend([Transfer::Bytes(5), Transfer::Zero]);
        assert_eq!(
            submit(&mut io, &session, share),
            Submitted::ConnectionFailed
        );
        assert_eq!(io.sent.len(), 5);
        let mut io = FakeIo::default();
        io.send_script.push_back(Transfer::Error(104));
        assert_eq!(
            submit(&mut io, &session, share),
            Submitted::ConnectionFailed
        );
        // partial writes that go on are fine
        let mut io = FakeIo::default();
        io.send_script
            .extend([Transfer::Bytes(5), Transfer::Bytes(5)]);
        assert_eq!(submit(&mut io, &session, share), Submitted::Sent);

        // not sent, with the connection as it was: too long, or no socket
        let mut io = FakeIo::default();
        let long = vec![b'x'; 2000];
        let too_long = |s: &mut Session| s.submit(&long, b"j", b"00", 1, 2, 3);
        assert_eq!(submit(&mut io, &session, too_long), Submitted::NotSent);
        let mut io = FakeIo {
            disconnected_after_timeouts: Some(0),
            ..Default::default()
        };
        assert_eq!(submit(&mut io, &session, share), Submitted::NotSent);
        assert!(io.sent.is_empty());

        // the setup requests (connection task) still get three
        let mut io = FakeIo::default();
        io.send_script
            .extend([Transfer::Error(EAGAIN); MAX_SEND_STALLS as usize - 1]);
        assert!(send_all(&mut io, b"abc", MAX_SEND_STALLS));
    }

    #[test]
    fn authorize_password_is_not_logged() {
        let req = super::super::request::authorize(3, b"bc1qworker.1", b"s3cr\"et");
        let shown = String::from_utf8(loggable(&req)).unwrap();
        assert!(!shown.contains("s3cr") && shown.contains("bc1qworker.1") && shown.contains("***"));
        assert!(shown.contains("\"id\": 3"));
        let other = super::super::request::suggest_difficulty(4, 1000);
        assert_eq!(loggable(&other), other.strip_suffix(b"\n").unwrap());
    }
}
