//! The pool connection (port of `main/stratum/stratum_transport.cpp` and
//! `stratum_transport_noise.cpp`): TCP or TLS (certificate bundle, common
//! name) over `esp_transport`, keep-alive per the settings, TCP_NODELAY, and
//! for Stratum v2 the Noise_NX handshake (`stratum_v2/noise.rs`) on top of
//! TCP.
//!
//! As before: the lock is held across the whole TCP/TLS connect (a share
//! submit never sees a half-built transport). A share submit does not wait
//! for a connect: it is for one connection (its number from `live()`), is
//! not sent once another is live (or none), and waits for the lock until its
//! deadline at most. `close()` first shuts the
//! socket down without the lock, so a writer blocked in
//! `esp_transport_write()` fails out and releases it; the Noise keys are
//! published only after the handshake. The reads (`recv()`, the Noise
//! handshake and frames) run without that lock but hold the shared `io`
//! lock, which `close()`/`connect()` take exclusively before they free the
//! handle. The Noise sending half lives under the state lock, the receiving
//! half under its own, so a share submit never waits for a frame.

use crate::idf::idf_const;
use core::ffi::{c_char, c_int, c_void, CStr};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, RwLock, TryLockError};

use crate::config;
use crate::config::sdkconfig;
use crate::log::log;
use crate::pool::stratum_v2::connection::Readiness;
use crate::pool::stratum_v2::noise::{self, EspWire, Receiver, Sender};
use crate::pool::stratum_v2::protocol::{parse_frame_header, FrameHeader};
use crate::util::cutil::now_us;

const TAG: &CStr = c"stratum_transport";
const NOISE_TAG: &CStr = c"noise_transport";

const CONNECT_TIMEOUT_MS: c_int = 5000;
const IO_TIMEOUT_MS: c_int = 30000;
/// How long `abort()` waits for the state lock: it is not held long on a
/// live connection (its setup requests), and the next failed share tries
/// again.
const ABORT_WAIT_US: i64 = 100_000;

idf_const!(TRANSPORT_TIMEOUT: c_int = esp_tcp_transport_err_t_ERR_TCP_TRANSPORT_CONNECTION_TIMEOUT, 0);
idf_const!(TRANSPORT_CLOSED_BY_FIN: c_int = esp_tcp_transport_err_t_ERR_TCP_TRANSPORT_CONNECTION_CLOSED_BY_FIN, -1);
idf_const!(
    /// errno values (newlib)
    ENOTCONN: c_int = ENOTCONN, 128
);
idf_const!(ECONNRESET: c_int = ECONNRESET, 104);
idf_const!(EAGAIN: c_int = EAGAIN, 11);
idf_const!(EIO: c_int = EIO, 5);
idf_const!(
    /// lwIP
    IPPROTO_TCP: c_int = IPPROTO_TCP, 6
);
idf_const!(TCP_NODELAY: c_int = TCP_NODELAY, 1);
idf_const!(SHUT_RDWR: c_int = SHUT_RDWR, 2);

#[cfg(target_os = "espidf")]
pub type Handle = crate::idf::raw::esp_transport_handle_t;
#[cfg(not(target_os = "espidf"))]
pub type Handle = *mut c_void;

#[cfg(target_os = "espidf")]
pub use crate::idf::raw::esp_transport_keep_alive_t as KeepAlive;
#[cfg(not(target_os = "espidf"))]
/// `esp_transport_keep_alive_t`
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KeepAlive {
    pub keep_alive_enable: bool,
    pub keep_alive_idle: c_int,
    pub keep_alive_interval: c_int,
    pub keep_alive_count: c_int,
}

#[cfg(target_os = "espidf")]
mod sys {
    use super::*;
    pub use crate::idf::raw::{
        esp_transport_close, esp_transport_connect, esp_transport_destroy, esp_transport_get_errno,
        esp_transport_poll_read, esp_transport_poll_write, esp_transport_read,
        esp_transport_ssl_crt_bundle_attach, esp_transport_ssl_init,
        esp_transport_ssl_set_common_name, esp_transport_ssl_set_keep_alive,
        esp_transport_tcp_init, esp_transport_tcp_set_keep_alive, esp_transport_write,
        lwip_setsockopt, lwip_shutdown, strerror,
    };
    extern "C" {
        /// only in the private header in IDF 5.3
        pub fn esp_transport_get_socket(t: Handle) -> c_int;
    }
}

/// On the host there is no network.
#[cfg(not(target_os = "espidf"))]
#[allow(non_snake_case)]
mod sys {
    use super::*;
    pub unsafe fn esp_transport_tcp_init() -> Handle {
        core::ptr::null_mut()
    }
    pub unsafe fn esp_transport_ssl_init() -> Handle {
        core::ptr::null_mut()
    }
    pub unsafe fn esp_transport_ssl_crt_bundle_attach(
        _: Handle,
        _: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    ) {
    }
    pub unsafe fn esp_transport_ssl_set_common_name(_: Handle, _: *const c_char) {}
    pub unsafe fn esp_transport_ssl_set_keep_alive(_: Handle, _: *mut KeepAlive) {}
    pub unsafe fn esp_transport_tcp_set_keep_alive(_: Handle, _: *mut KeepAlive) {}
    pub unsafe fn esp_transport_connect(_: Handle, _: *const c_char, _: c_int, _: c_int) -> c_int {
        -1
    }
    pub unsafe fn esp_transport_read(_: Handle, _: *mut c_char, _: c_int, _: c_int) -> c_int {
        -1
    }
    /// takes nothing in time (and notes the timeout)
    pub unsafe fn esp_transport_write(
        _: Handle,
        _: *const c_char,
        _: c_int,
        timeout: c_int,
    ) -> c_int {
        WRITES.with(|w| w.borrow_mut().push(timeout));
        0
    }
    pub unsafe fn esp_transport_poll_write(_: Handle, _: c_int) -> c_int {
        -1
    }
    pub unsafe fn esp_transport_poll_read(_: Handle, _: c_int) -> c_int {
        -1
    }
    pub unsafe fn esp_transport_get_errno(_: Handle) -> c_int {
        0
    }
    pub unsafe fn esp_transport_get_socket(_: Handle) -> c_int {
        -1
    }
    pub unsafe fn esp_transport_close(_: Handle) -> c_int {
        0
    }
    pub unsafe fn esp_transport_destroy(_: Handle) -> c_int {
        0
    }
    pub unsafe fn lwip_setsockopt(_: c_int, _: c_int, _: c_int, _: *const c_void, _: u32) -> c_int {
        -1
    }
    std::thread_local! {
        /// for the tests: the timeouts of the writes
        pub static WRITES: std::cell::RefCell<Vec<c_int>> = const { std::cell::RefCell::new(Vec::new()) };
        /// for the tests: the sockets shut down
        pub static SHUTDOWNS: std::cell::RefCell<Vec<(c_int, c_int)>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    pub unsafe fn lwip_shutdown(sock: c_int, how: c_int) -> c_int {
        SHUTDOWNS.with(|s| s.borrow_mut().push((sock, how)));
        0
    }
    pub unsafe fn strerror(_: c_int) -> *const c_char {
        c"error".as_ptr()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Tcp,
    Tls,
    /// Stratum v2: Noise over TCP
    Noise,
}

struct State {
    t: Handle,
    /// Stratum v2: the Noise sending half once the handshake is done
    noise_tx: Option<Sender>,
    /// `esp_transport_*_set_keep_alive()` keeps this pointer and reads it
    /// inside `esp_transport_connect()`: it lives as long as the transport
    keep_alive: KeepAlive,
    /// the number of the connection in `t` once it is up (0: none)
    conn: u32,
    /// the last number given
    serial: u32,
}

pub struct Transport {
    kind: Kind,
    state: Mutex<State>,
    /// held (shared) by the reads that use the handle without the state
    /// lock, (exclusive) by close/connect before they free it
    io: RwLock<()>,
    /// Stratum v2: the Noise receiving half (used by the owner task)
    noise_rx: Mutex<Option<Receiver>>,
    /// the socket for the unlocked shutdown in `close()`
    sock: AtomicI32,
    authority: Mutex<Option<[u8; 32]>>,
    require_auth: AtomicBool,
    /// the number of the connection share submits may use (0: none:
    /// closed, connecting, or dropped after a failed submit)
    live: AtomicU32,
    /// for the tests: the times [`lock_until`](Self::lock_until) found the
    /// lock held
    #[cfg(test)]
    polls: AtomicU32,
}

// SAFETY: the raw handle is used under the state lock, or (the blocking
// reads) under the shared `io` lock, which close/connect take exclusively
// before they free it; the keep-alive pointer stays inside the locked state
unsafe impl Send for Transport {}
// SAFETY: see Send
unsafe impl Sync for Transport {}

fn err_text(e: c_int) -> String {
    // SAFETY: strerror() returns a NUL-terminated static string for any errno
    unsafe { CStr::from_ptr(sys::strerror(e)) }
        .to_string_lossy()
        .into_owned()
}

impl Transport {
    pub fn new(kind: Kind) -> Self {
        Transport {
            kind,
            state: Mutex::new(State {
                t: core::ptr::null_mut(),
                noise_tx: None,
                keep_alive: KeepAlive::default(),
                conn: 0,
                serial: 0,
            }),
            io: RwLock::new(()),
            noise_rx: Mutex::new(None),
            sock: AtomicI32::new(-1),
            authority: Mutex::new(None),
            require_auth: AtomicBool::new(false),
            live: AtomicU32::new(0),
            #[cfg(test)]
            polls: AtomicU32::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The state lock, waited for while `go_on()`, until `deadline_us` at
    /// most (a connect holds it for seconds).
    fn lock_until(
        &self,
        deadline_us: i64,
        go_on: impl Fn() -> bool,
    ) -> Option<MutexGuard<'_, State>> {
        while go_on() {
            match self.state.try_lock() {
                Ok(s) => return Some(s),
                Err(TryLockError::Poisoned(e)) => return Some(e.into_inner()),
                Err(TryLockError::WouldBlock) if now_us() < deadline_us => {
                    #[cfg(test)]
                    self.polls.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                Err(TryLockError::WouldBlock) => return None,
            }
        }
        None
    }

    /// The number of the connection share submits may use, for
    /// [`submit`](Self::submit) and [`abort`](Self::abort) (0: none).
    pub fn live(&self) -> u32 {
        self.live.load(Ordering::Acquire)
    }

    /// The connection in `s` is up: share submits may use it, under a new
    /// number.
    fn go_live(&self, s: &mut State) {
        if s.t.is_null() {
            return; // closed meanwhile
        }
        s.serial = s.serial.wrapping_add(1).max(1);
        s.conn = s.serial;
        self.live.store(s.conn, Ordering::Release);
    }

    fn rx(&self) -> std::sync::MutexGuard<'_, Option<Receiver>> {
        self.noise_rx.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The handle for a read outside the state lock, with the guard that
    /// keeps close/connect from freeing it meanwhile.
    fn reading(&self) -> (std::sync::RwLockReadGuard<'_, ()>, Handle) {
        let g = self.io.read().unwrap_or_else(|e| e.into_inner());
        (g, self.lock().t)
    }

    fn freeing(&self) -> std::sync::RwLockWriteGuard<'_, ()> {
        self.io.write().unwrap_or_else(|e| e.into_inner())
    }

    fn close_locked(&self, s: &mut State) {
        self.live.store(0, Ordering::Release);
        s.conn = 0;
        s.noise_tx = None; // wipes the key
        if !s.t.is_null() {
            // SAFETY: a non-null handle from a successful *_init(), destroyed
            // once here under the lock and nulled right after
            unsafe {
                sys::esp_transport_close(s.t);
                sys::esp_transport_destroy(s.t);
            }
            s.t = core::ptr::null_mut();
        }
        self.sock.store(-1, Ordering::Release);
    }

    /// Makes a writer blocked inside `esp_transport_write()` fail out.
    fn shutdown_socket(&self) {
        let sock = self.sock.load(Ordering::Acquire);
        if sock >= 0 {
            // SAFETY: plain syscall on an fd number; a stale fd only makes it fail
            unsafe { sys::lwip_shutdown(sock, SHUT_RDWR) };
        }
    }

    /// Ends connection `conn` from another task than its reader, after a
    /// share submit on it failed: no more shares go to it, and the socket is
    /// shut down, so nothing more is sent on it (the line may have gone out
    /// in part), the reader's next read fails, and its task closes and
    /// reconnects as after any connection error. False: not done (`conn` is
    /// not live any more, or the lock was busy).
    pub fn abort(&self, conn: u32) -> bool {
        let live = || conn != 0 && self.live() == conn;
        let Some(s) = self.lock_until(now_us() + ABORT_WAIT_US, live) else {
            return false;
        };
        // under the lock, the socket is this connection's: close_locked()
        // forgets it (and the number) before the fd can be reused
        if s.conn != conn || !live() {
            return false;
        }
        self.live.store(0, Ordering::Release);
        self.shutdown_socket();
        true
    }

    pub fn close(&self) {
        // no more share submits
        self.live.store(0, Ordering::Release);
        // a read blocked on the socket fails out, so the guard comes quickly
        self.shutdown_socket();
        // never together with the state lock (recv_frame() takes them in turn)
        *self.rx() = None;
        let _io = self.freeing();
        let mut s = self.lock();
        self.close_locked(&mut s);
    }

    /// The TCP/TLS connection (under the lock throughout).
    fn connect_plain(&self, host: &CStr, ip: Option<&CStr>, port: u16) -> bool {
        // no share submit waits for the lock held below
        self.live.store(0, Ordering::Release);
        self.shutdown_socket();
        let _io = self.freeing();
        let mut s = self.lock();
        self.close_locked(&mut s);
        let tls = self.kind == Kind::Tls;
        // SAFETY: the handle is null-checked before use; `host` is a valid C
        // string (the transport copies the common name)
        let t = unsafe {
            if tls {
                let t = sys::esp_transport_ssl_init();
                if t.is_null() {
                    log!(Error, TAG, "esp_transport_ssl_init failed");
                    return false;
                }
                sys::esp_transport_ssl_crt_bundle_attach(
                    t,
                    Some(crate::security::crt_bundle::attach),
                );
                sys::esp_transport_ssl_set_common_name(t, host.as_ptr());
                t
            } else {
                let t = sys::esp_transport_tcp_init();
                if t.is_null() {
                    log!(Error, TAG, "esp_transport_tcp_init failed");
                    return false;
                }
                t
            }
        };
        s.t = t;
        let enable = config::get_u16(
            b"stratum_keep",
            sdkconfig::STRATUM_KEEPALIVE_ENABLE_VALUE as u16,
        ) != 0;
        s.keep_alive = KeepAlive {
            keep_alive_enable: enable,
            keep_alive_idle: 10,
            keep_alive_interval: 5,
            keep_alive_count: 3,
        };
        if enable {
            let ka: *mut KeepAlive = &mut s.keep_alive;
            // SAFETY: `t` is the fresh non-null handle; `ka` points into the
            // locked state, which lives as long as the transport
            unsafe {
                if tls {
                    sys::esp_transport_ssl_set_keep_alive(t, ka);
                } else {
                    sys::esp_transport_tcp_set_keep_alive(t, ka);
                }
            }
        }
        // Connect to the resolved address. TLS still checks the certificate
        // against host (set as the common name above).
        let target = ip.unwrap_or(host);
        log!(
            Info,
            TAG,
            "Connecting ({}) to {}:{port}",
            if tls { "TLS" } else { "TCP" },
            target.to_string_lossy()
        );
        // SAFETY: `t` is the non-null handle created above; `target` is a valid C string
        if unsafe {
            sys::esp_transport_connect(t, target.as_ptr(), port as c_int, CONNECT_TIMEOUT_MS)
        } != 0
        {
            // SAFETY: `t` is still the valid handle (closed only below)
            let e = unsafe { sys::esp_transport_get_errno(t) };
            log!(
                Error,
                TAG,
                "esp_transport_connect failed, errno={e} ({})",
                err_text(e)
            );
            self.close_locked(&mut s);
            return false;
        }
        // Nagle off: share submits are latency-sensitive, and the Noise
        // transport writes header and payload as separate segments
        // SAFETY: `t` is the connected handle, owned under the held lock
        let sock = unsafe { sys::esp_transport_get_socket(t) };
        if sock < 0 {
            log!(Warn, TAG, "Could not get socket fd to set TCP_NODELAY");
        } else {
            self.sock.store(sock, Ordering::Release);
            let one: c_int = 1;
            // SAFETY: `one` is a live c_int and the length passed is its size
            let r = unsafe {
                sys::lwip_setsockopt(
                    sock,
                    IPPROTO_TCP,
                    TCP_NODELAY,
                    &one as *const c_int as *const c_void,
                    core::mem::size_of::<c_int>() as u32,
                )
            };
            if r < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                log!(
                    Warn,
                    TAG,
                    "Failed to set TCP_NODELAY (errno={e}: {})",
                    err_text(e)
                );
            } else {
                log!(Info, TAG, "TCP_NODELAY enabled");
            }
        }
        log!(Info, TAG, "Connected");
        true
    }

    /// Connects (and for Stratum v2 runs the Noise handshake).
    pub fn connect(&self, host: &CStr, ip: Option<&CStr>, port: u16) -> bool {
        if self.kind != Kind::Noise {
            let up = self.connect_plain(host, ip, port);
            if up {
                self.go_live(&mut self.lock());
            }
            return up;
        }
        let authority = *self.authority.lock().unwrap_or_else(|e| e.into_inner());
        // refuse rather than fall back to an encrypted but unverified channel
        if self.require_auth.load(Ordering::Acquire) && authority.is_none() {
            log!(
                Error,
                NOISE_TAG,
                "SV2 authentication required but no authority pubkey configured; refusing to connect"
            );
            return false;
        }
        *self.rx() = None;
        if !self.connect_plain(host, ip, port) {
            return false;
        }
        log!(Info, NOISE_TAG, "Starting Noise handshake");
        // with a synced clock, the certificate's validity period is checked too
        let now = crate::clock::is_time_synced().then(crate::clock::now);
        let cipher = {
            // no state lock during the handshake: the read guard keeps the
            // handle alive
            let (_io, t) = self.reading();
            if t.is_null() {
                return false;
            }
            // SAFETY: the handle just connected; close/connect wait for the guard
            let mut wire = unsafe { EspWire::new(t.cast()) };
            noise::handshake(&mut wire, authority.as_ref(), now)
        };
        let Some(cipher) = cipher else {
            log!(Error, NOISE_TAG, "Noise handshake failed");
            self.close();
            return false;
        };
        *self.rx() = Some(cipher.recv);
        let mut s = self.lock();
        s.noise_tx = Some(cipher.send);
        self.go_live(&mut s);
        drop(s);
        log!(
            Info,
            NOISE_TAG,
            "Encrypted channel established (ChaCha20-Poly1305)"
        );
        true
    }

    /// Bytes sent, or a negative errno.
    pub fn send(&self, data: &[u8]) -> c_int {
        let timeout_ms = match self.kind {
            Kind::Noise => noise::WRITE_TIMEOUT_MS,
            _ => IO_TIMEOUT_MS,
        };
        self.write_locked(&mut self.lock(), data, timeout_ms)
    }

    /// As [`send`](Self::send), for a share submit on connection `conn`
    /// (from [`live`](Self::live)): -ENOTCONN once that is not the live one
    /// (nothing is sent on another), and the lock and the socket wait until
    /// `deadline_us` at most (-EAGAIN when it is up).
    pub fn submit(&self, data: &[u8], conn: u32, deadline_us: i64) -> c_int {
        let live = || conn != 0 && self.live() == conn;
        let Some(mut s) = self.lock_until(deadline_us, live) else {
            return if live() { -EAGAIN } else { -ENOTCONN };
        };
        if s.conn != conn || !live() {
            return -ENOTCONN;
        }
        let left_ms = (deadline_us - now_us()).clamp(0, c_int::MAX as i64 * 1000) / 1000;
        self.write_locked(&mut s, data, left_ms as c_int)
    }

    /// Writes under the lock, with the socket given at most `timeout_ms` to
    /// take the data (Stratum v2: the whole frame; a frame not sent whole
    /// fails).
    fn write_locked(&self, s: &mut State, data: &[u8], timeout_ms: c_int) -> c_int {
        if self.kind == Kind::Noise {
            let (Some(tx), false) = (s.noise_tx.as_mut(), s.t.is_null()) else {
                return -EIO;
            };
            // SAFETY: a connected transport; close() needs the lock held here
            let mut wire = unsafe { EspWire::new(s.t.cast()) }.write_timeout(timeout_ms);
            return if tx.send(&mut wire, data) {
                data.len() as c_int
            } else {
                -EIO
            };
        }
        if s.t.is_null() {
            return -ENOTCONN;
        }
        // SAFETY: non-null handle used under the lock; pointer and length come
        // from the same slice
        let r = unsafe {
            sys::esp_transport_write(
                s.t,
                data.as_ptr() as *const c_char,
                data.len() as c_int,
                timeout_ms,
            )
        };
        if r < 0 {
            // SAFETY: the same non-null handle, lock still held
            let e = unsafe { sys::esp_transport_get_errno(s.t) };
            let e = if e > 0 { e } else { ECONNRESET };
            log!(
                Warn,
                TAG,
                "write failed ret={r} errno={e} ({})",
                err_text(e)
            );
            return -e;
        }
        if r == 0 && !data.is_empty() {
            return -EAGAIN;
        }
        r
    }

    /// Bytes received, 0 when the peer closed, or a negative errno.
    pub fn recv(&self, buf: &mut [u8]) -> c_int {
        if self.kind == Kind::Noise {
            // SV2 reads whole frames (recv_frame())
            log!(
                Warn,
                NOISE_TAG,
                "Generic recv() not used for SV2 — use recv_frame()"
            );
            return -EIO;
        }
        let (_io, t) = self.reading();
        if t.is_null() {
            return -ENOTCONN;
        }
        // SAFETY: a connected handle that close/connect free only after the
        // read guard is gone; pointer and length come from the same slice
        let r = unsafe {
            sys::esp_transport_read(
                t,
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as c_int,
                IO_TIMEOUT_MS,
            )
        };
        if r > 0 {
            return r;
        }
        if r == TRANSPORT_TIMEOUT {
            return -EAGAIN;
        }
        if r == TRANSPORT_CLOSED_BY_FIN {
            return 0;
        }
        // SAFETY: as above, the handle is still open
        let e = unsafe { sys::esp_transport_get_errno(t) };
        let e = if e > 0 { e } else { ECONNRESET };
        log!(Warn, TAG, "read failed ret={r} errno={e} ({})", err_text(e));
        -e
    }

    pub fn is_connected(&self) -> bool {
        let s = self.lock();
        // SAFETY: only called on a non-null handle, under the lock
        !s.t.is_null() && unsafe { sys::esp_transport_poll_write(s.t, 0) } >= 0
    }

    pub fn set_authority(&self, key: Option<[u8; 32]>) {
        *self.authority.lock().unwrap_or_else(|e| e.into_inner()) = key;
    }

    pub fn set_require_auth(&self, require: bool) {
        self.require_auth.store(require, Ordering::Release);
    }

    /// Stratum v2: whether the Noise channel is up.
    pub fn is_secured(&self) -> bool {
        let s = self.lock();
        s.noise_tx.is_some() && !s.t.is_null()
    }

    /// Stratum v2: waits up to `ms` for data of the next frame.
    pub fn poll_read(&self, ms: u32) -> Readiness {
        let (_io, t) = self.reading();
        if t.is_null() || self.rx().is_none() {
            log!(Error, NOISE_TAG, "Noise context or transport lost");
            return Readiness::Error;
        }
        // SAFETY: a connected handle, kept alive by the read guard
        match unsafe { sys::esp_transport_poll_read(t, ms as c_int) } {
            r if r > 0 => Readiness::Readable,
            0 => Readiness::Timeout,
            _ => Readiness::Error,
        }
    }

    /// Stratum v2: receives and decrypts the next frame, its payload into
    /// `buf`. Owner task only, like `recv()`.
    pub fn recv_frame(&self, buf: &mut [u8]) -> Option<FrameHeader> {
        let (_io, t) = self.reading();
        let mut rx = self.rx();
        let (Some(rx), false) = (rx.as_mut(), t.is_null()) else {
            log!(Error, NOISE_TAG, "Noise context or transport lost");
            return None;
        };
        // SAFETY: a connected handle, kept alive by the read guard
        let mut wire = unsafe { EspWire::new(t.cast()) };
        rx.recv(&mut wire, buf).map(|h| parse_frame_header(&h))
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        self.close();
    }
}

/// For the tests of the transport's users.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Connected on socket 7 (the stubs never use the handle): the
    /// connection's number.
    pub fn connected(t: &Transport) -> u32 {
        let mut s = t.lock();
        s.t = core::ptr::NonNull::<c_void>::dangling().as_ptr();
        t.sock.store(7, Ordering::Release);
        t.go_live(&mut s);
        t.live()
    }

    /// The timeouts of the writes of this thread.
    pub fn writes() -> Vec<c_int> {
        sys::WRITES.with(|w| w.borrow().clone())
    }

    /// The sockets this thread shut down: (socket, how).
    pub fn shutdowns() -> Vec<(c_int, c_int)> {
        sys::SHUTDOWNS.with(|s| s.borrow().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    use std::thread::{Scope, ScopedJoinHandle};
    use std::time::Duration;

    /// What a call on another task did: its result, how long it took, its
    /// writes and its shutdowns.
    struct Done<T> {
        ret: T,
        took: Duration,
        writes: Vec<c_int>,
        shutdowns: Vec<(c_int, c_int)>,
    }

    /// `f` on another task (the ASIC result task's share submit).
    fn spawn<'scope, T: Send + 'scope>(
        scope: &'scope Scope<'scope, '_>,
        f: impl FnOnce() -> T + Send + 'scope,
    ) -> ScopedJoinHandle<'scope, Done<T>> {
        scope.spawn(|| {
            let start = std::time::Instant::now();
            let ret = f();
            Done {
                ret,
                took: start.elapsed(),
                writes: writes(),
                shutdowns: shutdowns(),
            }
        })
    }

    #[test]
    fn a_failed_submit_shuts_the_socket_down_once_it_is_ours() {
        let t = Transport::new(Kind::Tcp);
        let conn = connected(&t);
        assert_ne!(conn, 0);
        // a share waits until its deadline, other writes the transport's
        // timeout
        let deadline = now_us() + 2_000_000;
        assert_eq!(t.submit(b"share", conn, deadline), -EAGAIN);
        assert_eq!(t.send(b"setup"), -EAGAIN);
        let w = writes();
        assert!((1900..=2000).contains(&w[0]), "{w:?}");
        assert_eq!(w[1], IO_TIMEOUT_MS);

        // the reader's read fails, its task reconnects; no more shares go
        // to the connection
        assert!(t.abort(conn));
        assert_eq!(shutdowns(), [(7, SHUT_RDWR)]);
        assert_eq!(t.submit(b"share", conn, deadline), -ENOTCONN);
        assert_eq!(writes().len(), 2);
        assert!(!t.abort(conn));
        t.close();
        assert_eq!(shutdowns().len(), 2);

        // a new connection (maybe on the same socket number): a share for
        // the old one is not sent on it, and its failure leaves it alone
        let new = connected(&t);
        assert_ne!(new, conn);
        assert_eq!(t.submit(b"share", conn, deadline), -ENOTCONN);
        assert!(!t.abort(conn));
        assert_eq!(writes().len(), 2);
        assert_eq!(shutdowns().len(), 2);
        t.close();
        assert!(!t.abort(new));
    }

    #[test]
    fn a_share_does_not_wait_for_a_connect() {
        let t = Transport::new(Kind::Tcp);
        let conn = connected(&t);
        std::thread::scope(|scope| {
            // the lock held (a write of the connection task): the share
            // waits for it until its deadline, and sends nothing
            let s = t.lock();
            let d = spawn(scope, || t.submit(b"share", conn, now_us() + 50_000));
            let d = d.join().unwrap();
            assert_eq!(d.ret, -EAGAIN);
            assert!(d.took >= Duration::from_millis(45), "{:?}", d.took);
            assert!(d.took < Duration::from_secs(1), "{:?}", d.took);
            assert!(d.writes.is_empty() && d.shutdowns.is_empty());
            let d = spawn(scope, || t.abort(conn)).join().unwrap();
            assert!(!d.ret);
            assert!(d.took >= Duration::from_millis(90), "{:?}", d.took);
            assert!(d.writes.is_empty() && d.shutdowns.is_empty());
            drop(s);

            // a reconnect starts (it holds the lock across the connect)
            // while the share waits for the lock: it waits no more
            let s = t.lock();
            let polls = t.polls.load(Ordering::Relaxed);
            let share = spawn(scope, || t.submit(b"share", conn, now_us() + 10_000_000));
            while t.polls.load(Ordering::Relaxed) == polls && !share.is_finished() {
                std::thread::sleep(Duration::from_millis(1));
            }
            // it waits for the lock (it did not return before)
            assert!(t.polls.load(Ordering::Relaxed) > polls);
            t.live.store(0, Ordering::Release);
            let d = share.join().unwrap();
            assert_eq!(d.ret, -ENOTCONN);
            assert!(d.took < Duration::from_secs(5), "{:?}", d.took);
            assert!(d.writes.is_empty() && d.shutdowns.is_empty());
            // started during the connect: at once
            let d = spawn(scope, || t.submit(b"share", conn, now_us() + 10_000_000));
            let d = d.join().unwrap();
            assert_eq!(d.ret, -ENOTCONN);
            assert!(d.took < Duration::from_secs(1), "{:?}", d.took);
            assert!(d.writes.is_empty() && d.shutdowns.is_empty());
            drop(s);
        });
        assert!(writes().is_empty());
        assert!(shutdowns().is_empty());
    }
}
