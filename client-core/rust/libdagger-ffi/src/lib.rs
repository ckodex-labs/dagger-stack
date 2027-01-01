//! Zone Z2: Full 34-symbol thread-safe C11 FFI boundary (`libdagger-ffi`) implementing
//! `specs/abi/dagger.h` (`LIBDAGGER_1.0` + additive `LIBDAGGER_1.2` Leased Scope).
//!
//! All `extern "C"` entrypoints are wrapped in `std::panic::catch_unwind`, validate
//! `struct_size` + `flags == 0`, enforce CKODEX CNSA 2.0 + FIPS 140-3 POST fail-closed
//! invariants, retain secret plaintext in `Zeroizing<Vec<u8>>` cleared on release/close,
//! synchronize per-client state via `Mutex`, and execute real HTTP/1.1 loopback
//! (`http://127.0.0.1`), Unix domain socket (`unix://`), and CNSA 2.0 TLS 1.3 (`tls://` /
//! `https://`) GraphQL sessions alongside POSIX pipe-backed `dagger_client_poll_fd`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock, Weak};

use libdagger_adapters::{
    CancelObserver, Cnsa2TlsProfile, DeterministicAirgapAdapter, HttpCancel, LiveScope,
    LoopbackSessionClient, MlDsa87Signer, RESET_EVIDENCE_CONTEXT, SignedScopeReceipt,
    TlsEngineConfig, TlsSessionClient, UnixSessionClient, parse_reset_authorities,
    validate_jwks_structured, verify_offline_artifact_files_for_profile,
};
use libdagger_domain::{
    BootInputs, BudgetDimension, CacheTrustTier, CancelCause, CancelLevel, CapabilityLease,
    CryptoFipsPort, DomainError, LeaseKind, MerkleFlightRecorder, QueryBuilder, ResetEvidence,
    SECRET_MAX_BYTES, ScopeAttenuation, ScopeBudget, ScopeError, ScopeLeaseConfig, ScopePhase,
    ShutdownPhase, ShutdownPlan, TraceContext, TraceExportMeta, derive_secret_cache_key,
    sha384_hex, validate_secret_spec,
};
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

pub const DAGGER_ABI_VERSION_WORD: u32 = (1 << 16) | (2 << 8);
#[cfg(unix)]
use libdagger_adapters::CANCEL_POLL_SLICE;

const MAX_OPTIONS_STRUCT_SIZE: usize = 4096;
const MAX_PENDING_SUBMITS: usize = 4096;
const MAX_QUEUED_SUBMIT_QUERY_BYTES: usize = 64 * 1024 * 1024;
const MAX_PENDING_EVENT_BYTES: usize = 64 * 1024 * 1024;

const CRYPTO_PROFILE_CNSA2_STRICT: i32 = 1;
const CRYPTO_PROFILE_CNSA2_TRANSITIONAL_X509: i32 = 2;

static DEBUG_MODULE_NAME_CSTR: &[u8] = b"AWS-LC (non-FIPS debug build)\0";
static LIVE_FIPS_MODULE_NAME: OnceLock<CString> = OnceLock::new();
static RESET_AUTHORITIES: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
static EMPTY_CSTR: &[u8] = b"\0";

/// Global client registry preventing UAF and double-close on raw `*mut DaggerClient` handles.
/// Lock ordering DAG: `CLIENT_REGISTRY` -> `worker` -> `inner` (worker only ever locks `inner`).
static CLIENT_REGISTRY: LazyLock<Mutex<HashMap<usize, Arc<DaggerClient>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Global scope registry preventing UAF, double-free, and foreign pointer dereference
/// on raw `*mut DaggerScope` handles.
static SCOPE_REGISTRY: LazyLock<Mutex<HashMap<usize, Arc<DaggerScope>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn acquire_scope(ptr: *const DaggerScope) -> Option<Arc<DaggerScope>> {
    if !is_valid_ptr(ptr) {
        return None;
    }
    let reg = SCOPE_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    reg.get(&(ptr as usize)).cloned()
}

/// Global cancel-token registry preventing cross-library/foreign/freed pointer dereference.
static CANCEL_TOKEN_REGISTRY: LazyLock<Mutex<HashMap<usize, Arc<AtomicBool>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Monotonic identifier ensuring `DaggerCancelToken` is non-ZST so every heap allocation
/// gets a distinct address and never collides in `CANCEL_TOKEN_REGISTRY`.
static NEXT_TOKEN_ID: AtomicU64 = AtomicU64::new(1);

fn acquire_client(ptr: *const DaggerClient) -> Option<Arc<DaggerClient>> {
    if !is_valid_ptr(ptr) {
        return None;
    }
    let reg = CLIENT_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    reg.get(&(ptr as usize)).cloned()
}

fn resolve_cancel_token(
    ptr: *const DaggerCancelToken,
) -> Result<Option<Arc<AtomicBool>>, DaggerStatus> {
    if ptr.is_null() {
        return Ok(None);
    }
    if !is_valid_ptr(ptr) {
        return Err(DaggerStatus::ErrInvalidArg);
    }
    let reg = CANCEL_TOKEN_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    reg.get(&(ptr as usize))
        .cloned()
        .map(Some)
        .ok_or(DaggerStatus::ErrInvalidArg)
}

#[cfg(all(unix, not(target_os = "linux")))]
const F_SETFD: c_int = 2;
#[cfg(any(all(unix, not(target_os = "linux")), all(unix, test)))]
const FD_CLOEXEC: c_int = 1;
#[cfg(unix)]
const F_GETFL: c_int = 3;
#[cfg(unix)]
const F_SETFL: c_int = 4;

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
const O_NONBLOCK: c_int = 0x0004;

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
const SOL_SOCKET: c_int = 0xffff;

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
const SO_ERROR: c_int = 0x1007;

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
const EINPROGRESS: c_int = 36;

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
type NfdsT = u32;

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
#[repr(C)]
struct SockAddrUn {
    sun_len: u8,
    sun_family: u8,
    sun_path: [u8; 104],
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
compile_error!("unsupported Unix target for libdagger-ffi socket ABI constants");

#[cfg(target_os = "linux")]
const O_NONBLOCK: c_int = 0x0800;

#[cfg(target_os = "linux")]
const SOL_SOCKET: c_int = 1;

#[cfg(target_os = "linux")]
const SO_ERROR: c_int = 4;

#[cfg(target_os = "linux")]
const SO_PEERCRED: c_int = 17;

#[cfg(target_os = "linux")]
#[repr(C)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[cfg(target_os = "linux")]
const EINPROGRESS: c_int = 115;

#[cfg(target_os = "linux")]
type NfdsT = usize;

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockAddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

#[cfg(unix)]
const AF_UNIX: c_int = 1;
#[cfg(unix)]
const SOCK_STREAM: c_int = 1;
#[cfg(target_os = "linux")]
const SOCK_CLOEXEC: c_int = 0x80000;
#[cfg(target_os = "linux")]
const O_CLOEXEC: c_int = 0x80000;
#[cfg(unix)]
const POLLOUT: i16 = 0x0004;

#[cfg(unix)]
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[cfg(unix)]
unsafe extern "C" {
    #[cfg(not(target_os = "linux"))]
    fn pipe(fds: *mut c_int) -> c_int;
    #[cfg(target_os = "linux")]
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn socket(domain: c_int, sock_type: c_int, protocol: c_int) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: c_int) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn geteuid() -> u32;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    fn getpeereid(fd: c_int, euid: *mut u32, egid: *mut u32) -> c_int;
}

#[cfg(unix)]
struct OwnedFdGuard(c_int);

#[cfg(unix)]
impl OwnedFdGuard {
    fn fd(&self) -> c_int {
        self.0
    }

    fn into_raw(mut self) -> c_int {
        let fd = self.0;
        self.0 = -1;
        fd
    }
}

#[cfg(unix)]
impl Drop for OwnedFdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            let _ = unsafe { close(self.0) };
        }
    }
}

#[cfg(unix)]
fn connect_unix_bounded(
    socket_path: &std::path::Path,
    deadline: Option<std::time::Instant>,
    fallback_timeout: std::time::Duration,
    cancel: HttpCancel<'_>,
) -> Result<std::os::unix::net::UnixStream, DomainError> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    if cancel.is_cancelled() {
        return Err(DomainError::Cancelled);
    }
    let path_bytes = socket_path.as_os_str().as_bytes();
    if path_bytes.contains(&0) {
        return Err(DomainError::InvalidArgument(
            "unix socket path contains interior NUL byte".to_string(),
        ));
    }
    let mut addr: SockAddrUn = unsafe { std::mem::zeroed() };
    if path_bytes.len() >= addr.sun_path.len() {
        return Err(DomainError::InvalidArgument(format!(
            "unix socket path exceeds {} bytes",
            addr.sun_path.len() - 1
        )));
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        addr.sun_len = std::mem::size_of::<SockAddrUn>() as u8;
        addr.sun_family = AF_UNIX as u8;
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        addr.sun_family = AF_UNIX as u16;
    }
    addr.sun_path[..path_bytes.len()].copy_from_slice(path_bytes);

    #[cfg(target_os = "linux")]
    let raw_fd = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    #[cfg(not(target_os = "linux"))]
    let raw_fd = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
    if raw_fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(DomainError::Io(format!(
            "socket unix://{}: {e}",
            socket_path.display()
        )));
    }
    let guard = OwnedFdGuard(raw_fd);
    #[cfg(not(target_os = "linux"))]
    if unsafe { fcntl(guard.fd(), F_SETFD, FD_CLOEXEC) } == -1 {
        let e = std::io::Error::last_os_error();
        return Err(DomainError::Io(format!(
            "fcntl F_SETFD FD_CLOEXEC unix://{}: {e}",
            socket_path.display()
        )));
    }
    let orig_flags = unsafe { fcntl(guard.fd(), F_GETFL) };
    if orig_flags < 0 {
        let e = std::io::Error::last_os_error();
        return Err(DomainError::Io(format!(
            "fcntl F_GETFL unix://{}: {e}",
            socket_path.display()
        )));
    }
    if unsafe { fcntl(guard.fd(), F_SETFL, orig_flags | O_NONBLOCK) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(DomainError::Io(format!(
            "fcntl F_SETFL O_NONBLOCK unix://{}: {e}",
            socket_path.display()
        )));
    }

    let addr_len = std::mem::size_of::<SockAddrUn>() as u32;
    loop {
        if cancel.is_cancelled() {
            return Err(DomainError::Cancelled);
        }
        let remaining = deadline
            .map(|dl| dl.saturating_duration_since(std::time::Instant::now()))
            .unwrap_or(fallback_timeout);
        if remaining.is_zero() {
            return Err(DomainError::Io(format!(
                "connect unix://{}: timed out",
                socket_path.display()
            )));
        }
        let rc = unsafe { connect(guard.fd(), (&addr as *const SockAddrUn).cast(), addr_len) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        let errno = err.raw_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == std::io::ErrorKind::WouldBlock {
            std::thread::sleep(std::time::Duration::from_millis(10).min(remaining));
            continue;
        }
        if errno == Some(EINPROGRESS) {
            loop {
                if cancel.is_cancelled() {
                    return Err(DomainError::Cancelled);
                }
                let rem = deadline
                    .map(|dl| dl.saturating_duration_since(std::time::Instant::now()))
                    .unwrap_or(fallback_timeout);
                if rem.is_zero() {
                    return Err(DomainError::Io(format!(
                        "connect unix://{}: timed out",
                        socket_path.display()
                    )));
                }
                let wait_ms = rem
                    .min(CANCEL_POLL_SLICE)
                    .as_millis()
                    .clamp(1, c_int::MAX as u128) as c_int;
                let mut pfd = PollFd {
                    fd: guard.fd(),
                    events: POLLOUT,
                    revents: 0,
                };
                let prc = unsafe { poll(&mut pfd, 1 as NfdsT, wait_ms) };
                if prc < 0 {
                    let pe = std::io::Error::last_os_error();
                    if pe.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(DomainError::Io(format!(
                        "poll unix://{}: {pe}",
                        socket_path.display()
                    )));
                }
                if prc == 0 {
                    continue;
                }
                let mut so_err: c_int = 0;
                let mut opt_len = std::mem::size_of::<c_int>() as u32;
                if unsafe {
                    getsockopt(
                        guard.fd(),
                        SOL_SOCKET,
                        SO_ERROR,
                        (&mut so_err as *mut c_int).cast(),
                        &mut opt_len,
                    )
                } != 0
                {
                    let ge = std::io::Error::last_os_error();
                    return Err(DomainError::Io(format!(
                        "getsockopt SO_ERROR unix://{}: {ge}",
                        socket_path.display()
                    )));
                }
                if so_err != 0 {
                    let ce = std::io::Error::from_raw_os_error(so_err);
                    return Err(DomainError::Io(format!(
                        "connect unix://{}: {ce}",
                        socket_path.display()
                    )));
                }
                break;
            }
            break;
        }
        return Err(DomainError::Io(format!(
            "connect unix://{}: {err}",
            socket_path.display()
        )));
    }

    if unsafe { fcntl(guard.fd(), F_SETFL, orig_flags & !O_NONBLOCK) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(DomainError::Io(format!(
            "fcntl restore blocking unix://{}: {e}",
            socket_path.display()
        )));
    }
    verify_unix_peer_uid(guard.fd(), socket_path)?;
    Ok(unsafe { std::os::unix::net::UnixStream::from_raw_fd(guard.into_raw()) })
}

#[cfg(unix)]
fn verify_unix_peer_uid(fd: c_int, socket_path: &std::path::Path) -> Result<(), DomainError> {
    let my_euid = unsafe { geteuid() };
    #[cfg(target_os = "linux")]
    {
        let mut cred = UCred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<UCred>() as u32;
        let rc = unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                SO_PEERCRED,
                (&mut cred as *mut UCred).cast(),
                &mut len,
            )
        };
        if rc != 0 || len != std::mem::size_of::<UCred>() as u32 {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "unix://{} peer credential verification failed (SO_PEERCRED)",
                socket_path.display()
            )));
        }
        if cred.uid != my_euid && cred.uid != 0 {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "unix://{} peer uid {} does not match caller euid {my_euid} or root",
                socket_path.display(),
                cred.uid
            )));
        }
        Ok(())
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let mut peer_uid: u32 = 0;
        let mut peer_gid: u32 = 0;
        let rc = unsafe { getpeereid(fd, &mut peer_uid, &mut peer_gid) };
        if rc != 0 {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "unix://{} peer credential verification failed (getpeereid)",
                socket_path.display()
            )));
        }
        if peer_uid != my_euid && peer_uid != 0 {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "unix://{} peer uid {peer_uid} does not match caller euid {my_euid} or root",
                socket_path.display()
            )));
        }
        Ok(())
    }
}

#[cfg(windows)]
unsafe extern "C" {
    fn _pipe(fds: *mut c_int, psize: u32, textmode: c_int) -> c_int;
    fn _read(fd: c_int, buf: *mut c_void, count: u32) -> c_int;
    fn _write(fd: c_int, buf: *const c_void, count: u32) -> c_int;
    fn _close(fd: c_int) -> c_int;
    fn _get_osfhandle(fd: c_int) -> isize;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn PeekNamedPipe(
        h: *mut c_void,
        lp_buf: *mut c_void,
        n_buf_size: u32,
        lp_bytes_read: *mut u32,
        lp_total_bytes_avail: *mut u32,
        lp_bytes_left: *mut u32,
    ) -> i32;
    fn CreateEventW(
        lp_event_attributes: *mut c_void,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> *mut c_void;
    fn SetEvent(h_event: *mut c_void) -> i32;
    fn ResetEvent(h_event: *mut c_void) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

#[cfg(all(unix, not(target_os = "linux")))]
unsafe fn set_nonblocking(fd: c_int) -> bool {
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        return false;
    }
    unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 }
}

#[cfg(unix)]
unsafe fn sys_pipe(fds: *mut c_int) -> c_int {
    #[cfg(target_os = "linux")]
    {
        unsafe { pipe2(fds, O_NONBLOCK | O_CLOEXEC) }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if unsafe { pipe(fds) } != 0 {
            return -1;
        }
        let read_fd = unsafe { *fds };
        let write_fd = unsafe { *fds.add(1) };
        if unsafe { fcntl(read_fd, F_SETFD, FD_CLOEXEC) } == -1
            || unsafe { fcntl(write_fd, F_SETFD, FD_CLOEXEC) } == -1
            || !unsafe { set_nonblocking(read_fd) }
            || !unsafe { set_nonblocking(write_fd) }
        {
            unsafe {
                close(read_fd);
                close(write_fd);
                *fds = -1;
                *fds.add(1) = -1;
            }
            return -1;
        }
        0
    }
}

#[cfg(windows)]
unsafe fn sys_pipe(fds: *mut c_int) -> c_int {
    const O_BINARY: c_int = 0x8000;
    unsafe { _pipe(fds, 4096, O_BINARY) }
}

#[cfg(unix)]
unsafe fn sys_write_wake_byte(fd: c_int) -> bool {
    let wake: u8 = 1;
    loop {
        let rc = unsafe { write(fd, (&wake as *const u8).cast::<c_void>(), 1) };
        if rc == 1 {
            return true;
        }
        if rc == -1 {
            let kind = std::io::Error::last_os_error().kind();
            if kind == std::io::ErrorKind::Interrupted {
                continue;
            }
            if kind == std::io::ErrorKind::WouldBlock {
                // Pipe already holds unread wake data.
                return true;
            }
        }
        return false;
    }
}

#[cfg(windows)]
unsafe fn sys_write_wake_byte(fd: c_int) -> bool {
    let wake: u8 = 1;
    // Level-triggered: at most one wake byte is ever in the 4096-byte _pipe.
    unsafe { _write(fd, (&wake as *const u8).cast::<c_void>(), 1) == 1 }
}

#[cfg(unix)]
unsafe fn sys_drain_all_nonblocking(fd: c_int) {
    if fd < 0 {
        return;
    }
    let mut buf = [0u8; 64];
    loop {
        let rc = unsafe { read(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
        if rc > 0 {
            continue;
        }
        if rc == -1 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
}

#[cfg(windows)]
unsafe fn sys_drain_all_nonblocking(fd: c_int) {
    if fd < 0 {
        return;
    }
    let handle = unsafe { _get_osfhandle(fd) };
    if handle == -1isize {
        return;
    }
    let mut buf = [0u8; 64];
    loop {
        let mut avail: u32 = 0;
        let ok = unsafe {
            PeekNamedPipe(
                handle as *mut c_void,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut avail,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || avail == 0 {
            break;
        }
        let to_read = avail.min(buf.len() as u32);
        let rc = unsafe { _read(fd, buf.as_mut_ptr().cast::<c_void>(), to_read) };
        if rc <= 0 {
            break;
        }
    }
}

#[cfg(unix)]
unsafe fn sys_close(fd: c_int) -> c_int {
    unsafe { close(fd) }
}

#[cfg(windows)]
unsafe fn sys_close(fd: c_int) -> c_int {
    unsafe { _close(fd) }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaggerStatus {
    Ok = 0,
    ErrInvalidArg = 1,
    ErrStructSize = 2,
    ErrUnknownFlags = 3,
    ErrFipsPostFailed = 4,
    ErrCryptoPolicyViolation = 5,
    ErrSecretTooLarge = 6,
    ErrSecretUriInvalid = 7,
    ErrSpiffeUnavailable = 8,
    ErrOidcForbidden = 9,
    ErrSlsaUnverified = 10,
    ErrCancelled = 11,
    ErrIo = 12,
    ErrInternal = 13,
    ErrScopeDraining = 14,
    ErrScopeBudgetExhausted = 15,
    ErrScopeQuarantined = 16,
    ErrScopeAuthorityViolation = 17,
}

#[repr(C)]
pub struct DaggerBytes {
    pub data: *const u8,
    pub len: usize,
}

#[repr(C)]
pub struct DaggerFipsInfo {
    pub fips_version: u32,
    pub post_verified: bool,
    pub active_profile: c_int,
    pub module_name: *const c_char,
}

#[repr(C)]
pub struct DaggerInitOptions {
    pub struct_size: usize,
    pub flags: u64,
    pub crypto_profile: c_int,
    pub require_fips_post: bool,
    pub simulate_post_failure: bool,
    pub trusted_root_path: *const c_char,
}

#[repr(C)]
pub struct DaggerClientOptions {
    pub struct_size: usize,
    pub flags: u64,
    pub engine_uri: *const c_char,
    pub spiffe_socket_path: *const c_char,
    pub ca_pem_path: *const c_char,
    pub oidc_jwks_path: *const c_char,
    pub allow_private_network_issuer: bool,
}

#[repr(C)]
pub struct DaggerSecretOptions {
    pub struct_size: usize,
    pub flags: u64,
    pub provider_uri: *const c_char,
    pub cache_key: *const c_char,
    pub plaintext: *const u8,
    pub plaintext_len: usize,
}

#[repr(C)]
pub struct DaggerVerifyOptions {
    pub struct_size: usize,
    pub flags: u64,
    pub artifact_digest_ref: *const c_char,
    pub bundle_path: *const c_char,
    pub trusted_root_path: *const c_char,
    pub require_offline: bool,
}

#[repr(C)]
pub struct DaggerEvent {
    pub request_id: u64,
    pub status: c_int,
    pub payload: DaggerBytes,
}

#[repr(C)]
pub struct DaggerScopeOptions {
    pub struct_size: usize,
    pub flags: u64,
    pub lease_id: *const c_char,
    pub scope_urn: *const c_char,
    pub capability_lock_sha384: *const c_char,
    pub policy_bundle_sha384: *const c_char,
    pub reset_evidence_json: *const c_char,
    pub deadline_ms: u64,
    pub evidence_deadline_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub budget_wall_ms: u64,
    pub budget_output_bytes: u64,
    pub budget_steps: u32,
    pub budget_checkpoints: u32,
    pub budget_branches: u32,
    pub allowed_pool: c_int,
    pub last_shutdown_cause: c_int,
    pub allow_network: bool,
}

#[repr(C)]
pub struct DaggerScopeDeriveOptions {
    pub struct_size: usize,
    pub flags: u64,
    pub child_lease_id: *const c_char,
    pub child_scope_urn: *const c_char,
    pub deadline_ms: u64,
    pub evidence_deadline_ms: u64,
    pub budget_wall_ms: u64,
    pub budget_output_bytes: u64,
    pub budget_steps: u32,
    pub budget_checkpoints: u32,
    pub budget_branches: u32,
    pub allowed_pool: c_int,
    pub allow_network: bool,
}

#[repr(C)]
pub struct DaggerScopeShutdownOptions {
    pub struct_size: usize,
    pub flags: u64,
    pub shutdown_deadline_ms: u64,
    pub settle_ms: u64,
    pub cancel_ms: u64,
    pub abort_ms: u64,
    pub finalize_ms: u64,
    pub release_ms: u64,
}

#[repr(C)]
pub struct DaggerScopeStatus {
    pub phase: c_int,
    pub first_cause: c_int,
    pub effective_cause: c_int,
    pub cancel_level: c_int,
    pub deadline_remaining_ms: u64,
    pub budget_wall_ms_remaining: u64,
    pub budget_output_bytes_remaining: u64,
    pub budget_steps_remaining: u32,
    pub heartbeat_missed: u32,
    pub open_children: u32,
    pub cancelled: bool,
}

pub struct DaggerScope {
    inner: Arc<LiveScope>,
    signer: Arc<MlDsa87Signer>,
    recorder: Arc<Mutex<MerkleFlightRecorder>>,
    authority_pool: CacheTrustTier,
    allow_network: bool,
    capability_lock_sha384: String,
    policy_bundle_sha384: String,
    evidence_deadline_ms: u64,
}

pub type DaggerEvalCompleteCb =
    Option<extern "C" fn(*mut c_void, c_int, DaggerBytes, *mut DaggerError)>;
pub type DaggerLogCb = Option<extern "C" fn(*mut c_void, *const u8, usize)>;

pub struct DaggerError {
    msg: CString,
}

const REDACTED_MARKER: &str = "[REDACTED:secret]";

const MAX_CLIENT_RETAINED_SECRET_BYTES: usize = 16 * 1024 * 1024;

struct TrackedSecret {
    bytes: Zeroizing<Vec<u8>>,
    counter: Arc<AtomicUsize>,
}

impl Drop for TrackedSecret {
    fn drop(&mut self) {
        let len = self.bytes.len();
        if len > 0 {
            self.bytes.zeroize();
            let _ = self
                .counter
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some(cur.saturating_sub(len))
                });
        }
    }
}

fn try_reserve_secret_bytes(counter: &AtomicUsize, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            let next = cur.checked_add(len)?;
            (next <= MAX_CLIENT_RETAINED_SECRET_BYTES).then_some(next)
        })
        .is_ok()
}

struct StoredSecret {
    plaintext: Arc<TrackedSecret>,
}

/// Single-pass left-to-right secret redactor. Never re-scans emitted redaction markers,
/// guaranteeing O(N) output length bounded by `msg.len() * REDACTED_MARKER.len()`.
fn scrub_with_patterns(msg: &str, patterns: &[&str]) -> String {
    if msg.is_empty() || patterns.is_empty() {
        return msg.to_string();
    }
    let mut out = String::with_capacity(msg.len());
    let mut pos = 0usize;
    while pos < msg.len() {
        let rest = &msg[pos..];
        let mut matched_len = 0usize;
        for pat in patterns {
            if !pat.is_empty() && rest.starts_with(pat) && pat.len() > matched_len {
                matched_len = pat.len();
            }
        }
        if matched_len > 0 {
            out.push_str(REDACTED_MARKER);
            pos += matched_len;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn collect_unique_patterns<'a>(
    active_secrets: &'a HashMap<u64, StoredSecret>,
    job_snapshot: &'a [Arc<TrackedSecret>],
) -> Vec<&'a str> {
    let mut patterns: Vec<&'a str> =
        Vec::with_capacity(active_secrets.len().saturating_add(job_snapshot.len()));
    for secret in active_secrets.values() {
        if !secret.plaintext.bytes.is_empty()
            && let Ok(s) = std::str::from_utf8(&secret.plaintext.bytes)
        {
            patterns.push(s);
        }
    }
    for raw in job_snapshot {
        if !raw.bytes.is_empty()
            && let Ok(s) = std::str::from_utf8(&raw.bytes)
        {
            patterns.push(s);
        }
    }
    patterns.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    patterns.dedup();
    patterns
}

fn scrub_client_error_with_snapshot(
    client: &DaggerClient,
    msg: String,
    snapshot: &[Arc<TrackedSecret>],
) -> String {
    if let Ok(inner) = client.inner.lock() {
        let patterns = collect_unique_patterns(&inner.secrets, snapshot);
        return scrub_with_patterns(&msg, &patterns);
    }
    let empty = HashMap::new();
    let patterns = collect_unique_patterns(&empty, snapshot);
    scrub_with_patterns(&msg, &patterns)
}

pub struct DaggerHandle {
    id: u64,
    client_inner: Weak<Mutex<ClientInner>>,
}

pub struct DaggerCancelToken {
    _id: u64,
}

pub struct DaggerQueryBuilder {
    inner: QueryBuilder,
}

struct PendingEvent {
    request_id: u64,
    status: c_int,
    payload: Vec<u8>,
    is_submit: bool,
}

const MAX_PENDING_EVENTS: usize = 4096;
const MAX_REGISTERED_SECRETS: usize = 1024;

struct AsyncSubmitJob {
    request_id: u64,
    engine_uri: String,
    ca_pem_path: Option<String>,
    active_profile: Cnsa2TlsProfile,
    query: String,
    session_token: Zeroizing<String>,
    timeout: Option<std::time::Duration>,
    cancel: Option<Arc<AtomicBool>>,
    secret_snapshot: Arc<Vec<Arc<TrackedSecret>>>,
}

struct WorkerSlot {
    closed: bool,
    handle: Option<std::thread::JoinHandle<()>>,
}

struct ClientInner {
    next_request_id: u64,
    pending_events: VecDeque<PendingEvent>,
    pending_event_bytes: usize,
    submit_queue: VecDeque<AsyncSubmitJob>,
    queued_submit_bytes: usize,
    in_flight_submits: usize,
    closing: bool,
    evicted_events: u64,
    secrets: HashMap<u64, StoredSecret>,
    secret_snapshot: Arc<Vec<Arc<TrackedSecret>>>,
    retained_secret_bytes: Arc<AtomicUsize>,
    explicit_session_token: Option<Zeroizing<String>>,
    explicit_timeout: Option<std::time::Duration>,
    pipe_write_fd: c_int,
    #[cfg(windows)]
    wait_handle: isize,
}

#[cfg(any(windows, test))]
fn should_reset_windows_wait_handle(inner: &ClientInner) -> bool {
    #[cfg(windows)]
    {
        inner.pending_events.is_empty() && !inner.closing && inner.wait_handle != 0
    }
    #[cfg(not(windows))]
    {
        inner.pending_events.is_empty() && !inner.closing
    }
}

impl ClientInner {
    fn rebuild_secret_snapshot(&mut self) {
        let mut snaps: Vec<Arc<TrackedSecret>> = self
            .secrets
            .values()
            .filter(|s| !s.plaintext.bytes.is_empty())
            .map(|s| Arc::clone(&s.plaintext))
            .collect();
        snaps.sort_unstable_by(|a, b| {
            b.bytes
                .len()
                .cmp(&a.bytes.len())
                .then_with(|| a.bytes.as_slice().cmp(b.bytes.as_slice()))
        });
        snaps.dedup_by(|a, b| a.bytes.as_slice() == b.bytes.as_slice());
        self.secret_snapshot = Arc::new(snaps);
    }
}

impl DaggerClient {
    fn secret_snapshot(&self) -> Arc<Vec<Arc<TrackedSecret>>> {
        self.inner
            .lock()
            .map(|inner| Arc::clone(&inner.secret_snapshot))
            .unwrap_or_else(|e| Arc::clone(&e.into_inner().secret_snapshot))
    }
}

pub struct DaggerClient {
    engine_uri: String,
    ca_pem_path: Option<String>,
    active_profile: Cnsa2TlsProfile,
    pipe_read_fd: c_int,
    #[cfg(windows)]
    wait_handle: isize,
    shutdown_cancel: Arc<AtomicBool>,
    inner: Arc<Mutex<ClientInner>>,
    job_cv: Arc<Condvar>,
    worker: Mutex<WorkerSlot>,
}

impl Drop for DaggerClient {
    fn drop(&mut self) {
        let write_fd = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inner.secrets.clear();
            inner.secret_snapshot = Arc::new(Vec::new());
            inner.pending_events.clear();
            inner.pending_event_bytes = 0;
            let fd = inner.pipe_write_fd;
            inner.pipe_write_fd = -1;
            #[cfg(windows)]
            {
                inner.wait_handle = 0;
            }
            fd
        };
        if self.pipe_read_fd >= 0 {
            // SAFETY: Valid fd owned by `DaggerClient`, closed only after all `Arc` callers finish.
            unsafe { sys_close(self.pipe_read_fd) };
        }
        if write_fd >= 0 {
            // SAFETY: Valid fd owned by `DaggerClient`, closed only after all `Arc` callers finish.
            unsafe { sys_close(write_fd) };
        }
        #[cfg(windows)]
        if self.wait_handle != 0 {
            let _ = unsafe { CloseHandle(self.wait_handle as *mut c_void) };
        }
    }
}

fn enqueue_pending_event(inner: &mut ClientInner, ev: PendingEvent) -> bool {
    if inner.pipe_write_fd < 0 {
        return false;
    }
    let ev_bytes = ev.payload.len();
    if ev_bytes > MAX_PENDING_EVENT_BYTES {
        return false;
    }
    let was_empty = inner.pending_events.is_empty();
    let legacy_limit = MAX_PENDING_EVENTS.saturating_sub(
        inner
            .submit_queue
            .len()
            .saturating_add(inner.in_flight_submits),
    );
    if legacy_limit == 0 {
        return false;
    }
    while inner.pending_events.len() >= legacy_limit
        || inner.pending_event_bytes.saturating_add(ev_bytes) > MAX_PENDING_EVENT_BYTES
    {
        let Some(evict_idx) = inner.pending_events.iter().position(|e| !e.is_submit) else {
            return false;
        };
        if let Some(removed) = inner.pending_events.remove(evict_idx) {
            inner.pending_event_bytes = inner
                .pending_event_bytes
                .saturating_sub(removed.payload.len());
        }
        inner.evicted_events = inner.evicted_events.saturating_add(1);
    }
    let needed = inner
        .pending_events
        .len()
        .saturating_add(1)
        .saturating_add(inner.submit_queue.len())
        .saturating_add(inner.in_flight_submits);
    if inner
        .pending_events
        .try_reserve(needed.saturating_sub(inner.pending_events.len()))
        .is_err()
    {
        return false;
    }
    inner.pending_event_bytes = inner.pending_event_bytes.saturating_add(ev_bytes);
    inner.pending_events.push_back(ev);
    if was_empty {
        if !unsafe { sys_write_wake_byte(inner.pipe_write_fd) } {
            if let Some(popped) = inner.pending_events.pop_back() {
                inner.pending_event_bytes = inner
                    .pending_event_bytes
                    .saturating_sub(popped.payload.len());
            }
            return false;
        }
        #[cfg(windows)]
        if inner.wait_handle != 0 {
            let _ = unsafe { SetEvent(inner.wait_handle as *mut c_void) };
        }
    }
    true
}

/// Enqueues a terminal event for an accepted `dagger_eval_submit` job without evicting
/// any existing submit event. Enforces `MAX_PENDING_EVENT_BYTES` by evicting oldest
/// non-submit events first, and downgrading to a bounded error payload if still over cap.
fn enqueue_pending_event_no_evict(inner: &mut ClientInner, mut ev: PendingEvent) {
    while inner.pending_event_bytes.saturating_add(ev.payload.len()) > MAX_PENDING_EVENT_BYTES {
        let Some(evict_idx) = inner.pending_events.iter().position(|e| !e.is_submit) else {
            break;
        };
        if let Some(removed) = inner.pending_events.remove(evict_idx) {
            inner.pending_event_bytes = inner
                .pending_event_bytes
                .saturating_sub(removed.payload.len());
        }
        inner.evicted_events = inner.evicted_events.saturating_add(1);
    }
    if inner.pending_event_bytes.saturating_add(ev.payload.len()) > MAX_PENDING_EVENT_BYTES {
        const OVER_BUDGET_MSG: &[u8] = b"dagger_eval_submit: pending event byte budget exceeded";
        ev.status = DaggerStatus::ErrIo as c_int;
        ev.payload = if inner
            .pending_event_bytes
            .saturating_add(OVER_BUDGET_MSG.len())
            <= MAX_PENDING_EVENT_BYTES
        {
            OVER_BUDGET_MSG.to_vec()
        } else {
            Vec::new()
        };
    }
    let was_empty = inner.pending_events.is_empty();
    inner.pending_event_bytes = inner.pending_event_bytes.saturating_add(ev.payload.len());
    inner.pending_events.push_back(ev);
    if was_empty && inner.pipe_write_fd >= 0 {
        let _ = unsafe { sys_write_wake_byte(inner.pipe_write_fd) };
        #[cfg(windows)]
        if inner.wait_handle != 0 {
            let _ = unsafe { SetEvent(inner.wait_handle as *mut c_void) };
        }
    }
}

/// Produces a structured, redacted error summary for async worker events without echoing
/// arbitrary upstream HTTP response bodies.
fn sanitize_async_error(
    err: &DomainError,
    active_secrets: &HashMap<u64, StoredSecret>,
    job_snapshot: &[Arc<TrackedSecret>],
) -> String {
    let msg = match err {
        DomainError::Cancelled => "request cancelled".to_string(),
        DomainError::CryptoPolicyViolation(_) => "crypto policy violation".to_string(),
        DomainError::InvalidArgument(_) => "invalid request argument".to_string(),
        DomainError::InvalidSecretUri(_) => "invalid secret URI".to_string(),
        DomainError::SecretTooLarge(_) => "secret exceeds maximum size".to_string(),
        DomainError::FipsPostFailed => "FIPS POST verification failed".to_string(),
        DomainError::SlsaUnverified(_) => "SLSA artifact verification failed".to_string(),
        DomainError::OidcForbidden(_) => "OIDC authentication forbidden".to_string(),
        DomainError::SpiffeUnavailable(_) => "SPIFFE identity unavailable".to_string(),
        DomainError::Io(_) => "dagger_eval_submit: session I/O failure".to_string(),
    };
    let patterns = collect_unique_patterns(active_secrets, job_snapshot);
    scrub_with_patterns(&msg, &patterns)
}

/// Validates the leading `struct_size` field of an extensible C options struct *before*
/// constructing a Rust shared reference `&T`.
unsafe fn validate_and_borrow_options<'a, T>(ptr: *const T) -> Result<&'a T, DaggerStatus> {
    if !is_valid_ptr(ptr) {
        return Err(DaggerStatus::ErrInvalidArg);
    }
    // SAFETY: Caller guarantees `ptr` is readable for at least `size_of::<usize>()` bytes
    // when non-null and aligned.
    let struct_size = unsafe { std::ptr::read(ptr.cast::<usize>()) };
    // SAFETY: Checks `struct_size >= size_of::<T>()`, upper bound, overflow, and zero tail.
    unsafe { validate_extensible_struct_size(ptr, struct_size)? };
    // SAFETY: `struct_size >= size_of::<T>()` has just been verified.
    Ok(unsafe { &*ptr })
}

/// Validates an extensible C options struct size:
/// rejects below `size_of::<T>()`, above `MAX_OPTIONS_STRUCT_SIZE`,
/// address overflow, or any non-zero byte past `size_of::<T>()`.
unsafe fn validate_extensible_struct_size<T>(
    ptr: *const T,
    struct_size: usize,
) -> Result<(), DaggerStatus> {
    let known = size_of::<T>();
    if struct_size < known || struct_size > MAX_OPTIONS_STRUCT_SIZE {
        return Err(DaggerStatus::ErrStructSize);
    }
    if ptr.cast::<u8>().addr().checked_add(struct_size).is_none() {
        return Err(DaggerStatus::ErrStructSize);
    }
    if struct_size > known {
        // SAFETY: Caller contract guarantees `ptr` is readable for `struct_size` bytes.
        let raw = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), struct_size) };
        if raw[known..struct_size].iter().any(|&b| b != 0) {
            return Err(DaggerStatus::ErrStructSize);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct GlobalFipsState {
    initialized: bool,
    post_verified: bool,
    fips_version: u32,
    active_profile: c_int,
}

static GLOBAL_FIPS: Mutex<GlobalFipsState> = Mutex::new(GlobalFipsState {
    initialized: false,
    post_verified: false,
    fips_version: 0,
    active_profile: CRYPTO_PROFILE_CNSA2_STRICT,
});

fn is_valid_ptr<T>(ptr: *const T) -> bool {
    !ptr.is_null() && ptr.is_aligned()
}

fn is_valid_mut_ptr<T>(ptr: *mut T) -> bool {
    !ptr.is_null() && ptr.is_aligned()
}

const MAX_GRAPHQL_QUERY_BYTES: usize = 64 * 1024 * 1024;

/// Converts a raw C pointer + length into a safe Rust slice.
/// Returns `Ok(&[])` when `len == 0` (even if `ptr` is null), avoiding Rust null-slice UB.
/// Returns `Err(DaggerStatus::ErrInvalidArg)` when `len > 0 && ptr.is_null()`,
/// `len > isize::MAX as usize`, or `ptr + len` overflows `usize`.
unsafe fn safe_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], DaggerStatus> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() || len > isize::MAX as usize || ptr.addr().checked_add(len).is_none() {
        return Err(DaggerStatus::ErrInvalidArg);
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` readable bytes when non-null and `len > 0`.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

unsafe fn set_err(err_out: *mut *mut DaggerError, msg: &str) {
    if !is_valid_mut_ptr(err_out) {
        return;
    }
    let clean = msg.replace('\0', " ");
    let cstr = CString::new(clean).unwrap_or_else(|_| c"error".to_owned());
    let boxed = Box::new(DaggerError { msg: cstr });
    // SAFETY: Caller passed a valid non-null, aligned `err_out` pointer.
    unsafe {
        *err_out = Box::into_raw(boxed);
    }
}

unsafe fn clear_err(err_out: *mut *mut DaggerError) {
    if is_valid_mut_ptr(err_out) {
        // SAFETY: Caller passed a valid non-null, aligned `err_out` pointer.
        unsafe {
            *err_out = std::ptr::null_mut();
        }
    }
}

unsafe fn cstr_opt<'a>(ptr: *const c_char) -> Result<Option<&'a str>, DaggerStatus> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: Caller contract guarantees NUL-terminated C string when non-null.
    match unsafe { CStr::from_ptr(ptr) }.to_str() {
        Ok(s) => Ok(Some(s)),
        Err(_) => Err(DaggerStatus::ErrInvalidArg),
    }
}

fn alloc_dagger_bytes(slice: &[u8]) -> DaggerBytes {
    let mut vec = Vec::with_capacity(slice.len() + 1);
    vec.extend_from_slice(slice);
    vec.push(0);
    let boxed: Box<[u8]> = vec.into_boxed_slice();
    let ptr = Box::into_raw(boxed) as *const u8;
    DaggerBytes {
        data: ptr,
        len: slice.len(),
    }
}

fn map_domain_error(err: &DomainError) -> DaggerStatus {
    match err {
        DomainError::InvalidArgument(_) => DaggerStatus::ErrInvalidArg,
        DomainError::InvalidSecretUri(_) => DaggerStatus::ErrSecretUriInvalid,
        DomainError::SecretTooLarge(_) => DaggerStatus::ErrSecretTooLarge,
        DomainError::CryptoPolicyViolation(_) => DaggerStatus::ErrCryptoPolicyViolation,
        DomainError::FipsPostFailed => DaggerStatus::ErrFipsPostFailed,
        DomainError::SlsaUnverified(_) => DaggerStatus::ErrSlsaUnverified,
        DomainError::OidcForbidden(_) => DaggerStatus::ErrOidcForbidden,
        DomainError::SpiffeUnavailable(_) => DaggerStatus::ErrSpiffeUnavailable,
        DomainError::Cancelled => DaggerStatus::ErrCancelled,
        DomainError::Io(_) => DaggerStatus::ErrIo,
    }
}

fn run_ffi<F>(f: F) -> c_int
where
    F: FnOnce() -> c_int,
{
    panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or(DaggerStatus::ErrInternal as c_int)
}

fn run_ffi_fd<F>(f: F) -> c_int
where
    F: FnOnce() -> c_int,
{
    panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn dagger_abi_version() -> u32 {
    DAGGER_ABI_VERSION_WORD
}

/// # Safety
/// `opts` and `err_out` must follow `specs/abi/dagger.h` pointer contracts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_init(
    opts: *const DaggerInitOptions,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        // SAFETY: Reads only leading `struct_size` before forming `&DaggerInitOptions`.
        let opts_ref = match unsafe { validate_and_borrow_options(opts) } {
            Ok(r) => r,
            Err(DaggerStatus::ErrStructSize) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_init: struct_size mismatch") };
                return DaggerStatus::ErrStructSize as c_int;
            }
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_init: options must not be NULL or misaligned",
                    )
                };
                return st as c_int;
            }
        };
        if opts_ref.flags != 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_init: unknown flags") };
            return DaggerStatus::ErrUnknownFlags as c_int;
        }
        if opts_ref.crypto_profile != CRYPTO_PROFILE_CNSA2_STRICT
            && opts_ref.crypto_profile != CRYPTO_PROFILE_CNSA2_TRANSITIONAL_X509
        {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_init: crypto profile violates CNSA 2.0 policy",
                )
            };
            return DaggerStatus::ErrCryptoPolicyViolation as c_int;
        }

        let adapter = DeterministicAirgapAdapter {
            spiffe_id: "spiffe://ckodex.internal/ci/signer/client-core".to_string(),
            simulate_post_failure: opts_ref.simulate_post_failure,
        };
        // Load pinned resetAuthorities if trusted_root_path was supplied (or via env).
        let explicit_root = match unsafe { cstr_opt(opts_ref.trusted_root_path) } {
            Ok(opt) => opt.filter(|s| !s.is_empty()).map(str::to_string),
            Err(st) => {
                unsafe { set_err(err_out, "dagger_init: trusted_root_path invalid UTF-8") };
                return st as c_int;
            }
        };
        let env_root = std::env::var("CKX_TRUSTED_ROOT_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let pending_reset_authorities =
            if let Some(root_path) = explicit_root.as_deref().or(env_root.as_deref()) {
                let raw = match std::fs::read_to_string(root_path) {
                    Ok(r) => r,
                    Err(e) => {
                        unsafe {
                            set_err(
                                err_out,
                                &format!(
                                    "dagger_init: unreadable trusted_root_path '{root_path}': {e}"
                                ),
                            )
                        };
                        return DaggerStatus::ErrSlsaUnverified as c_int;
                    }
                };
                match parse_reset_authorities(&raw) {
                    Ok(map) => map,
                    Err(e) => {
                        unsafe {
                            set_err(
                                err_out,
                                &format!("dagger_init: invalid trusted_root.json: {e}"),
                            )
                        };
                        return map_domain_error(&e) as c_int;
                    }
                }
            } else {
                BTreeMap::new()
            };

        let mut guard = GLOBAL_FIPS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let require_live = opts_ref.require_fips_post || cfg!(not(debug_assertions));
        match adapter.verify_fips_post() {
            Ok(att) if att.post_verified && att.fips_version > 0 => {
                let _ = LIVE_FIPS_MODULE_NAME.set(
                    CString::new(att.module_name.as_str())
                        .unwrap_or_else(|_| c"AWS-LC FIPS".to_owned()),
                );
                let mut ra_guard = RESET_AUTHORITIES
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *ra_guard = pending_reset_authorities;
                guard.initialized = true;
                guard.post_verified = true;
                guard.fips_version = att.fips_version;
                guard.active_profile = opts_ref.crypto_profile;
                DaggerStatus::Ok as c_int
            }
            Ok(_att) if !require_live => {
                let mut ra_guard = RESET_AUTHORITIES
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *ra_guard = pending_reset_authorities;
                guard.initialized = true;
                guard.post_verified = false;
                guard.fips_version = 0;
                guard.active_profile = opts_ref.crypto_profile;
                DaggerStatus::Ok as c_int
            }
            _ => {
                guard.initialized = false;
                guard.post_verified = false;
                guard.fips_version = 0;
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_init: FIPS 140-3 POST self-test failed or live FIPS module not enabled",
                    )
                };
                DaggerStatus::ErrFipsPostFailed as c_int
            }
        }
    })
}

/// # Safety
/// `info_out` and `err_out` must follow `specs/abi/dagger.h` pointer contracts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_fips_status(
    info_out: *mut DaggerFipsInfo,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(info_out) {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_fips_status: info_out must not be NULL or misaligned",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let guard = GLOBAL_FIPS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.initialized {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_fips_status: module not initialized") };
            return DaggerStatus::ErrFipsPostFailed as c_int;
        }
        let module_name_ptr: *const c_char = if guard.post_verified {
            LIVE_FIPS_MODULE_NAME
                .get()
                .map(|s| s.as_ptr())
                .unwrap_or_else(|| DEBUG_MODULE_NAME_CSTR.as_ptr() as *const c_char)
        } else {
            DEBUG_MODULE_NAME_CSTR.as_ptr() as *const c_char
        };
        // SAFETY: `info_out` is non-null and writable.
        unsafe {
            *info_out = DaggerFipsInfo {
                fips_version: guard.fips_version,
                post_verified: guard.post_verified,
                active_profile: guard.active_profile,
                module_name: module_name_ptr,
            };
        }
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// `opts`, `client_out`, and `err_out` must follow `specs/abi/dagger.h` pointer contracts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_client_open(
    opts: *const DaggerClientOptions,
    client_out: *mut *mut DaggerClient,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_ptr(opts) || !is_valid_mut_ptr(client_out) {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_client_open: NULL or misaligned argument") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        // SAFETY: `client_out` is non-null.
        unsafe { *client_out = std::ptr::null_mut() };

        let guard = GLOBAL_FIPS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.initialized || (cfg!(not(debug_assertions)) && !guard.post_verified) {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_client_open: FIPS POST required") };
            return DaggerStatus::ErrFipsPostFailed as c_int;
        }
        let active_profile = if guard.active_profile == CRYPTO_PROFILE_CNSA2_TRANSITIONAL_X509 {
            Cnsa2TlsProfile::TransitionalX509
        } else {
            Cnsa2TlsProfile::Strict
        };
        drop(guard);

        // SAFETY: Reads only leading `struct_size` before forming `&DaggerClientOptions`.
        let opts_ref = match unsafe { validate_and_borrow_options(opts) } {
            Ok(r) => r,
            Err(DaggerStatus::ErrStructSize) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_client_open: struct_size mismatch") };
                return DaggerStatus::ErrStructSize as c_int;
            }
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_client_open: NULL or misaligned argument") };
                return st as c_int;
            }
        };
        if opts_ref.flags != 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_client_open: unknown flags") };
            return DaggerStatus::ErrUnknownFlags as c_int;
        }

        // SAFETY: `engine_uri` is checked inside `cstr_opt`.
        let engine_uri = match unsafe { cstr_opt(opts_ref.engine_uri) } {
            Ok(Some(s)) if !s.is_empty() => s.to_string(),
            _ => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_client_open: engine_uri is required") };
                return DaggerStatus::ErrInvalidArg as c_int;
            }
        };

        // SAFETY: `ca_pem_path` is checked inside `cstr_opt`.
        let ca_pem_path = match unsafe { cstr_opt(opts_ref.ca_pem_path) } {
            Ok(Some(s)) if !s.is_empty() => Some(s.to_string()),
            Ok(_) => None,
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_client_open: ca_pem_path must be valid UTF-8",
                    )
                };
                return status as c_int;
            }
        };

        if engine_uri.starts_with("tcp://") {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_client_open: unauthenticated tcp:// forbidden",
                )
            };
            return DaggerStatus::ErrCryptoPolicyViolation as c_int;
        }
        if engine_uri.starts_with("http://")
            && LoopbackSessionClient::from_http_uri(&engine_uri, "").is_err()
        {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_client_open: non-loopback http:// forbidden",
                )
            };
            return DaggerStatus::ErrCryptoPolicyViolation as c_int;
        }
        if engine_uri.starts_with("unix://")
            && UnixSessionClient::from_unix_uri(&engine_uri, "").is_err()
        {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_client_open: invalid unix:// engine_uri") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        if (engine_uri.starts_with("tls://") || engine_uri.starts_with("https://"))
            && let Err(e) = TlsEngineConfig::parse_uri(&engine_uri, ca_pem_path.as_deref())
        {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, &e.to_string()) };
            return map_domain_error(&e) as c_int;
        }

        // Validate optional offline JWKS file if provided.
        let jwks_path = match unsafe { cstr_opt(opts_ref.oidc_jwks_path) } {
            Ok(v) => v,
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_client_open: oidc_jwks_path must be valid UTF-8",
                    )
                };
                return status as c_int;
            }
        };
        if let Some(jwks_path) = jwks_path
            && !jwks_path.is_empty()
        {
            match std::fs::read_to_string(jwks_path) {
                Ok(raw) => {
                    if let Err(e) = validate_jwks_structured(&raw) {
                        // SAFETY: Caller contract for `err_out`.
                        unsafe { set_err(err_out, &e.to_string()) };
                        return map_domain_error(&e) as c_int;
                    }
                }
                Err(e) => {
                    // SAFETY: Caller contract for `err_out`.
                    unsafe { set_err(err_out, &format!("failed reading oidc_jwks_path: {e}")) };
                    return DaggerStatus::ErrOidcForbidden as c_int;
                }
            }
        }

        let mut fds = [-1 as c_int; 2];
        // SAFETY: `fds` is a valid 2-element stack array.
        if unsafe { sys_pipe(fds.as_mut_ptr()) } != 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_client_open: pipe creation failed") };
            return DaggerStatus::ErrIo as c_int;
        }

        #[cfg(windows)]
        let wait_handle: isize = {
            let h = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
            if h.is_null() {
                unsafe {
                    sys_close(fds[0]);
                    sys_close(fds[1]);
                }
                unsafe { set_err(err_out, "dagger_client_open: CreateEventW failed") };
                return DaggerStatus::ErrIo as c_int;
            }
            h as isize
        };

        let inner = Arc::new(Mutex::new(ClientInner {
            next_request_id: 1,
            pending_events: VecDeque::new(),
            pending_event_bytes: 0,
            submit_queue: VecDeque::new(),
            queued_submit_bytes: 0,
            in_flight_submits: 0,
            closing: false,
            evicted_events: 0,
            secrets: HashMap::new(),
            secret_snapshot: Arc::new(Vec::new()),
            retained_secret_bytes: Arc::new(AtomicUsize::new(0)),
            explicit_session_token: None,
            explicit_timeout: None,
            pipe_write_fd: fds[1],
            #[cfg(windows)]
            wait_handle,
        }));

        let client = Arc::new(DaggerClient {
            engine_uri,
            ca_pem_path,
            active_profile,
            pipe_read_fd: fds[0],
            #[cfg(windows)]
            wait_handle,
            shutdown_cancel: Arc::new(AtomicBool::new(false)),
            inner,
            job_cv: Arc::new(Condvar::new()),
            worker: Mutex::new(WorkerSlot {
                closed: false,
                handle: None,
            }),
        });
        let raw_ptr = Arc::as_ptr(&client) as *mut DaggerClient;
        CLIENT_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(raw_ptr as usize, client);
        // SAFETY: `client_out` is non-null.
        unsafe { *client_out = raw_ptr };
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// `client` must be null or a valid pointer returned by `dagger_client_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_client_close(client: *mut DaggerClient) {
    let _ = run_ffi(|| {
        if !is_valid_mut_ptr(client) {
            return 0;
        }
        // Step 1: Remove from registry first (blocks new admissions & prevents double-close).
        // Never hold `CLIENT_REGISTRY` while locking `worker`/`inner` or joining.
        let Some(arc) = CLIENT_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(client as usize))
        else {
            return 0;
        };
        // Step 2: Lock order `worker` -> `inner`. Mark closed, take handle, signal shutdown.
        let handle_opt = {
            let mut worker_slot = arc
                .worker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            worker_slot.closed = true;
            let handle = worker_slot.handle.take();
            {
                let mut inner = arc
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                inner.closing = true;
                arc.shutdown_cancel.store(true, Ordering::SeqCst);
                #[cfg(windows)]
                if inner.wait_handle != 0 {
                    let _ = unsafe { SetEvent(inner.wait_handle as *mut c_void) };
                }
                arc.job_cv.notify_all();
            }
            handle
        };
        // Step 3: Join worker without holding any lock.
        if let Some(handle) = handle_opt {
            let _ = handle.join();
        }
        // Step 4: Clear pending submit queue. Secrets and OS handles are cleared in `Drop`
        // once all in-flight `Arc<DaggerClient>` callers finish.
        {
            let mut inner = arc
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inner.submit_queue.clear();
            inner.queued_submit_bytes = 0;
        }
        drop(arc);
        0
    });
}

/// # Safety
/// `client` must be null or a valid pointer returned by `dagger_client_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_client_poll_fd(client: *const DaggerClient) -> c_int {
    run_ffi_fd(|| {
        let Some(c) = acquire_client(client) else {
            return -1;
        };
        c.pipe_read_fd
    })
}

/// # Safety
/// `client` must be null or a valid pointer returned by `dagger_client_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_client_wait_handle(client: *const DaggerClient) -> *mut c_void {
    panic::catch_unwind(AssertUnwindSafe(|| {
        let Some(c) = acquire_client(client) else {
            return std::ptr::null_mut();
        };
        #[cfg(windows)]
        {
            c.wait_handle as *mut c_void
        }
        #[cfg(not(windows))]
        {
            let _ = c;
            std::ptr::null_mut()
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `client`, `events_out`, `count_out`, and `err_out` must follow `specs/abi/dagger.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_client_drain_events(
    client: *mut DaggerClient,
    events_out: *mut DaggerEvent,
    max_events: usize,
    count_out: *mut usize,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(events_out) || !is_valid_mut_ptr(count_out) || max_events == 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_client_drain_events: invalid argument") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        // SAFETY: `count_out` is non-null.
        unsafe { *count_out = 0 };
        let Some(c) = acquire_client(client) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_client_drain_events: invalid client") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let mut drained = 0usize;
        let mut inner = c
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while drained < max_events {
            let Some(ev) = inner.pending_events.pop_front() else {
                break;
            };
            inner.pending_event_bytes = inner.pending_event_bytes.saturating_sub(ev.payload.len());
            // SAFETY: `events_out` points to array of at least `max_events` elements.
            unsafe {
                *events_out.add(drained) = DaggerEvent {
                    request_id: ev.request_id,
                    status: ev.status,
                    payload: alloc_dagger_bytes(&ev.payload),
                };
            }
            drained += 1;
        }
        if inner.pending_events.is_empty() {
            // SAFETY: Level-triggered wake pipe cleared only when the queue becomes empty.
            unsafe { sys_drain_all_nonblocking(c.pipe_read_fd) };
            #[cfg(windows)]
            if should_reset_windows_wait_handle(&inner) {
                let _ = unsafe { ResetEvent(inner.wait_handle as *mut c_void) };
            }
        }
        // SAFETY: `count_out` is non-null.
        unsafe { *count_out = drained };
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// `client`, `opts`, `secret_handle_out`, and `err_out` must follow `specs/abi/dagger.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_client_set_secret(
    client: *mut DaggerClient,
    opts: *const DaggerSecretOptions,
    secret_handle_out: *mut *mut DaggerHandle,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(secret_handle_out) {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_client_set_secret: NULL or misaligned argument",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        // SAFETY: `secret_handle_out` is non-null.
        unsafe { *secret_handle_out = std::ptr::null_mut() };
        let Some(c) = acquire_client(client) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_client_set_secret: invalid client") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        // SAFETY: Reads only leading `struct_size` before forming `&DaggerSecretOptions`.
        let opts_ref = match unsafe { validate_and_borrow_options(opts) } {
            Ok(r) => r,
            Err(DaggerStatus::ErrStructSize) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_client_set_secret: struct_size mismatch") };
                return DaggerStatus::ErrStructSize as c_int;
            }
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_client_set_secret: NULL or misaligned argument",
                    )
                };
                return st as c_int;
            }
        };
        if opts_ref.flags != 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_client_set_secret: unknown flags") };
            return DaggerStatus::ErrUnknownFlags as c_int;
        }
        // SAFETY: `provider_uri` checked inside `cstr_opt`.
        let uri = match unsafe { cstr_opt(opts_ref.provider_uri) } {
            Ok(Some(s)) => s,
            _ => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_client_set_secret: invalid provider_uri") };
                return DaggerStatus::ErrSecretUriInvalid as c_int;
            }
        };
        if opts_ref.plaintext_len > SECRET_MAX_BYTES {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_client_set_secret: exceeds 128000 bytes") };
            return DaggerStatus::ErrSecretTooLarge as c_int;
        }
        if let Err(e) = validate_secret_spec(uri, opts_ref.plaintext_len) {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, &e.to_string()) };
            return map_domain_error(&e) as c_int;
        }
        // SAFETY: `cache_key` checked inside `cstr_opt`.
        let explicit_cache_key = match unsafe { cstr_opt(opts_ref.cache_key) } {
            Ok(opt) => opt,
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_client_set_secret: cache_key must be valid UTF-8",
                    )
                };
                return status as c_int;
            }
        };

        // SAFETY: `safe_slice` returns `Ok(&[])` when `len == 0` and rejects null with `len > 0`.
        let plaintext_slice =
            match unsafe { safe_slice(opts_ref.plaintext, opts_ref.plaintext_len) } {
                Ok(s) => s,
                Err(status) => {
                    // SAFETY: Caller contract for `err_out`.
                    unsafe {
                        set_err(
                            err_out,
                            "dagger_client_set_secret: NULL plaintext with non-zero plaintext_len",
                        )
                    };
                    return status as c_int;
                }
            };
        let _cache_key = derive_secret_cache_key(explicit_cache_key, plaintext_slice);

        let id = {
            let mut inner = c
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.closing {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_client_set_secret: client is closing") };
                return DaggerStatus::ErrIo as c_int;
            }
            if inner.secrets.len() >= MAX_REGISTERED_SECRETS {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_client_set_secret: secret registry capacity reached",
                    )
                };
                return DaggerStatus::ErrInternal as c_int;
            }
            let id = inner.next_request_id;
            let Some(next_id) = id.checked_add(1) else {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_client_set_secret: request identifier space exhausted",
                    )
                };
                return DaggerStatus::ErrInternal as c_int;
            };
            if !try_reserve_secret_bytes(&inner.retained_secret_bytes, plaintext_slice.len()) {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_client_set_secret: retained secret byte limit exceeded",
                    )
                };
                return DaggerStatus::ErrSecretTooLarge as c_int;
            }
            let stored = StoredSecret {
                plaintext: Arc::new(TrackedSecret {
                    bytes: Zeroizing::new(plaintext_slice.to_vec()),
                    counter: Arc::clone(&inner.retained_secret_bytes),
                }),
            };
            inner.next_request_id = next_id;
            inner.secrets.insert(id, stored);
            inner.rebuild_secret_snapshot();
            id
        };
        let handle = Box::new(DaggerHandle {
            id,
            client_inner: Arc::downgrade(&c.inner),
        });
        // SAFETY: `secret_handle_out` is non-null.
        unsafe { *secret_handle_out = Box::into_raw(handle) };
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// `builder_out` and `err_out` must follow `specs/abi/dagger.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_query_builder_new(
    builder_out: *mut *mut DaggerQueryBuilder,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(builder_out) {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_query_builder_new: NULL or misaligned builder_out",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let b = Box::new(DaggerQueryBuilder {
            inner: QueryBuilder::new(),
        });
        // SAFETY: `builder_out` is non-null.
        unsafe { *builder_out = Box::into_raw(b) };
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// `builder`, `field_name`, and `err_out` must follow `specs/abi/dagger.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_query_builder_select(
    builder: *mut DaggerQueryBuilder,
    field_name: *const c_char,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(builder) {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_query_builder_select: NULL or misaligned builder",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        // SAFETY: `field_name` checked via `cstr_opt`.
        let field = match unsafe { cstr_opt(field_name) } {
            Ok(Some(s)) if !s.is_empty() => s,
            _ => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_query_builder_select: invalid field_name") };
                return DaggerStatus::ErrInvalidArg as c_int;
            }
        };
        // SAFETY: `builder` is non-null.
        let b = unsafe { &mut *builder };
        match b.inner.select(field) {
            Ok(()) => DaggerStatus::Ok as c_int,
            Err(e) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &e.to_string()) };
                map_domain_error(&e) as c_int
            }
        }
    })
}

/// # Safety
/// `builder`, `arg_name`, `arg_value`, and `err_out` must follow `specs/abi/dagger.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_query_builder_arg_str(
    builder: *mut DaggerQueryBuilder,
    arg_name: *const c_char,
    arg_value: *const c_char,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(builder) {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_query_builder_arg_str: NULL or misaligned builder",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        // SAFETY: `arg_name` & `arg_value` checked via `cstr_opt`.
        let (Ok(Some(k)), Ok(Some(v))) = (unsafe { cstr_opt(arg_name) }, unsafe {
            cstr_opt(arg_value)
        }) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_query_builder_arg_str: invalid arg") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        // SAFETY: `builder` is non-null.
        let b = unsafe { &mut *builder };
        match b.inner.arg_str(k, v) {
            Ok(()) => DaggerStatus::Ok as c_int,
            Err(e) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &e.to_string()) };
                map_domain_error(&e) as c_int
            }
        }
    })
}

/// # Safety
/// `builder`, `graphql_out`, and `err_out` must follow `specs/abi/dagger.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_query_builder_build(
    builder: *const DaggerQueryBuilder,
    graphql_out: *mut DaggerBytes,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_ptr(builder) || !is_valid_mut_ptr(graphql_out) {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_query_builder_build: NULL or misaligned argument",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        // SAFETY: `builder` is non-null.
        let b = unsafe { &*builder };
        match b.inner.build() {
            Ok(q) => {
                // SAFETY: `graphql_out` is non-null.
                unsafe { *graphql_out = alloc_dagger_bytes(q.as_bytes()) };
                DaggerStatus::Ok as c_int
            }
            Err(e) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &e.to_string()) };
                map_domain_error(&e) as c_int
            }
        }
    })
}

/// # Safety
/// `builder` must be null or a valid pointer returned by `dagger_query_builder_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_query_builder_free(builder: *mut DaggerQueryBuilder) {
    let _ = run_ffi(|| {
        if is_valid_mut_ptr(builder) {
            // SAFETY: Caller transfers ownership back.
            unsafe { drop(Box::from_raw(builder)) };
        }
        0
    });
}

fn read_session_token_env() -> Zeroizing<String> {
    match std::env::var("DAGGER_SESSION_TOKEN") {
        Ok(raw) => {
            let raw = Zeroizing::new(raw);
            let trimmed = raw.trim();
            if trimmed.len() == raw.len() {
                raw
            } else {
                Zeroizing::new(trimmed.to_string())
            }
        }
        Err(_) => Zeroizing::new(String::new()),
    }
}

/// Sets an explicit in-memory session token on a live `DaggerClient` without mutating
/// process environment variables. Rust-only helper (no C ABI symbol exported).
///
/// # Safety
/// `client` must be null or a valid pointer returned by `dagger_client_open`.
pub unsafe fn set_client_session_token(
    client: *mut DaggerClient,
    token: String,
) -> Result<(), String> {
    let c = acquire_client(client)
        .ok_or_else(|| "set_client_session_token: invalid or closed client handle".to_string())?;
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("set_client_session_token: session token must be non-empty".to_string());
    }
    let mut inner = c
        .inner
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    inner.explicit_session_token = Some(Zeroizing::new(trimmed.to_string()));
    Ok(())
}

/// Sets an explicit per-client I/O timeout (clamped to `1..=86_400` s) without mutating
/// process environment variables. Rust-only helper (no C ABI symbol exported).
///
/// # Safety
/// `client` must be null or a valid pointer returned by `dagger_client_open`.
pub unsafe fn set_client_timeout(
    client: *mut DaggerClient,
    timeout: std::time::Duration,
) -> Result<(), String> {
    let c = acquire_client(client)
        .ok_or_else(|| "set_client_timeout: invalid or closed client handle".to_string())?;
    let clamped = timeout.clamp(
        std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(86_400),
    );
    let mut inner = c
        .inner
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    inner.explicit_timeout = Some(clamped);
    Ok(())
}

struct QueryExecParams<'a> {
    engine_uri: &'a str,
    ca_pem_path: Option<&'a str>,
    active_profile: Cnsa2TlsProfile,
    query: &'a str,
    session_token: Option<&'a str>,
    timeout_override: Option<std::time::Duration>,
    cancel: Option<&'a Arc<AtomicBool>>,
    shutdown_cancel: Option<&'a Arc<AtomicBool>>,
}

fn execute_query_params(p: QueryExecParams<'_>) -> Result<Vec<u8>, DomainError> {
    if p.cancel.is_some_and(|f| f.load(Ordering::SeqCst))
        || p.shutdown_cancel.is_some_and(|f| f.load(Ordering::SeqCst))
    {
        return Err(DomainError::Cancelled);
    }
    let token: Zeroizing<String> = match p.session_token {
        Some(t) => Zeroizing::new(t.trim().to_string()),
        None => read_session_token_env(),
    };
    if p.engine_uri.starts_with("http://") {
        if token.is_empty() {
            return Err(DomainError::CryptoPolicyViolation(
                "DAGGER_SESSION_TOKEN is required and must be non-empty for HTTP Dagger engine"
                    .to_string(),
            ));
        }
        let mut sess = LoopbackSessionClient::from_http_uri(p.engine_uri, token.as_str())?;
        if let Some(t) = p.timeout_override {
            sess = sess.with_timeout(t);
        }
        return Ok(sess
            .execute_graphql_with_shutdown(p.query, p.cancel, p.shutdown_cancel)?
            .into_bytes());
    }
    if p.engine_uri.starts_with("unix://") {
        let mut sess = UnixSessionClient::from_unix_uri(p.engine_uri, token.as_str())?;
        if let Some(t) = p.timeout_override {
            sess = sess.with_timeout(t);
        }
        #[cfg(unix)]
        {
            let cancel_pair = HttpCancel {
                caller: p.cancel,
                shutdown: p.shutdown_cancel,
                scope: None,
            };
            let deadline = std::time::Instant::now().checked_add(sess.timeout);
            let mut stream =
                connect_unix_bounded(&sess.socket_path, deadline, sess.timeout, cancel_pair)?;
            return Ok(sess
                .execute_graphql_on_stream(&mut stream, p.query, cancel_pair, deadline)?
                .into_bytes());
        }
        #[cfg(not(unix))]
        {
            let _ = sess;
            return Err(DomainError::Io(
                "unix:// domain sockets require a Unix host".to_string(),
            ));
        }
    }
    if p.engine_uri.starts_with("tls://") || p.engine_uri.starts_with("https://") {
        let mut sess = TlsSessionClient::from_uri(
            p.engine_uri,
            p.ca_pem_path,
            p.active_profile,
            token.as_str(),
        )?;
        if let Some(t) = p.timeout_override {
            sess = sess.with_timeout(t);
        }
        if (sess.config.cert_path.is_none() || sess.config.key_path.is_none()) && token.is_empty() {
            return Err(DomainError::CryptoPolicyViolation(
                "DAGGER_SESSION_TOKEN is required and must be non-empty for non-mTLS HTTPS/TLS Dagger engine"
                    .to_string(),
            ));
        }
        let (resp, _info) =
            sess.execute_graphql_with_shutdown(p.query, p.cancel, p.shutdown_cancel)?;
        return Ok(resp.into_bytes());
    }
    Err(DomainError::InvalidArgument(format!(
        "unsupported engine URI scheme: {}",
        p.engine_uri
    )))
}

fn execute_for_client(
    client: &DaggerClient,
    query: &str,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<Vec<u8>, DomainError> {
    let (explicit_token, explicit_timeout) = {
        let inner = client
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (inner.explicit_session_token.clone(), inner.explicit_timeout)
    };
    execute_query_params(QueryExecParams {
        engine_uri: &client.engine_uri,
        ca_pem_path: client.ca_pem_path.as_deref(),
        active_profile: client.active_profile,
        query,
        session_token: explicit_token.as_ref().map(|t| t.as_str()),
        timeout_override: explicit_timeout,
        cancel,
        shutdown_cancel: Some(&client.shutdown_cancel),
    })
}

fn spawn_submit_worker(
    inner_arc: Arc<Mutex<ClientInner>>,
    cv: Arc<Condvar>,
    shutdown_cancel: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("libdagger-submit".into())
        .spawn(move || {
            loop {
                let job = {
                    let mut guard = inner_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    loop {
                        // D-05: check closing BEFORE draining submit_queue so close returns promptly.
                        if guard.closing {
                            break None;
                        }
                        if let Some(j) = guard.submit_queue.pop_front() {
                            guard.queued_submit_bytes =
                                guard.queued_submit_bytes.saturating_sub(j.query.len());
                            guard.in_flight_submits = guard.in_flight_submits.saturating_add(1);
                            break Some(j);
                        }
                        guard = cv
                            .wait(guard)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                };
                let Some(job) = job else {
                    break;
                };
                let res = execute_query_params(QueryExecParams {
                    engine_uri: &job.engine_uri,
                    ca_pem_path: job.ca_pem_path.as_deref(),
                    active_profile: job.active_profile,
                    query: &job.query,
                    session_token: Some(job.session_token.as_str()),
                    timeout_override: job.timeout,
                    cancel: job.cancel.as_ref(),
                    shutdown_cancel: Some(&shutdown_cancel),
                });
                let mut inner = inner_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                inner.in_flight_submits = inner.in_flight_submits.saturating_sub(1);
                if inner.closing {
                    break;
                }
                let ev = match res {
                    Ok(bytes) => PendingEvent {
                        request_id: job.request_id,
                        status: DaggerStatus::Ok as c_int,
                        payload: bytes,
                        is_submit: true,
                    },
                    Err(e) => {
                        let msg = sanitize_async_error(&e, &inner.secrets, &job.secret_snapshot);
                        PendingEvent {
                            request_id: job.request_id,
                            status: map_domain_error(&e) as c_int,
                            payload: msg.into_bytes(),
                            is_submit: true,
                        }
                    }
                };
                enqueue_pending_event_no_evict(&mut inner, ev);
            }
        })
}

/// # Safety
/// All pointers must follow `specs/abi/dagger.h` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_execute_graphql(
    client: *mut DaggerClient,
    graphql_query: *const c_char,
    query_len: usize,
    cancel_token: *const DaggerCancelToken,
    response_out: *mut DaggerBytes,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(client) || !is_valid_mut_ptr(response_out) || query_len == 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_execute_graphql: invalid argument") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        if query_len > MAX_GRAPHQL_QUERY_BYTES {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_execute_graphql: query exceeds maximum size",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        // SAFETY: `safe_slice` rejects null pointer when `query_len > 0`.
        let q_bytes = match unsafe { safe_slice(graphql_query as *const u8, query_len) } {
            Ok(s) => s,
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_execute_graphql: invalid query buffer") };
                return status as c_int;
            }
        };
        let Ok(q_str) = std::str::from_utf8(q_bytes) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_execute_graphql: query must be UTF-8") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let Some(c) = acquire_client(client) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_execute_graphql: invalid client") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let cancel_arc = match resolve_cancel_token(cancel_token) {
            Ok(opt) => opt,
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_execute_graphql: invalid cancel_token") };
                return status as c_int;
            }
        };
        let sec_snap = c.secret_snapshot();
        match execute_for_client(&c, q_str, cancel_arc.as_ref()) {
            Ok(bytes) => {
                // SAFETY: `response_out` is non-null.
                unsafe { *response_out = alloc_dagger_bytes(&bytes) };
                DaggerStatus::Ok as c_int
            }
            Err(e) => {
                let scrubbed = scrub_client_error_with_snapshot(&c, e.to_string(), &sec_snap);
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &scrubbed) };
                map_domain_error(&e) as c_int
            }
        }
    })
}

/// # Safety
/// All pointers and callback pointers must follow `specs/abi/dagger.h` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_eval_async(
    client: *mut DaggerClient,
    graphql_query: *const c_char,
    query_len: usize,
    cancel_token: *const DaggerCancelToken,
    on_complete: DaggerEvalCompleteCb,
    on_log: DaggerLogCb,
    userdata: *mut c_void,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(client) || query_len == 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_eval_async: invalid argument") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        if query_len > MAX_GRAPHQL_QUERY_BYTES {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_eval_async: query exceeds maximum size") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        // SAFETY: `safe_slice` rejects null pointer when `query_len > 0`.
        let q_bytes = match unsafe { safe_slice(graphql_query as *const u8, query_len) } {
            Ok(s) => s,
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_eval_async: invalid query buffer") };
                return status as c_int;
            }
        };
        let Ok(q_str) = std::str::from_utf8(q_bytes) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_eval_async: query must be UTF-8") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let Some(c) = acquire_client(client) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_eval_async: invalid client") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let cancel_arc = match resolve_cancel_token(cancel_token) {
            Ok(opt) => opt,
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_eval_async: invalid cancel_token") };
                return status as c_int;
            }
        };
        if let Some(ref flag) = cancel_arc
            && flag.load(Ordering::SeqCst)
        {
            if let Some(cb) = on_complete {
                let empty = DaggerBytes {
                    data: std::ptr::null(),
                    len: 0,
                };
                cb(
                    userdata,
                    DaggerStatus::ErrCancelled as c_int,
                    empty,
                    std::ptr::null_mut(),
                );
            }
            return DaggerStatus::ErrCancelled as c_int;
        }

        if let Some(log_cb) = on_log {
            let msg = b"libdagger-ffi: executing graphql";
            log_cb(userdata, msg.as_ptr(), msg.len());
        }

        let sec_snap = c.secret_snapshot();
        match execute_for_client(&c, q_str, cancel_arc.as_ref()) {
            Ok(resp_bytes) => {
                let cb_view = DaggerBytes {
                    data: resp_bytes.as_ptr(),
                    len: resp_bytes.len(),
                };
                {
                    let mut inner = c
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let req_id = inner.next_request_id;
                    let Some(next_id) = req_id.checked_add(1) else {
                        // SAFETY: Caller contract for `err_out`.
                        unsafe {
                            set_err(
                                err_out,
                                "dagger_eval_async: request identifier space exhausted",
                            )
                        };
                        return DaggerStatus::ErrInternal as c_int;
                    };
                    inner.next_request_id = next_id;
                    if !enqueue_pending_event(
                        &mut inner,
                        PendingEvent {
                            request_id: req_id,
                            status: DaggerStatus::Ok as c_int,
                            payload: resp_bytes.clone(),
                            is_submit: false,
                        },
                    ) {
                        inner.next_request_id = req_id;
                        // SAFETY: Caller contract for `err_out`.
                        unsafe { set_err(err_out, "dagger_eval_async: pipe write failed") };
                        return DaggerStatus::ErrIo as c_int;
                    }
                }
                if let Some(cb) = on_complete {
                    cb(
                        userdata,
                        DaggerStatus::Ok as c_int,
                        cb_view,
                        std::ptr::null_mut(),
                    );
                }
                DaggerStatus::Ok as c_int
            }
            Err(e) => {
                let code = map_domain_error(&e) as c_int;
                let scrubbed = scrub_client_error_with_snapshot(&c, e.to_string(), &sec_snap);
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &scrubbed) };
                if let Some(cb) = on_complete {
                    let empty = DaggerBytes {
                        data: std::ptr::null(),
                        len: 0,
                    };
                    cb(userdata, code, empty, std::ptr::null_mut());
                }
                code
            }
        }
    })
}

/// # Safety
/// All pointers must follow `specs/abi/dagger.h` contracts for `LIBDAGGER_1.2`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_eval_submit(
    client: *mut DaggerClient,
    graphql_query: *const c_char,
    query_len: usize,
    cancel_token: *const DaggerCancelToken,
    request_id_out: *mut u64,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if is_valid_mut_ptr(request_id_out) {
            unsafe { *request_id_out = 0 };
        }
        if !is_valid_mut_ptr(client) || !is_valid_mut_ptr(request_id_out) || query_len == 0 {
            unsafe { set_err(err_out, "dagger_eval_submit: invalid argument") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        if query_len > MAX_GRAPHQL_QUERY_BYTES {
            unsafe { set_err(err_out, "dagger_eval_submit: query exceeds maximum size") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let q_bytes = match unsafe { safe_slice(graphql_query as *const u8, query_len) } {
            Ok(s) => s,
            Err(status) => {
                unsafe { set_err(err_out, "dagger_eval_submit: invalid query buffer") };
                return status as c_int;
            }
        };
        let Ok(q_str) = std::str::from_utf8(q_bytes) else {
            unsafe { set_err(err_out, "dagger_eval_submit: query must be UTF-8") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let Some(c) = acquire_client(client) else {
            unsafe { set_err(err_out, "dagger_eval_submit: invalid client") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let cancel_arc = match resolve_cancel_token(cancel_token) {
            Ok(opt) => opt,
            Err(status) => {
                unsafe { set_err(err_out, "dagger_eval_submit: invalid cancel_token") };
                return status as c_int;
            }
        };

        // Lock order: `worker` -> `inner` (D-04: spawn worker before queuing or advancing id).
        let req_id = {
            let mut worker_slot = c
                .worker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if worker_slot.closed {
                unsafe { set_err(err_out, "dagger_eval_submit: client is closing") };
                return DaggerStatus::ErrIo as c_int;
            }
            if worker_slot.handle.is_none() {
                match spawn_submit_worker(
                    Arc::clone(&c.inner),
                    Arc::clone(&c.job_cv),
                    Arc::clone(&c.shutdown_cancel),
                ) {
                    Ok(h) => {
                        worker_slot.handle = Some(h);
                    }
                    Err(e) => {
                        unsafe {
                            set_err(
                                err_out,
                                &format!("dagger_eval_submit: failed to spawn worker: {e}"),
                            )
                        };
                        return DaggerStatus::ErrIo as c_int;
                    }
                }
            }
            let mut inner = c
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.closing {
                unsafe { set_err(err_out, "dagger_eval_submit: client is closing") };
                return DaggerStatus::ErrIo as c_int;
            }
            let occupied = inner
                .pending_events
                .len()
                .saturating_add(inner.submit_queue.len())
                .saturating_add(inner.in_flight_submits);
            if occupied >= MAX_PENDING_EVENTS || inner.submit_queue.len() >= MAX_PENDING_SUBMITS {
                unsafe { set_err(err_out, "dagger_eval_submit: pending event capacity full") };
                return DaggerStatus::ErrIo as c_int;
            }
            if inner
                .queued_submit_bytes
                .checked_add(q_str.len())
                .is_none_or(|n| n > MAX_QUEUED_SUBMIT_QUERY_BYTES)
            {
                unsafe {
                    set_err(
                        err_out,
                        "dagger_eval_submit: queued query byte budget exceeded",
                    )
                };
                return DaggerStatus::ErrIo as c_int;
            }
            let needed = occupied.saturating_add(1);
            let pending_len = inner.pending_events.len();
            if let Err(e) = inner
                .pending_events
                .try_reserve(needed.saturating_sub(pending_len))
            {
                unsafe {
                    set_err(
                        err_out,
                        &format!("dagger_eval_submit: pending event reservation failed: {e}"),
                    )
                };
                return DaggerStatus::ErrInternal as c_int;
            }
            let req_id = inner.next_request_id;
            let Some(next_id) = req_id.checked_add(1) else {
                unsafe {
                    set_err(
                        err_out,
                        "dagger_eval_submit: request identifier space exhausted",
                    )
                };
                return DaggerStatus::ErrInternal as c_int;
            };
            let session_token = inner
                .explicit_session_token
                .clone()
                .unwrap_or_else(read_session_token_env);
            let timeout = inner.explicit_timeout;
            let secret_snapshot = Arc::clone(&inner.secret_snapshot);
            inner.next_request_id = next_id;
            inner.queued_submit_bytes = inner.queued_submit_bytes.saturating_add(q_str.len());
            inner.submit_queue.push_back(AsyncSubmitJob {
                request_id: req_id,
                engine_uri: c.engine_uri.clone(),
                ca_pem_path: c.ca_pem_path.clone(),
                active_profile: c.active_profile,
                query: q_str.to_string(),
                session_token,
                timeout,
                cancel: cancel_arc,
                secret_snapshot,
            });
            req_id
        };
        c.job_cv.notify_one();
        unsafe { *request_id_out = req_id };
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// `token_out` and `err_out` must follow `specs/abi/dagger.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_cancel_token_new(
    token_out: *mut *mut DaggerCancelToken,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(token_out) {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_cancel_token_new: NULL or misaligned token_out",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let flag = Arc::new(AtomicBool::new(false));
        let id = NEXT_TOKEN_ID.fetch_add(1, Ordering::Relaxed);
        let tok = Box::new(DaggerCancelToken { _id: id });
        let ptr = Box::into_raw(tok);
        CANCEL_TOKEN_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(ptr as usize, flag);
        // SAFETY: `token_out` is non-null.
        unsafe { *token_out = ptr };
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// `token` must be null or a valid pointer returned by `dagger_cancel_token_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_cancel_token_cancel(token: *mut DaggerCancelToken) {
    let _ = run_ffi(|| {
        if !is_valid_mut_ptr(token) {
            return 0;
        }
        let reg = CANCEL_TOKEN_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(flag) = reg.get(&(token as usize)) {
            flag.store(true, Ordering::SeqCst);
        }
        0
    });
}

/// # Safety
/// `token` must be null or a valid pointer returned by `dagger_cancel_token_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_cancel_token_free(token: *mut DaggerCancelToken) {
    let _ = run_ffi(|| {
        if !is_valid_mut_ptr(token) {
            return 0;
        }
        let removed = CANCEL_TOKEN_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(token as usize))
            .is_some();
        if removed {
            // SAFETY: Key was present in `CANCEL_TOKEN_REGISTRY`, so this is a live token
            // allocated by `dagger_cancel_token_new` and not previously freed.
            unsafe { drop(Box::from_raw(token)) };
        }
        0
    });
}

/// # Safety
/// `client`, `opts`, and `err_out` must follow `specs/abi/dagger.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_verify_artifact(
    client: *mut DaggerClient,
    opts: *const DaggerVerifyOptions,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        let Some(c) = acquire_client(client) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_verify_artifact: invalid client") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        // SAFETY: Reads only leading `struct_size` before forming `&DaggerVerifyOptions`.
        let opts_ref = match unsafe { validate_and_borrow_options(opts) } {
            Ok(r) => r,
            Err(DaggerStatus::ErrStructSize) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_verify_artifact: struct_size mismatch") };
                return DaggerStatus::ErrStructSize as c_int;
            }
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_verify_artifact: NULL or misaligned argument",
                    )
                };
                return st as c_int;
            }
        };
        if opts_ref.flags != 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_verify_artifact: unknown flags") };
            return DaggerStatus::ErrUnknownFlags as c_int;
        }
        // SAFETY: Strings checked via `cstr_opt`.
        let digest_ref = match unsafe { cstr_opt(opts_ref.artifact_digest_ref) } {
            Ok(v) => v.unwrap_or(""),
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_verify_artifact: artifact_digest_ref must be valid UTF-8",
                    )
                };
                return status as c_int;
            }
        };
        let bundle_path = match unsafe { cstr_opt(opts_ref.bundle_path) } {
            Ok(v) => v.unwrap_or(""),
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_verify_artifact: bundle_path must be valid UTF-8",
                    )
                };
                return status as c_int;
            }
        };
        let trusted_root_path = match unsafe { cstr_opt(opts_ref.trusted_root_path) } {
            Ok(v) => v.unwrap_or(""),
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_verify_artifact: trusted_root_path must be valid UTF-8",
                    )
                };
                return status as c_int;
            }
        };

        let sec_snap = c.secret_snapshot();
        let allow_transitional = c.active_profile == Cnsa2TlsProfile::TransitionalX509;
        match verify_offline_artifact_files_for_profile(
            digest_ref,
            bundle_path,
            trusted_root_path,
            opts_ref.require_offline,
            allow_transitional,
        ) {
            Ok(()) => DaggerStatus::Ok as c_int,
            Err(e) => {
                let scrubbed = scrub_client_error_with_snapshot(&c, e.to_string(), &sec_snap);
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &scrubbed) };
                map_domain_error(&e) as c_int
            }
        }
    })
}

/// # Safety
/// `handle` must be null or returned by `dagger_client_set_secret`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_handle_release(handle: *mut DaggerHandle) {
    let _ = run_ffi(|| {
        if is_valid_mut_ptr(handle) {
            // SAFETY: Caller transfers ownership back.
            let h = unsafe { Box::from_raw(handle) };
            if let Some(arc) = h.client_inner.upgrade()
                && let Ok(mut inner) = arc.lock()
            {
                inner.secrets.remove(&h.id);
                inner.rebuild_secret_snapshot();
            }
        }
        0
    });
}

/// # Safety
/// `bytes` must be null or point to a `DaggerBytes` allocated by `libdagger-ffi`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_bytes_free(bytes: *mut DaggerBytes) {
    let _ = run_ffi(|| {
        if !is_valid_mut_ptr(bytes) {
            return 0;
        }
        // SAFETY: `bytes` is non-null and aligned.
        let b = unsafe { &mut *bytes };
        if !b.data.is_null() {
            if let Some(alloc_len) = b.len.checked_add(1) {
                let slice_ptr = std::ptr::slice_from_raw_parts_mut(b.data as *mut u8, alloc_len);
                // SAFETY: Matches `alloc_dagger_bytes` `Box<[u8]>` of length `len + 1`.
                unsafe { drop(Box::from_raw(slice_ptr)) };
            }
            b.data = std::ptr::null();
        }
        b.len = 0;
        0
    });
}

/// # Safety
/// `err` must be null or a valid pointer created by `libdagger-ffi`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_error_message(err: *const DaggerError) -> *const c_char {
    panic::catch_unwind(AssertUnwindSafe(|| {
        if !is_valid_ptr(err) {
            return EMPTY_CSTR.as_ptr() as *const c_char;
        }
        // SAFETY: `err` is non-null and aligned.
        unsafe { (*err).msg.as_ptr() }
    }))
    .unwrap_or(EMPTY_CSTR.as_ptr() as *const c_char)
}

fn scope_now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn fips_initialized() -> bool {
    let st = GLOBAL_FIPS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    st.initialized && (cfg!(debug_assertions) || st.post_verified)
}

fn scope_phase_to_c(phase: ScopePhase) -> c_int {
    match phase {
        ScopePhase::Declared => 0,
        ScopePhase::Resolving => 1,
        ScopePhase::Verified => 2,
        ScopePhase::Ready => 3,
        ScopePhase::Serving => 4,
        ScopePhase::Draining => 5,
        ScopePhase::Closed => 6,
    }
}

fn cancel_cause_to_c(cause: &CancelCause) -> c_int {
    match cause {
        CancelCause::Deadline => 1,
        CancelCause::ParentCancelled(_) => 2,
        CancelCause::Shutdown(_) => 3,
        CancelCause::BudgetExhausted(_) => 4,
        CancelCause::Drift { .. } => 5,
        CancelCause::Revoked { .. } => 6,
        CancelCause::Quarantine { .. } => 7,
    }
}

fn cancel_cause_from_c(code: c_int, detail: &str) -> Result<CancelCause, DaggerStatus> {
    let msg = if detail.is_empty() {
        "cabi".to_string()
    } else {
        detail.to_string()
    };
    match code {
        1 => Ok(CancelCause::Deadline),
        2 => Ok(CancelCause::ParentCancelled(msg)),
        3 => Ok(CancelCause::Shutdown(ShutdownPhase::Cancel)),
        4 => Ok(CancelCause::BudgetExhausted(BudgetDimension::Steps)),
        5 => Ok(CancelCause::Drift { score_bps: 9_000 }),
        6 => Ok(CancelCause::Revoked { by: msg }),
        7 => Ok(CancelCause::Quarantine { trigger: msg }),
        _ => Err(DaggerStatus::ErrInvalidArg),
    }
}

fn cancel_level_to_c(level: CancelLevel) -> c_int {
    match level {
        CancelLevel::Soft => 1,
        CancelLevel::Hard => 2,
    }
}

fn cancel_level_from_c(code: c_int) -> Result<CancelLevel, DaggerStatus> {
    match code {
        1 => Ok(CancelLevel::Soft),
        2 => Ok(CancelLevel::Hard),
        _ => Err(DaggerStatus::ErrInvalidArg),
    }
}

fn pool_from_c(code: c_int) -> Result<CacheTrustTier, DaggerStatus> {
    match code {
        0 => Ok(CacheTrustTier::IsolatedPrRo),
        1 => Ok(CacheTrustTier::ProtectedRw),
        _ => Err(DaggerStatus::ErrInvalidArg),
    }
}

fn pool_rank(pool: CacheTrustTier) -> u8 {
    match pool {
        CacheTrustTier::ProtectedRw => 2,
        CacheTrustTier::IsolatedPrRo => 1,
        CacheTrustTier::UntrustedSandbox => 0,
    }
}

fn receipt_to_json_bytes(receipt: &SignedScopeReceipt) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "receipt_kind": receipt.receipt_kind,
        "scope_urn": receipt.scope_urn,
        "lease_id": receipt.lease_id,
        "receipt_sha384": receipt.receipt_sha384,
        "merkle_leaf_index": receipt.merkle_leaf_index,
        "merkle_root_sha384": receipt.merkle_root_sha384,
        "algorithm": receipt.algorithm,
        "verifying_key_hex": receipt.verifying_key_hex,
        "signature_hex": receipt.signature_hex,
    }))
    .unwrap_or_else(|_| b"{}".to_vec())
}

fn emit_cabi_init_failed_json(
    lease_id: &str,
    scope_urn: &str,
    reason: &str,
    signer: &MlDsa87Signer,
    recorder: &Mutex<MerkleFlightRecorder>,
) -> Result<Vec<u8>, DomainError> {
    let ts_ms = scope_now_unix_ms();
    let receipt_sha384 = sha384_hex(
        format!("init_failed|scope={scope_urn}|lease={lease_id}|reason={reason}|ts={ts_ms}")
            .as_bytes(),
    );
    let msg = format!("init_failed|{scope_urn}|{lease_id}|{receipt_sha384}");
    let sig =
        signer.sign_with_context(msg.as_bytes(), libdagger_adapters::SCOPE_RECEIPT_CONTEXT)?;
    let sig_hex = hex::encode(&sig);
    let leaf_bytes = format!("{msg}|{sig_hex}").into_bytes();
    let (leaf_idx, root_hex) = recorder
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .append(&leaf_bytes);
    serde_json::to_vec(&json!({
        "receipt_kind": "init_failed",
        "scope_urn": scope_urn,
        "lease_id": lease_id,
        "reason": reason,
        "receipt_sha384": receipt_sha384,
        "merkle_leaf_index": leaf_idx,
        "merkle_root_sha384": root_hex,
        "algorithm": "ML-DSA-87",
        "verifying_key_hex": signer.verifying_key_hex(),
        "signature_hex": sig_hex,
    }))
    .map_err(|e| DomainError::Io(format!("serialize init_failed receipt: {e}")))
}

fn is_human_or_secops(actor: &str) -> bool {
    if actor.chars().any(|c| c.is_control()) {
        return false;
    }
    let suffix = actor
        .strip_prefix("human:")
        .or_else(|| actor.strip_prefix("spiffe://ckodex.internal/secops/"))
        .or_else(|| actor.strip_prefix("secops/"));
    suffix.is_some_and(|s| !s.is_empty() && s.trim() == s)
}

fn verify_reset_evidence_json(
    raw_json: &str,
    expected_scope_urn: &str,
) -> Result<(), (DaggerStatus, String)> {
    let v: serde_json::Value = serde_json::from_str(raw_json).map_err(|e| {
        (
            DaggerStatus::ErrScopeQuarantined,
            format!("invalid reset_evidence_json: {e}"),
        )
    })?;
    let algorithm = v["algorithm"].as_str().unwrap_or("");
    if algorithm != "ML-DSA-87" {
        return Err((
            DaggerStatus::ErrCryptoPolicyViolation,
            format!("reset evidence algorithm must be ML-DSA-87, got '{algorithm}'"),
        ));
    }
    let scope_urn = v["scope_urn"].as_str().unwrap_or("");
    let q_sha = v["quarantined_receipt_sha384"].as_str().unwrap_or("");
    let actor = v["approved_by_actor"].as_str().unwrap_or("");
    let reason = v["reason"].as_str().unwrap_or("");
    let ts = v["issued_at_unix_ms"].as_u64().unwrap_or(0);
    let reset_sha = v["reset_sha384"].as_str().unwrap_or("");
    let vk_hex = v["verifying_key_hex"].as_str().unwrap_or("");
    let sig_hex = v["signature_hex"].as_str().unwrap_or("");

    if scope_urn != expected_scope_urn {
        return Err((
            DaggerStatus::ErrScopeQuarantined,
            format!("reset evidence scope_urn '{scope_urn}' != '{expected_scope_urn}'"),
        ));
    }
    if q_sha.is_empty() || actor.is_empty() || reason.is_empty() || reset_sha.is_empty() {
        return Err((
            DaggerStatus::ErrScopeQuarantined,
            "reset evidence missing required fields".to_string(),
        ));
    }
    if !is_human_or_secops(actor) {
        return Err((
            DaggerStatus::ErrScopeQuarantined,
            "reset evidence actor must be human:* or secops/*".to_string(),
        ));
    }
    let recomputed = ResetEvidence {
        scope_urn: scope_urn.to_string(),
        quarantined_receipt_sha384: q_sha.to_string(),
        approved_by_actor: actor.to_string(),
        reason: reason.to_string(),
        issued_at_unix_ms: ts,
        reset_sha384: reset_sha.to_string(),
    }
    .canonical_digest_sha384();
    if recomputed != reset_sha {
        return Err((
            DaggerStatus::ErrScopeQuarantined,
            "reset_sha384 digest mismatch".to_string(),
        ));
    }
    let pk = hex::decode(vk_hex).map_err(|e| {
        (
            DaggerStatus::ErrScopeQuarantined,
            format!("bad reset verifying_key_hex: {e}"),
        )
    })?;
    let pk_sha384 = sha384_hex(&pk);
    let pinned_ok = {
        let ra_guard = RESET_AUTHORITIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ra_guard
            .get(actor)
            .is_some_and(|exp| exp.eq_ignore_ascii_case(&pk_sha384))
    };
    if !pinned_ok {
        return Err((
            DaggerStatus::ErrScopeQuarantined,
            format!(
                "reset signer key sha384:{pk_sha384} is not pinned in resetAuthorities for actor '{actor}'"
            ),
        ));
    }
    let sig = hex::decode(sig_hex).map_err(|e| {
        (
            DaggerStatus::ErrScopeQuarantined,
            format!("bad reset signature_hex: {e}"),
        )
    })?;
    let payload = format!("reset|{scope_urn}|{q_sha}|{reset_sha}");
    MlDsa87Signer::verify_with_context(&pk, payload.as_bytes(), RESET_EVIDENCE_CONTEXT, &sig)
        .map_err(|e| {
            (
                DaggerStatus::ErrScopeQuarantined,
                format!("reset signature invalid: {e}"),
            )
        })
}

fn default_capability_lease(
    subject_spiffe_id: &str,
    pool: CacheTrustTier,
    allow_network: bool,
    ttl_ms: u64,
) -> CapabilityLease {
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ttl_s = ttl_ms.div_ceil(1_000).max(1);
    CapabilityLease {
        lease_id: format!("cabi-cap-{now_s}"),
        parent_lease_sha384: None,
        issuer_spiffe_id: "spiffe://ckodex.internal/ns/dagger/sa/control-plane".to_string(),
        subject_spiffe_id: subject_spiffe_id.to_string(),
        allowed_pool: pool,
        allowed_secret_schemes: vec![
            "env://".to_string(),
            "file://".to_string(),
            "cmd://".to_string(),
            "vault://".to_string(),
            "op://".to_string(),
            "doppler://".to_string(),
            "aws+sm://".to_string(),
            "aws+ps://".to_string(),
            "gcp://".to_string(),
            "libsecret://".to_string(),
            "llmconfig://".to_string(),
        ],
        allow_network,
        allowed_mounts: vec!["/workspace".to_string()],
        issued_at_unix_s: now_s,
        expires_at_unix_s: now_s.saturating_add(ttl_s),
    }
}

fn count_open_children(children: &[libdagger_domain::ScopeSnapshot]) -> u32 {
    let mut n: u32 = 0;
    for ch in children {
        if ch.phase != ScopePhase::Closed {
            n = n.saturating_add(1);
        }
        n = n.saturating_add(count_open_children(&ch.children));
    }
    n
}

fn emit_scope_cancel_receipt(
    s: &DaggerScope,
    op_digest: &str,
    cancel_receipt_out: *mut DaggerBytes,
) -> Result<(), String> {
    let ev_dur = std::time::Duration::from_millis(s.evidence_deadline_ms.max(1));
    let ev_lease = s
        .inner
        .evidence_lease(ev_dur)
        .map_err(|e| format!("emit_scope_cancel_receipt: evidence_lease failed: {e}"))?;
    let rec = s
        .inner
        .cancel_record()
        .ok_or_else(|| "emit_scope_cancel_receipt: missing cancel record".to_string())?;
    let signed = ev_lease
        .emit_cancelled_action(op_digest, rec)
        .map_err(|e| format!("emit_scope_cancel_receipt: emit_cancelled_action failed: {e}"))?;
    if is_valid_mut_ptr(cancel_receipt_out) {
        let bytes = receipt_to_json_bytes(&signed);
        // SAFETY: `cancel_receipt_out` is non-null and aligned.
        unsafe { *cancel_receipt_out = alloc_dagger_bytes(&bytes) };
    }
    Ok(())
}

fn summarize_error_for_observability(err: &DomainError, scrubbed: &str) -> String {
    const MAX_OBS_SUMMARY_BYTES: usize = 256;
    if let DomainError::Io(msg) = err
        && msg.starts_with("GraphQL session returned HTTP ")
    {
        let prefix = msg
            .split(':')
            .next()
            .unwrap_or("GraphQL session returned HTTP error");
        return prefix.to_string();
    }
    if scrubbed.len() <= MAX_OBS_SUMMARY_BYTES {
        scrubbed.to_string()
    } else {
        let mut end = MAX_OBS_SUMMARY_BYTES;
        while end > 0 && !scrubbed.is_char_boundary(end) {
            end -= 1;
        }
        scrubbed[..end].to_string()
    }
}

fn scoped_execute_for_client(
    client: &DaggerClient,
    query: &str,
    wire: &libdagger_adapters::WireScopeHeaders,
    scope_cancel: &CancelObserver,
    scope_deadline: std::time::Instant,
) -> Result<Vec<u8>, DomainError> {
    let cancel_pair = HttpCancel {
        caller: None,
        shutdown: Some(&client.shutdown_cancel),
        scope: Some(scope_cancel),
    };
    let (token, explicit_timeout) = {
        let inner = client
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            inner
                .explicit_session_token
                .clone()
                .unwrap_or_else(read_session_token_env),
            inner.explicit_timeout,
        )
    };
    if client.engine_uri.starts_with("http://") {
        if token.is_empty() {
            return Err(DomainError::CryptoPolicyViolation(
                "DAGGER_SESSION_TOKEN is required and must be non-empty for HTTP Dagger engine"
                    .to_string(),
            ));
        }
        let mut sess = LoopbackSessionClient::from_http_uri(&client.engine_uri, token.as_str())?;
        if let Some(t) = explicit_timeout {
            sess = sess.with_timeout(t);
        }
        return Ok(sess
            .execute_graphql_scoped_with_cancel_and_deadline(
                query,
                wire,
                cancel_pair,
                Some(scope_deadline),
            )?
            .into_bytes());
    }
    if client.engine_uri.starts_with("unix://") {
        let mut sess = UnixSessionClient::from_unix_uri(&client.engine_uri, token.as_str())?;
        if let Some(t) = explicit_timeout {
            sess = sess.with_timeout(t);
        }
        #[cfg(unix)]
        {
            if wire.deadline_remaining_ms == 0 || cancel_pair.is_cancelled() {
                return Err(DomainError::Cancelled);
            }
            let now = std::time::Instant::now();
            let eff_deadline = now
                .checked_add(sess.timeout)
                .map_or(scope_deadline, |sd| scope_deadline.min(sd));
            let eff_timeout = eff_deadline.saturating_duration_since(now);
            let mut stream = connect_unix_bounded(
                &sess.socket_path,
                Some(eff_deadline),
                eff_timeout,
                cancel_pair,
            )?;
            return Ok(sess
                .execute_graphql_scoped_on_stream(
                    &mut stream,
                    query,
                    wire,
                    cancel_pair,
                    Some(eff_deadline),
                )?
                .into_bytes());
        }
        #[cfg(not(unix))]
        {
            let _ = sess;
            return Err(DomainError::Io(
                "unix:// domain sockets require a Unix host".to_string(),
            ));
        }
    }
    if client.engine_uri.starts_with("tls://") || client.engine_uri.starts_with("https://") {
        let mut sess = TlsSessionClient::from_uri(
            &client.engine_uri,
            client.ca_pem_path.as_deref(),
            client.active_profile,
            token.as_str(),
        )?;
        if let Some(t) = explicit_timeout {
            sess = sess.with_timeout(t);
        }
        if (sess.config.cert_path.is_none() || sess.config.key_path.is_none()) && token.is_empty() {
            return Err(DomainError::CryptoPolicyViolation(
                "DAGGER_SESSION_TOKEN is required and must be non-empty for non-mTLS HTTPS/TLS Dagger engine"
                    .to_string(),
            ));
        }
        let (resp, _info) = sess.execute_graphql_scoped_with_cancel_and_deadline(
            query,
            wire,
            cancel_pair,
            Some(scope_deadline),
        )?;
        return Ok(resp.into_bytes());
    }
    Err(DomainError::InvalidArgument(format!(
        "unsupported engine URI scheme: {}",
        client.engine_uri
    )))
}

/// # Safety
/// All pointers must follow `specs/abi/dagger.h` contracts for `LIBDAGGER_1.1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_scope_boot(
    opts: *const DaggerScopeOptions,
    scope_out: *mut *mut DaggerScope,
    receipt_json_out: *mut DaggerBytes,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if is_valid_mut_ptr(receipt_json_out) {
            // SAFETY: Caller contract for `receipt_json_out`.
            unsafe {
                *receipt_json_out = DaggerBytes {
                    data: std::ptr::null(),
                    len: 0,
                };
            }
        }
        if is_valid_mut_ptr(scope_out) {
            // SAFETY: Caller contract for `scope_out`.
            unsafe { *scope_out = std::ptr::null_mut() };
        }
        if !fips_initialized() {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_scope_boot: FIPS POST required before booting scope",
                )
            };
            return DaggerStatus::ErrFipsPostFailed as c_int;
        }
        if !is_valid_mut_ptr(scope_out) {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_boot: NULL or misaligned argument") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        // SAFETY: Reads only leading `struct_size` before forming `&DaggerScopeOptions`.
        let o = match unsafe { validate_and_borrow_options(opts) } {
            Ok(r) => r,
            Err(DaggerStatus::ErrStructSize) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_boot: struct_size mismatch") };
                return DaggerStatus::ErrStructSize as c_int;
            }
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_boot: NULL or misaligned argument") };
                return st as c_int;
            }
        };
        if o.flags != 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_boot: unknown flags") };
            return DaggerStatus::ErrUnknownFlags as c_int;
        }
        // SAFETY: C strings checked via `cstr_opt`.
        let lease_id = match unsafe { cstr_opt(o.lease_id) } {
            Ok(Some(s)) if !s.trim().is_empty() => s.to_string(),
            _ => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_boot: lease_id is required") };
                return DaggerStatus::ErrInvalidArg as c_int;
            }
        };
        let scope_urn = match unsafe { cstr_opt(o.scope_urn) } {
            Ok(Some(s)) if !s.trim().is_empty() => s.to_string(),
            _ => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_boot: scope_urn is required") };
                return DaggerStatus::ErrInvalidArg as c_int;
            }
        };
        let lock_digest = match unsafe { cstr_opt(o.capability_lock_sha384) } {
            Ok(v) => v
                .filter(|s| !s.is_empty())
                .unwrap_or("sha384:default-lock")
                .to_string(),
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_scope_boot: capability_lock_sha384 must be valid UTF-8",
                    )
                };
                return status as c_int;
            }
        };
        let policy_digest = match unsafe { cstr_opt(o.policy_bundle_sha384) } {
            Ok(v) => v
                .filter(|s| !s.is_empty())
                .unwrap_or("sha384:default-policy")
                .to_string(),
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_scope_boot: policy_bundle_sha384 must be valid UTF-8",
                    )
                };
                return status as c_int;
            }
        };
        let reset_json = match unsafe { cstr_opt(o.reset_evidence_json) } {
            Ok(v) => v.filter(|s| !s.trim().is_empty()),
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_scope_boot: reset_evidence_json must be valid UTF-8",
                    )
                };
                return status as c_int;
            }
        };

        if o.deadline_ms == 0 || o.evidence_deadline_ms == 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_scope_boot: deadline_ms and evidence_deadline_ms must be > 0",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let pool = match pool_from_c(o.allowed_pool) {
            Ok(p) => p,
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_boot: invalid allowed_pool") };
                return st as c_int;
            }
        };
        if !(0..=7).contains(&o.last_shutdown_cause) {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_boot: invalid last_shutdown_cause") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }

        let signer = match MlDsa87Signer::generate_random() {
            Ok(s) => Arc::new(s),
            Err(e) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &format!("dagger_scope_boot: signer init: {e}")) };
                return DaggerStatus::ErrInternal as c_int;
            }
        };
        let recorder = Arc::new(Mutex::new(MerkleFlightRecorder::new()));

        // I9: Quarantine History Gate
        if o.last_shutdown_cause == 7 {
            let err_check = match reset_json {
                None => Err((
                    DaggerStatus::ErrScopeQuarantined,
                    "I9 history gate: last shutdown cause was Quarantine without reset evidence"
                        .to_string(),
                )),
                Some(raw) => verify_reset_evidence_json(raw, &scope_urn),
            };
            if let Err((status, reason)) = err_check {
                if is_valid_mut_ptr(receipt_json_out) {
                    match emit_cabi_init_failed_json(
                        &lease_id, &scope_urn, &reason, &signer, &recorder,
                    ) {
                        Ok(bytes) => {
                            // SAFETY: `receipt_json_out` is non-null and aligned.
                            unsafe { *receipt_json_out = alloc_dagger_bytes(&bytes) };
                        }
                        Err(sign_err) => {
                            // SAFETY: Caller contract for `err_out`.
                            unsafe {
                                set_err(
                                    err_out,
                                    &format!(
                                        "dagger_scope_boot: init_failed receipt signing failed: {sign_err}"
                                    ),
                                )
                            };
                            return DaggerStatus::ErrInternal as c_int;
                        }
                    }
                }
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &reason) };
                return status as c_int;
            }
        }

        let budget = ScopeBudget {
            steps: if o.budget_steps == 0 {
                100
            } else {
                o.budget_steps
            },
            wall_ms: if o.budget_wall_ms == 0 {
                o.deadline_ms
            } else {
                o.budget_wall_ms
            },
            checkpoints: if o.budget_checkpoints == 0 {
                16
            } else {
                o.budget_checkpoints
            },
            branches: if o.budget_branches == 0 {
                8
            } else {
                o.budget_branches
            },
            output_bytes: if o.budget_output_bytes == 0 {
                16 * 1024 * 1024
            } else {
                o.budget_output_bytes
            },
            cpu_millicores: 2_000,
            memory_mib: 1_024,
        };
        let now_ms = scope_now_unix_ms();
        let cfg = ScopeLeaseConfig {
            lease_id: lease_id.clone(),
            scope_urn: scope_urn.clone(),
            kind: LeaseKind::Context,
            authority: default_capability_lease(
                "spiffe://ckodex.internal/ns/dagger/sa/cabi-client",
                pool,
                o.allow_network,
                o.deadline_ms,
            ),
            deadline_remaining_ms: o.deadline_ms,
            evidence_deadline_ms: o.evidence_deadline_ms,
            heartbeat_interval_ms: if o.heartbeat_interval_ms == 0 {
                1_000
            } else {
                o.heartbeat_interval_ms
            },
            revocable_by: vec![
                "spiffe://ckodex.internal/ns/dagger/sa/control-plane".to_string(),
                "human:operator".to_string(),
            ],
            budget,
            trace: TraceContext::new_root(&format!("cabi|{lease_id}|{scope_urn}|{now_ms}")),
            now_unix_ms: now_ms,
        };
        let boot_inputs = BootInputs {
            capability_lock_digest: lock_digest.clone(),
            expected_capability_lock_digest: lock_digest.clone(),
            policy_bundle_hash: policy_digest.clone(),
            expected_policy_bundle_hash: policy_digest.clone(),
            last_shutdown_receipt: None,
            reset_evidence: None,
            init_deadline_ms: o.deadline_ms.clamp(1, 5_000),
            dependencies: Vec::new(),
        };

        match LiveScope::boot(
            cfg,
            boot_inputs,
            None,
            |_dep, _dur| Ok(()),
            |_dep| {},
            Arc::clone(&signer),
            Arc::clone(&recorder),
        ) {
            Ok((live, receipt)) => {
                if is_valid_mut_ptr(receipt_json_out) {
                    let bytes = receipt_to_json_bytes(&receipt);
                    // SAFETY: `receipt_json_out` is non-null and aligned.
                    unsafe { *receipt_json_out = alloc_dagger_bytes(&bytes) };
                }
                let arc = Arc::new(DaggerScope {
                    inner: Arc::new(live),
                    signer,
                    recorder,
                    authority_pool: pool,
                    allow_network: o.allow_network,
                    capability_lock_sha384: lock_digest,
                    policy_bundle_sha384: policy_digest,
                    evidence_deadline_ms: o.evidence_deadline_ms,
                });
                let raw_ptr = Arc::as_ptr(&arc) as *mut DaggerScope;
                SCOPE_REGISTRY
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(raw_ptr as usize, arc);
                // SAFETY: `scope_out` is non-null.
                unsafe { *scope_out = raw_ptr };
                DaggerStatus::Ok as c_int
            }
            Err(boxed_err) => {
                let (scope_err, receipt) = *boxed_err;
                if is_valid_mut_ptr(receipt_json_out) {
                    let bytes = receipt_to_json_bytes(&receipt);
                    // SAFETY: `receipt_json_out` is non-null and aligned.
                    unsafe { *receipt_json_out = alloc_dagger_bytes(&bytes) };
                }
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &scope_err.to_string()) };
                match scope_err {
                    ScopeError::QuarantineResetRequired { .. }
                    | ScopeError::InvalidResetEvidence(_) => {
                        DaggerStatus::ErrScopeQuarantined as c_int
                    }
                    _ => DaggerStatus::ErrScopeAuthorityViolation as c_int,
                }
            }
        }
    })
}

/// # Safety
/// All pointers must follow `specs/abi/dagger.h` contracts for `LIBDAGGER_1.1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_scope_derive(
    parent: *mut DaggerScope,
    opts: *const DaggerScopeDeriveOptions,
    child_out: *mut *mut DaggerScope,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if is_valid_mut_ptr(child_out) {
            // SAFETY: Caller contract for `child_out`.
            unsafe { *child_out = std::ptr::null_mut() };
        }
        if !is_valid_mut_ptr(parent) || !is_valid_mut_ptr(child_out) {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_derive: NULL or misaligned argument") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let Some(p) = acquire_scope(parent) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_derive: invalid parent scope") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        // SAFETY: Reads only leading `struct_size` before forming `&DaggerScopeDeriveOptions`.
        let o = match unsafe { validate_and_borrow_options(opts) } {
            Ok(r) => r,
            Err(DaggerStatus::ErrStructSize) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_derive: struct_size mismatch") };
                return DaggerStatus::ErrStructSize as c_int;
            }
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_derive: NULL or misaligned argument") };
                return st as c_int;
            }
        };
        if o.flags != 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_derive: unknown flags") };
            return DaggerStatus::ErrUnknownFlags as c_int;
        }
        let child_lease_id = match unsafe { cstr_opt(o.child_lease_id) } {
            Ok(Some(s)) if !s.trim().is_empty() => s.to_string(),
            _ => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_derive: child_lease_id is required") };
                return DaggerStatus::ErrInvalidArg as c_int;
            }
        };
        let child_scope_urn = match unsafe { cstr_opt(o.child_scope_urn) } {
            Ok(Some(s)) if !s.trim().is_empty() => s.to_string(),
            _ => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_derive: child_scope_urn is required") };
                return DaggerStatus::ErrInvalidArg as c_int;
            }
        };
        let child_pool = match pool_from_c(o.allowed_pool) {
            Ok(pool) => pool,
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_derive: invalid allowed_pool") };
                return st as c_int;
            }
        };

        // I4: Phase guard (Draining / Closed / cancelled)
        if p.inner.phase() != ScopePhase::Serving || p.inner.is_cancelled() {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "I4: cannot derive child from non-Serving or cancelled parent",
                )
            };
            return DaggerStatus::ErrScopeDraining as c_int;
        }
        // I1: Strict authority attenuation
        if pool_rank(child_pool) > pool_rank(p.authority_pool)
            || (o.allow_network && !p.allow_network)
        {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "I1: child authority exceeds parent capability lease",
                )
            };
            return DaggerStatus::ErrScopeAuthorityViolation as c_int;
        }
        // I2: Strict deadline bound (no extension past parent remaining)
        let parent_rem_ms =
            u64::try_from(p.inner.deadline_remaining().as_millis()).unwrap_or(u64::MAX);
        let child_dl_ms = if o.deadline_ms == 0 {
            parent_rem_ms
        } else if o.deadline_ms > parent_rem_ms {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "I2: child deadline exceeds parent remaining deadline",
                )
            };
            return DaggerStatus::ErrScopeAuthorityViolation as c_int;
        } else {
            o.deadline_ms
        };

        let child_ev_ms = if o.evidence_deadline_ms == 0 {
            p.evidence_deadline_ms
        } else {
            o.evidence_deadline_ms
        };
        let parent_snap = p.inner.snapshot();
        let child_budget = ScopeBudget {
            steps: o.budget_steps,
            wall_ms: o.budget_wall_ms,
            checkpoints: o.budget_checkpoints,
            branches: o.budget_branches,
            output_bytes: o.budget_output_bytes,
            cpu_millicores: 0,
            memory_mib: 0,
        };
        let att = ScopeAttenuation {
            child_lease_id,
            child_scope_urn,
            kind: LeaseKind::Context,
            authority: default_capability_lease(
                "spiffe://ckodex.internal/ns/dagger/sa/cabi-child",
                child_pool,
                o.allow_network,
                child_dl_ms.max(1),
            ),
            requested_deadline_ms: child_dl_ms.max(1),
            budget: child_budget,
            evidence_deadline_ms: child_ev_ms,
            revocable_by: vec![parent_snap.lease_id],
        };
        match p.inner.derive(att) {
            Ok(child) => {
                let arc = Arc::new(DaggerScope {
                    inner: Arc::new(child),
                    signer: Arc::clone(&p.signer),
                    recorder: Arc::clone(&p.recorder),
                    authority_pool: child_pool,
                    allow_network: o.allow_network,
                    capability_lock_sha384: p.capability_lock_sha384.clone(),
                    policy_bundle_sha384: p.policy_bundle_sha384.clone(),
                    evidence_deadline_ms: child_ev_ms,
                });
                let raw_ptr = Arc::as_ptr(&arc) as *mut DaggerScope;
                SCOPE_REGISTRY
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(raw_ptr as usize, arc);
                // SAFETY: `child_out` is non-null.
                unsafe { *child_out = raw_ptr };
                DaggerStatus::Ok as c_int
            }
            Err(e) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &e.to_string()) };
                match e {
                    libdagger_domain::DeriveError::Draining
                    | libdagger_domain::DeriveError::Closed
                    | libdagger_domain::DeriveError::NotServing(_)
                    | libdagger_domain::DeriveError::Cancelled(_) => {
                        DaggerStatus::ErrScopeDraining as c_int
                    }
                    libdagger_domain::DeriveError::BudgetExhausted(_) => {
                        DaggerStatus::ErrScopeBudgetExhausted as c_int
                    }
                    _ => DaggerStatus::ErrScopeAuthorityViolation as c_int,
                }
            }
        }
    })
}

/// # Safety
/// All pointers must follow `specs/abi/dagger.h` contracts for `LIBDAGGER_1.1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_scope_cancel(
    scope: *mut DaggerScope,
    cause: c_int,
    level: c_int,
    detail: *const c_char,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(scope) {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_cancel: NULL or misaligned scope") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let detail_str = match unsafe { cstr_opt(detail) } {
            Ok(opt) => opt.unwrap_or(""),
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_cancel: detail must be valid UTF-8") };
                return status as c_int;
            }
        };
        let parsed_cause = match cancel_cause_from_c(cause, detail_str) {
            Ok(c) => c,
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_cancel: invalid cancel cause") };
                return st as c_int;
            }
        };
        let parsed_level = match cancel_level_from_c(level) {
            Ok(l) => l,
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_cancel: invalid cancel level") };
                return st as c_int;
            }
        };
        let Some(s) = acquire_scope(scope) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_cancel: invalid scope") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        s.inner.cancel(parsed_cause, parsed_level);
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// All pointers must follow `specs/abi/dagger.h` contracts for `LIBDAGGER_1.1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_scope_heartbeat(
    scope: *mut DaggerScope,
    acked: bool,
    remote_revoked: bool,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_mut_ptr(scope) {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_heartbeat: NULL or misaligned scope") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let Some(s) = acquire_scope(scope) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_heartbeat: invalid scope") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let _ = s.inner.record_heartbeat(acked, remote_revoked);
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// All pointers must follow `specs/abi/dagger.h` contracts for `LIBDAGGER_1.1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_scope_status(
    scope: *const DaggerScope,
    status_out: *mut DaggerScopeStatus,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_ptr(scope) || !is_valid_mut_ptr(status_out) {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_status: NULL or misaligned argument") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let Some(s) = acquire_scope(scope) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_status: invalid scope") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let snap = s.inner.snapshot();
        let (first_cause, effective_cause, cancel_level) = match &snap.cancel_record {
            Some(rec) => (
                cancel_cause_to_c(&rec.first_cause),
                cancel_cause_to_c(&rec.effective_cause),
                cancel_level_to_c(rec.level),
            ),
            None => (0, 0, 1),
        };
        let out = DaggerScopeStatus {
            phase: scope_phase_to_c(snap.phase),
            first_cause,
            effective_cause,
            cancel_level,
            deadline_remaining_ms: snap.deadline_remaining_ms,
            budget_wall_ms_remaining: snap.budget_remaining.wall_ms,
            budget_output_bytes_remaining: snap.budget_remaining.output_bytes,
            budget_steps_remaining: snap.budget_remaining.steps,
            heartbeat_missed: snap.heartbeat_missed,
            open_children: count_open_children(&snap.children),
            cancelled: snap.cancel_record.is_some(),
        };
        // SAFETY: `status_out` is non-null.
        unsafe { *status_out = out };
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// All pointers must follow `specs/abi/dagger.h` contracts for `LIBDAGGER_1.1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_scope_export_observability(
    scope: *const DaggerScope,
    json_out: *mut DaggerBytes,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if !is_valid_ptr(scope) || !is_valid_mut_ptr(json_out) {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_scope_export_observability: NULL or misaligned argument",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let Some(s) = acquire_scope(scope) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_export_observability: invalid scope") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let snap = s.inner.snapshot();
        let events = s.inner.events();
        let meta = TraceExportMeta {
            run_id: snap.lease_id.clone(),
            workspace: snap.scope_urn.clone(),
            policy_epoch: s.policy_bundle_sha384.clone(),
            trust_epoch: s.capability_lock_sha384.clone(),
        };
        let trace_snap = s.inner.export_trace_snapshot(&meta);
        let events_json: Vec<serde_json::Value> = events
            .iter()
            .map(|ev| {
                json!({
                    "seq": ev.seq,
                    "timestamp_unix_ms": ev.timestamp_unix_ms,
                    "channel": ev.channel.as_str(),
                    "invariant": ev.invariant,
                    "lease_id": ev.lease_id,
                    "scope_urn": ev.scope_urn,
                    "phase": ev.phase.as_str(),
                    "operation": ev.event.operation_name(),
                    "status_ok": ev.event.status_ok(),
                    "error_summary": ev.event.error_summary(),
                })
            })
            .collect();
        let cancelled_span_count = trace_snap.spans.iter().filter(|sp| !sp.status_ok).count();
        let quarantined = snap
            .cancel_record
            .as_ref()
            .is_some_and(|r| r.is_quarantine());
        let payload = serde_json::to_vec(&json!({
            "lease_id": snap.lease_id,
            "scope_urn": snap.scope_urn,
            "phase": snap.phase.as_str(),
            "traceparent": snap.trace.to_traceparent(),
            "channels": ["telemetry", "execution", "decision", "evidence"],
            "evidence_merkle_root_sha384": trace_snap.evidence_merkle_root_sha384,
            "cancelled_span_count": cancelled_span_count,
            "quarantined": quarantined,
            "open_children": count_open_children(&snap.children),
            "event_count": events_json.len(),
            "events": events_json,
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        // SAFETY: `json_out` is non-null.
        unsafe { *json_out = alloc_dagger_bytes(&payload) };
        DaggerStatus::Ok as c_int
    })
}

/// # Safety
/// All pointers must follow `specs/abi/dagger.h` contracts for `LIBDAGGER_1.1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_execute_graphql_scoped(
    client: *mut DaggerClient,
    scope: *mut DaggerScope,
    graphql_query: *const c_char,
    query_len: usize,
    response_out: *mut DaggerBytes,
    cancel_receipt_out: *mut DaggerBytes,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if is_valid_mut_ptr(response_out) {
            // SAFETY: Caller contract for `response_out`.
            unsafe {
                *response_out = DaggerBytes {
                    data: std::ptr::null(),
                    len: 0,
                };
            }
        }
        if is_valid_mut_ptr(cancel_receipt_out) {
            // SAFETY: Caller contract for `cancel_receipt_out`.
            unsafe {
                *cancel_receipt_out = DaggerBytes {
                    data: std::ptr::null(),
                    len: 0,
                };
            }
        }
        if !is_valid_mut_ptr(client)
            || !is_valid_mut_ptr(scope)
            || query_len == 0
            || !is_valid_mut_ptr(response_out)
        {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_execute_graphql_scoped: invalid argument") };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        if query_len > MAX_GRAPHQL_QUERY_BYTES {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_execute_graphql_scoped: query exceeds maximum size",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        // SAFETY: `safe_slice` rejects null pointer when `query_len > 0`.
        let q_bytes = match unsafe { safe_slice(graphql_query as *const u8, query_len) } {
            Ok(s) => s,
            Err(status) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_execute_graphql_scoped: invalid query buffer",
                    )
                };
                return status as c_int;
            }
        };
        let Ok(q_str) = std::str::from_utf8(q_bytes) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_execute_graphql_scoped: query must be UTF-8",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let Some(c) = acquire_client(client) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_execute_graphql_scoped: invalid client") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let Some(s) = acquire_scope(scope) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_execute_graphql_scoped: invalid scope") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        let op_digest = sha384_hex(q_bytes);
        let started = std::time::Instant::now();

        if s.inner.is_cancelled() || s.inner.deadline_remaining().is_zero() {
            if !s.inner.is_cancelled() {
                s.inner.cancel(CancelCause::Deadline, CancelLevel::Hard);
            }
            let dur_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Err(msg) = emit_scope_cancel_receipt(&s, &op_digest, cancel_receipt_out) {
                s.inner.record_action_event(
                    &op_digest,
                    false,
                    dur_ms,
                    true,
                    Some("cancel receipt emission failed before execution".to_string()),
                );
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &msg) };
                return DaggerStatus::ErrInternal as c_int;
            }
            s.inner.record_action_event(
                &op_digest,
                false,
                dur_ms,
                true,
                Some("scope cancelled before execution".to_string()),
            );
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_execute_graphql_scoped: scope cancelled") };
            return DaggerStatus::ErrCancelled as c_int;
        }

        let scope_deadline = s.inner.deadline_instant();
        let scope_cancel = s.inner.cancel_flag();
        let wire = match s.inner.wire_headers() {
            Ok(w) => w,
            Err(e) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &e.to_string()) };
                return map_domain_error(&e) as c_int;
            }
        };

        let sec_snap = c.secret_snapshot();
        match scoped_execute_for_client(&c, q_str, &wire, &scope_cancel, scope_deadline) {
            Ok(bytes) => {
                if s.inner.is_cancelled() || std::time::Instant::now() >= scope_deadline {
                    if !s.inner.is_cancelled() {
                        s.inner.cancel(CancelCause::Deadline, CancelLevel::Hard);
                    }
                    let dur_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    if let Err(msg) = emit_scope_cancel_receipt(&s, &op_digest, cancel_receipt_out)
                    {
                        s.inner.record_action_event(
                            &op_digest,
                            false,
                            dur_ms,
                            true,
                            Some("cancel receipt emission failed during execution".to_string()),
                        );
                        // SAFETY: Caller contract for `err_out`.
                        unsafe { set_err(err_out, &msg) };
                        return DaggerStatus::ErrInternal as c_int;
                    }
                    s.inner.record_action_event(
                        &op_digest,
                        false,
                        dur_ms,
                        true,
                        Some("scope cancelled during execution".to_string()),
                    );
                    // SAFETY: Caller contract for `err_out`.
                    unsafe { set_err(err_out, "dagger_execute_graphql_scoped: scope cancelled") };
                    return DaggerStatus::ErrCancelled as c_int;
                }
                let dur_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                s.inner
                    .record_action_event(&op_digest, true, dur_ms, false, None);
                // SAFETY: `response_out` is non-null.
                unsafe { *response_out = alloc_dagger_bytes(&bytes) };
                DaggerStatus::Ok as c_int
            }
            Err(e) => {
                let dur_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let scrubbed = scrub_client_error_with_snapshot(&c, e.to_string(), &sec_snap);
                let obs_summary = summarize_error_for_observability(&e, &scrubbed);
                let expired = std::time::Instant::now() >= scope_deadline;
                let client_closing = c.shutdown_cancel.load(Ordering::Acquire);
                let is_cancelled = matches!(e, DomainError::Cancelled)
                    || s.inner.is_cancelled()
                    || expired
                    || client_closing;
                if is_cancelled {
                    if !s.inner.is_cancelled() {
                        let cause = if client_closing {
                            CancelCause::Shutdown(ShutdownPhase::Cancel)
                        } else if expired {
                            CancelCause::Deadline
                        } else {
                            CancelCause::Shutdown(ShutdownPhase::Cancel)
                        };
                        s.inner.cancel(cause, CancelLevel::Hard);
                    }
                    if let Err(msg) = emit_scope_cancel_receipt(&s, &op_digest, cancel_receipt_out)
                    {
                        s.inner.record_action_event(
                            &op_digest,
                            false,
                            dur_ms,
                            true,
                            Some(
                                "cancel receipt emission failed after transport error".to_string(),
                            ),
                        );
                        // SAFETY: Caller contract for `err_out`.
                        unsafe { set_err(err_out, &msg) };
                        return DaggerStatus::ErrInternal as c_int;
                    }
                }
                s.inner.record_action_event(
                    &op_digest,
                    false,
                    dur_ms,
                    is_cancelled,
                    Some(obs_summary),
                );
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &scrubbed) };
                if is_cancelled {
                    DaggerStatus::ErrCancelled as c_int
                } else {
                    map_domain_error(&e) as c_int
                }
            }
        }
    })
}

/// # Safety
/// All pointers must follow `specs/abi/dagger.h` contracts for `LIBDAGGER_1.1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_scope_shutdown(
    scope: *mut DaggerScope,
    opts: *const DaggerScopeShutdownOptions,
    receipt_json_out: *mut DaggerBytes,
    err_out: *mut *mut DaggerError,
) -> c_int {
    run_ffi(|| {
        // SAFETY: Caller contract for `err_out`.
        unsafe { clear_err(err_out) };
        if is_valid_mut_ptr(receipt_json_out) {
            // SAFETY: Caller contract for `receipt_json_out`.
            unsafe {
                *receipt_json_out = DaggerBytes {
                    data: std::ptr::null(),
                    len: 0,
                };
            }
        }
        if !is_valid_mut_ptr(scope) {
            // SAFETY: Caller contract for `err_out`.
            unsafe {
                set_err(
                    err_out,
                    "dagger_scope_shutdown: NULL or misaligned argument",
                )
            };
            return DaggerStatus::ErrInvalidArg as c_int;
        }
        let Some(s) = acquire_scope(scope) else {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_shutdown: invalid scope") };
            return DaggerStatus::ErrInvalidArg as c_int;
        };
        // SAFETY: Reads only leading `struct_size` before forming `&DaggerScopeShutdownOptions`.
        let o = match unsafe { validate_and_borrow_options(opts) } {
            Ok(r) => r,
            Err(DaggerStatus::ErrStructSize) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, "dagger_scope_shutdown: struct_size mismatch") };
                return DaggerStatus::ErrStructSize as c_int;
            }
            Err(st) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe {
                    set_err(
                        err_out,
                        "dagger_scope_shutdown: NULL or misaligned argument",
                    )
                };
                return st as c_int;
            }
        };
        if o.flags != 0 {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, "dagger_scope_shutdown: unknown flags") };
            return DaggerStatus::ErrUnknownFlags as c_int;
        }
        let plan = ShutdownPlan {
            shutdown_deadline_ms: o.shutdown_deadline_ms,
            settle_ms: o.settle_ms,
            cancel_ms: o.cancel_ms,
            abort_ms: o.abort_ms,
            finalize_ms: o.finalize_ms,
            release_ms: o.release_ms,
        };
        if let Err(e) = plan.validate() {
            // SAFETY: Caller contract for `err_out`.
            unsafe { set_err(err_out, &e.to_string()) };
            return DaggerStatus::ErrScopeAuthorityViolation as c_int;
        }
        match s.inner.shutdown(plan, |_dep| {}) {
            Ok(receipt) => {
                if is_valid_mut_ptr(receipt_json_out) {
                    let bytes = receipt_to_json_bytes(&receipt);
                    // SAFETY: `receipt_json_out` is non-null and aligned.
                    unsafe { *receipt_json_out = alloc_dagger_bytes(&bytes) };
                }
                DaggerStatus::Ok as c_int
            }
            Err(e) => {
                // SAFETY: Caller contract for `err_out`.
                unsafe { set_err(err_out, &e.to_string()) };
                DaggerStatus::ErrScopeAuthorityViolation as c_int
            }
        }
    })
}

/// # Safety
/// `scope` must be null or a valid pointer returned by `dagger_scope_boot` or `dagger_scope_derive`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_scope_free(scope: *mut DaggerScope) {
    let _ = run_ffi(|| {
        if is_valid_mut_ptr(scope) {
            let removed = SCOPE_REGISTRY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&(scope as usize));
            drop(removed);
        }
        0
    });
}

/// # Safety
/// `err` must be null or a valid pointer created by `libdagger-ffi`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dagger_error_free(err: *mut DaggerError) {
    let _ = run_ffi(|| {
        if is_valid_mut_ptr(err) {
            // SAFETY: Caller transfers ownership back.
            unsafe { drop(Box::from_raw(err)) };
        }
        0
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_scrubbing_redacts_registered_plaintext_from_error_messages() {
        let counter = Arc::new(AtomicUsize::new(0));
        let mut active = HashMap::new();
        let bytes = b"s3cr3t-tok3n-value".to_vec();
        assert!(try_reserve_secret_bytes(&counter, bytes.len()));
        active.insert(
            1,
            StoredSecret {
                plaintext: Arc::new(TrackedSecret {
                    bytes: Zeroizing::new(bytes),
                    counter: Arc::clone(&counter),
                }),
            },
        );
        let patterns = collect_unique_patterns(&active, &[]);
        let msg = scrub_with_patterns(
            "upstream rejected header s3cr3t-tok3n-value (401)",
            &patterns,
        );
        assert!(!msg.contains("s3cr3t-tok3n-value"));
        assert!(msg.contains(REDACTED_MARKER));
        drop(active);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;
    use std::thread;

    use libdagger_adapters::{MlDsa87Signer, OFFLINE_BUNDLE_CONTEXT, SignedOfflineBundle};
    use libdagger_domain::sha384_hex;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use rustls::ServerConfig;
    use rustls::crypto::CryptoProvider;
    use rustls::server::WebPkiClientVerifier;
    use rustls_pki_types::PrivateKeyDer;

    static TEST_FIPS_LOCK: Mutex<()> = Mutex::new(());
    static TEST_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl EnvGuard {
        fn set(key: &'static str, val: &str) -> Self {
            let lock = TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prev = std::env::var_os(key);
            unsafe { std::env::set_var(key, val) };
            Self {
                key,
                prev,
                _lock: lock,
            }
        }

        fn remove(key: &'static str) -> Self {
            let lock = TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prev = std::env::var_os(key);
            unsafe { std::env::remove_var(key) };
            Self {
                key,
                prev,
                _lock: lock,
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            if let Some(prev) = self.prev.take() {
                unsafe { std::env::set_var(self.key, prev) };
            } else {
                unsafe { std::env::remove_var(self.key) };
            }
        }
    }

    fn drain_http_req<S: Read>(stream: &mut S) {
        let mut raw = Vec::new();
        let mut buf = [0u8; 2048];
        let header_end = loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                }
            }
        };
        let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let cl = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
            .and_then(|l| l.split_once(':'))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while raw.len().saturating_sub(header_end) < cl {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        }
    }

    fn init_transitional() {
        let init_opts = DaggerInitOptions {
            struct_size: size_of::<DaggerInitOptions>(),
            flags: 0,
            crypto_profile: CRYPTO_PROFILE_CNSA2_TRANSITIONAL_X509,
            require_fips_post: cfg!(feature = "fips"),
            simulate_post_failure: false,
            trusted_root_path: std::ptr::null(),
        };
        let mut err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(unsafe { dagger_init(&init_opts, &mut err) }, 0);
        unsafe { dagger_error_free(err) };
    }

    #[test]
    fn ffi_executes_real_loopback_graphql_session() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        init_transitional();

        let _env = EnvGuard::remove("DAGGER_SESSION_TOKEN");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            drain_http_req(&mut sock);
            let body = r#"{"data":{"ffi":"loopback-ok"}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            let _ = sock.read(&mut drain);
        });

        let uri = CString::new(format!("http://{addr}/query")).unwrap();
        let copts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut client: *mut DaggerClient = std::ptr::null_mut();
        let mut err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_open(&copts, &mut client, &mut err) },
            0
        );
        assert!(!client.is_null());

        let q = CString::new("{ffi}").unwrap();
        let mut resp = DaggerBytes {
            data: std::ptr::null(),
            len: 0,
        };
        assert_eq!(
            unsafe {
                dagger_execute_graphql(
                    client,
                    q.as_ptr(),
                    q.as_bytes().len(),
                    std::ptr::null(),
                    &mut resp,
                    &mut err,
                )
            },
            DaggerStatus::ErrCryptoPolicyViolation as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        unsafe { std::env::set_var("DAGGER_SESSION_TOKEN", "loopback-unit-test") };
        assert_eq!(
            unsafe {
                dagger_execute_graphql(
                    client,
                    q.as_ptr(),
                    q.as_bytes().len(),
                    std::ptr::null(),
                    &mut resp,
                    &mut err,
                )
            },
            0
        );
        drop(_env);
        let slice = unsafe { std::slice::from_raw_parts(resp.data, resp.len) };
        assert_eq!(
            std::str::from_utf8(slice).unwrap(),
            r#"{"data":{"ffi":"loopback-ok"}}"#
        );

        unsafe {
            dagger_bytes_free(&mut resp);
            dagger_error_free(err);
            dagger_client_close(client);
        }
        srv.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn ffi_executes_real_unix_domain_socket_and_concurrent_async_eval() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        init_transitional();

        let sock_path =
            std::env::temp_dir().join(format!("libdagger-ffi-uds-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        let srv = thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                drain_http_req(&mut stream);
                let body = format!("{{\"data\":{{\"uds_call\":{idx}}}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let mut drain = [0u8; 256];
                let _ = stream.read(&mut drain);
            }
        });

        let uri = CString::new(format!("unix://{}", sock_path.display())).unwrap();
        let copts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut client: *mut DaggerClient = std::ptr::null_mut();
        let mut err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_open(&copts, &mut client, &mut err) },
            0
        );

        #[derive(Clone, Copy)]
        struct SendClientPtr(*mut DaggerClient);
        // SAFETY: `DaggerClient` synchronizes mutable state via `Mutex` and outlives worker joins.
        unsafe impl Send for SendClientPtr {}

        let shared_cli = SendClientPtr(client);
        let t1 = thread::spawn(move || {
            let cli = shared_cli;
            let q = CString::new("{uds}").unwrap();
            let mut e: *mut DaggerError = std::ptr::null_mut();
            assert_eq!(
                unsafe {
                    dagger_eval_async(
                        cli.0,
                        q.as_ptr(),
                        q.as_bytes().len(),
                        std::ptr::null(),
                        None,
                        None,
                        std::ptr::null_mut(),
                        &mut e,
                    )
                },
                0
            );
            unsafe { dagger_error_free(e) };
        });
        let t2 = thread::spawn(move || {
            let cli = shared_cli;
            let q = CString::new("{uds}").unwrap();
            let mut e: *mut DaggerError = std::ptr::null_mut();
            assert_eq!(
                unsafe {
                    dagger_eval_async(
                        cli.0,
                        q.as_ptr(),
                        q.as_bytes().len(),
                        std::ptr::null(),
                        None,
                        None,
                        std::ptr::null_mut(),
                        &mut e,
                    )
                },
                0
            );
            unsafe { dagger_error_free(e) };
        });
        t1.join().unwrap();
        t2.join().unwrap();

        let mut events: [DaggerEvent; 4] = unsafe { std::mem::zeroed() };
        let mut count = 0usize;
        assert_eq!(
            unsafe {
                dagger_client_drain_events(client, events.as_mut_ptr(), 4, &mut count, &mut err)
            },
            0
        );
        assert_eq!(count, 2);
        for ev in events.iter_mut().take(count) {
            let body = unsafe { std::slice::from_raw_parts(ev.payload.data, ev.payload.len) };
            let text = std::str::from_utf8(body).unwrap();
            assert!(text.contains("uds_call"));
            unsafe { dagger_bytes_free(&mut ev.payload) };
        }

        unsafe {
            dagger_error_free(err);
            dagger_client_close(client);
        }
        srv.join().unwrap();
        let _ = fs::remove_file(&sock_path);
    }

    #[test]
    fn ffi_executes_real_cnsa2_mtls_and_verifies_signed_mldsa87_bundle() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        init_transitional();
        let _env = EnvGuard::set("DAGGER_SESSION_TOKEN", "tls-mtls-test");

        let dir = std::env::temp_dir().join(format!("libdagger-ffi-tls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ca_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "FFI Test CA");
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_kp);

        let srv_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let srv_cert = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&srv_kp, &ca_issuer)
            .unwrap();

        let cli_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let cli_cert = CertificateParams::new(vec!["runner".to_string()])
            .unwrap()
            .signed_by(&cli_kp, &ca_issuer)
            .unwrap();

        let ca_path = dir.join("ca.pem");
        let cli_cert_path = dir.join("cli.pem");
        let cli_key_path = dir.join("cli.key");
        fs::write(&ca_path, ca_cert.pem()).unwrap();
        fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
        fs::write(&cli_key_path, cli_kp.serialize_pem()).unwrap();

        let mut store = rustls::RootCertStore::empty();
        store.add(ca_cert.der().clone()).unwrap();
        let store_arc = Arc::new(store);
        let base = rustls::crypto::aws_lc_rs::default_provider();
        let srv_provider = Arc::new(CryptoProvider {
            cipher_suites: vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
            ..base
        });
        let verifier =
            WebPkiClientVerifier::builder_with_provider(store_arc, Arc::clone(&srv_provider))
                .build()
                .unwrap();
        let srv_cfg = ServerConfig::builder_with_provider(srv_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![srv_cert.der().clone()],
                PrivateKeyDer::Pkcs8(srv_kp.serialize_der().into()),
            )
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(Arc::new(srv_cfg)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            tls.conn.complete_io(&mut tls.sock).unwrap();
            drain_http_req(&mut tls);
            let body = r#"{"data":{"tls_ffi":"mlkem1024-ok"}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(resp.as_bytes()).unwrap();
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.conn.complete_io(&mut tls.sock);
            let _ = tls
                .sock
                .set_read_timeout(Some(std::time::Duration::from_millis(100)));
            let mut drain = [0u8; 256];
            let _ = tls.read(&mut drain);
        });

        let uri = CString::new(format!(
            "tls://{addr}?ca_path={}&cert_path={}&key_path={}&server_name=localhost",
            ca_path.display(),
            cli_cert_path.display(),
            cli_key_path.display()
        ))
        .unwrap();
        let copts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut client: *mut DaggerClient = std::ptr::null_mut();
        let mut err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_open(&copts, &mut client, &mut err) },
            0
        );

        let q = CString::new("{tls_ffi}").unwrap();
        let mut resp = DaggerBytes {
            data: std::ptr::null(),
            len: 0,
        };
        assert_eq!(
            unsafe {
                dagger_execute_graphql(
                    client,
                    q.as_ptr(),
                    q.as_bytes().len(),
                    std::ptr::null(),
                    &mut resp,
                    &mut err,
                )
            },
            0
        );
        let resp_str =
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(resp.data, resp.len) })
                .unwrap();
        assert_eq!(resp_str, r#"{"data":{"tls_ffi":"mlkem1024-ok"}}"#);

        // Verify real signed ML-DSA-87 bundle on disk + fail closed on tamper
        let digest_ref = "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
        let payload_sha384 = sha384_hex(b"slsa-v1.0-ffi");
        let signer = MlDsa87Signer::from_seed([0x77; 32]);
        let msg = format!("{digest_ref}|{payload_sha384}");
        let sig = signer
            .sign_with_context(msg.as_bytes(), OFFLINE_BUNDLE_CONTEXT)
            .unwrap();
        let bundle = SignedOfflineBundle {
            artifact_digest_ref: digest_ref.to_string(),
            algorithm: "ML-DSA-87".to_string(),
            payload_sha384,
            verifying_key_hex: signer.verifying_key_hex(),
            signature_hex: hex::encode(sig),
        };
        let bundle_path = dir.join("bundle.json");
        let root_path = dir.join("trusted_root.json");
        fs::write(&bundle_path, serde_json::to_vec(&bundle).unwrap()).unwrap();
        let vk_sha384 = sha384_hex(&hex::decode(signer.verifying_key_hex()).unwrap());
        fs::write(
            &root_path,
            format!(
                r#"{{"offlineOnly":true,"tufRequired":false,"tlogs":[{{"hashAlgorithm":"SHA2_384"}}],"trustedSigners":[{{"algorithm":"ML-DSA-87","verifyingKeySha384":"{vk_sha384}"}}]}}"#
            ),
        )
        .unwrap();

        let ref_c = CString::new(digest_ref).unwrap();
        let bundle_c = CString::new(bundle_path.to_str().unwrap()).unwrap();
        let root_c = CString::new(root_path.to_str().unwrap()).unwrap();
        let vopts = DaggerVerifyOptions {
            struct_size: size_of::<DaggerVerifyOptions>(),
            flags: 0,
            artifact_digest_ref: ref_c.as_ptr(),
            bundle_path: bundle_c.as_ptr(),
            trusted_root_path: root_c.as_ptr(),
            require_offline: true,
        };
        assert_eq!(
            unsafe { dagger_verify_artifact(client, &vopts, &mut err) },
            0
        );

        let mut tampered = bundle;
        tampered.payload_sha384 = sha384_hex(b"tampered");
        fs::write(&bundle_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert_eq!(
            unsafe { dagger_verify_artifact(client, &vopts, &mut err) },
            DaggerStatus::ErrSlsaUnverified as c_int
        );

        unsafe {
            dagger_bytes_free(&mut resp);
            dagger_error_free(err);
            dagger_client_close(client);
        }
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ffi_fails_closed_on_missing_ca_or_offline_bundle_files() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        init_transitional();

        let _env = EnvGuard::set("DAGGER_SESSION_TOKEN", "tls-unit-test");

        // 1. Missing ca_path file on tls:// must fail closed with ErrIo
        let bad_ca_uri = CString::new("tls://127.0.0.1:9?ca_path=/nonexistent/ckx-ca.pem").unwrap();
        let copts1 = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: bad_ca_uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut client: *mut DaggerClient = std::ptr::null_mut();
        let mut err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_open(&copts1, &mut client, &mut err) },
            0
        );
        let q = CString::new("{version}").unwrap();
        let mut resp = DaggerBytes {
            data: std::ptr::null(),
            len: 0,
        };
        let status_missing_ca = unsafe {
            dagger_execute_graphql(
                client,
                q.as_ptr(),
                q.as_bytes().len(),
                std::ptr::null(),
                &mut resp,
                &mut err,
            )
        };
        drop(_env);
        assert_eq!(status_missing_ca, DaggerStatus::ErrIo as c_int);
        unsafe {
            dagger_error_free(err);
            dagger_client_close(client);
        }

        // 2. Omitted ca_path on tls:// must fail closed with ErrCryptoPolicyViolation
        let no_ca_uri = CString::new("tls://127.0.0.1:9").unwrap();
        let copts2 = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: no_ca_uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        client = std::ptr::null_mut();
        err = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_open(&copts2, &mut client, &mut err) },
            0
        );
        assert_eq!(
            unsafe {
                dagger_execute_graphql(
                    client,
                    q.as_ptr(),
                    q.as_bytes().len(),
                    std::ptr::null(),
                    &mut resp,
                    &mut err,
                )
            },
            DaggerStatus::ErrCryptoPolicyViolation as c_int
        );
        unsafe {
            dagger_error_free(err);
        }

        // 3. Missing bundle_path / trusted_root_path must fail closed with ErrSlsaUnverified
        let ref_c = CString::new("registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6").unwrap();
        let bad_bundle = CString::new("/nonexistent/bundle.json").unwrap();
        let bad_root = CString::new("/nonexistent/trusted_root.json").unwrap();
        let vopts = DaggerVerifyOptions {
            struct_size: size_of::<DaggerVerifyOptions>(),
            flags: 0,
            artifact_digest_ref: ref_c.as_ptr(),
            bundle_path: bad_bundle.as_ptr(),
            trusted_root_path: bad_root.as_ptr(),
            require_offline: true,
        };
        assert_eq!(
            unsafe { dagger_verify_artifact(client, &vopts, &mut err) },
            DaggerStatus::ErrSlsaUnverified as c_int
        );
        unsafe {
            dagger_error_free(err);
            dagger_client_close(client);
        }
    }

    #[test]
    fn ffi_rejects_tls_cert_path_query_bypass_without_token() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        init_transitional();

        let _env = EnvGuard::remove("DAGGER_SESSION_TOKEN");

        let cases = [
            "tls://127.0.0.1:9?ca_path=/nonexistent/ca.pem&cert_path=",
            "tls://127.0.0.1:9?ca_path=/nonexistent/ca.pem&x=cert_path=1",
            "tls://127.0.0.1:9?ca_path=/nonexistent/ca.pem&cert_path=/nonexistent/cli.pem",
        ];
        let q = CString::new("{version}").unwrap();
        for raw_uri in cases {
            let uri = CString::new(raw_uri).unwrap();
            let copts = DaggerClientOptions {
                struct_size: size_of::<DaggerClientOptions>(),
                flags: 0,
                engine_uri: uri.as_ptr(),
                spiffe_socket_path: std::ptr::null(),
                ca_pem_path: std::ptr::null(),
                oidc_jwks_path: std::ptr::null(),
                allow_private_network_issuer: false,
            };
            let mut client: *mut DaggerClient = std::ptr::null_mut();
            let mut err: *mut DaggerError = std::ptr::null_mut();
            assert_eq!(
                unsafe { dagger_client_open(&copts, &mut client, &mut err) },
                0
            );
            let mut resp = DaggerBytes {
                data: std::ptr::null(),
                len: 0,
            };
            let status = unsafe {
                dagger_execute_graphql(
                    client,
                    q.as_ptr(),
                    q.as_bytes().len(),
                    std::ptr::null(),
                    &mut resp,
                    &mut err,
                )
            };
            unsafe {
                dagger_error_free(err);
                dagger_client_close(client);
            }
            assert_eq!(
                status,
                DaggerStatus::ErrCryptoPolicyViolation as c_int,
                "URI {raw_uri} must not bypass DAGGER_SESSION_TOKEN enforcement"
            );
        }
    }

    #[test]
    fn leased_scope_cabi_layout_and_invariants() {
        assert_eq!(size_of::<DaggerScopeOptions>(), 120);
        assert_eq!(size_of::<DaggerScopeDeriveOptions>(), 88);
        assert_eq!(size_of::<DaggerScopeShutdownOptions>(), 64);
        assert_eq!(size_of::<DaggerScopeStatus>(), 56);
        assert_eq!(dagger_abi_version(), (1 << 16) | (2 << 8));

        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut err: *mut DaggerError = std::ptr::null_mut();
        if !fips_initialized() {
            let init = DaggerInitOptions {
                struct_size: size_of::<DaggerInitOptions>(),
                flags: 0,
                crypto_profile: CRYPTO_PROFILE_CNSA2_STRICT,
                require_fips_post: cfg!(feature = "fips"),
                simulate_post_failure: false,
                trusted_root_path: std::ptr::null(),
            };
            assert_eq!(unsafe { dagger_init(&init, &mut err) }, 0);
        }

        // Negative: valid self-signed ML-DSA-87 reset evidence from unpinned key MUST fail closed
        let rogue = MlDsa87Signer::from_seed([0xCC; 32]);
        let ev_bytes = emit_cabi_init_failed_json(
            "rogue-reset",
            "urn:ckx:scope:rust-ffi-test",
            "test",
            &rogue,
            &Arc::new(Mutex::new(MerkleFlightRecorder::new())),
        )
        .unwrap();
        let _ = ev_bytes;
        let q_sha = sha384_hex(b"quarantine-receipt");
        let reset_ev = ResetEvidence::new(
            "urn:ckx:scope:rust-ffi-test",
            &q_sha,
            "human:secops",
            "self-signed attempt",
            1_765_000_000_000,
        )
        .unwrap();
        let reset_msg = format!(
            "reset|{}|{}|{}",
            reset_ev.scope_urn, reset_ev.quarantined_receipt_sha384, reset_ev.reset_sha384
        );
        let reset_sig = rogue
            .sign_with_context(reset_msg.as_bytes(), RESET_EVIDENCE_CONTEXT)
            .unwrap();
        let self_signed_reset = json!({
            "algorithm": "ML-DSA-87",
            "scope_urn": reset_ev.scope_urn,
            "quarantined_receipt_sha384": reset_ev.quarantined_receipt_sha384,
            "approved_by_actor": reset_ev.approved_by_actor,
            "reason": reset_ev.reason,
            "issued_at_unix_ms": reset_ev.issued_at_unix_ms,
            "reset_sha384": reset_ev.reset_sha384,
            "verifying_key_hex": rogue.verifying_key_hex(),
            "signature_hex": hex::encode(reset_sig),
        })
        .to_string();
        assert!(
            verify_reset_evidence_json(&self_signed_reset, "urn:ckx:scope:rust-ffi-test").is_err(),
            "self-signed unpinned ML-DSA-87 reset evidence must fail closed"
        );
        assert!(!is_human_or_secops("human:alice "));
        assert!(!is_human_or_secops("secops/ oncall"));
        assert!(!is_human_or_secops("spiffe://ckodex.internal/secops/ ops"));
        assert!(is_human_or_secops("human:alice"));
        assert!(is_human_or_secops("secops/oncall"));
        assert!(is_human_or_secops("spiffe://ckodex.internal/secops/ops"));

        let lease_id = CString::new("rust-ffi-root").unwrap();
        let scope_urn = CString::new("urn:ckx:scope:rust-ffi-test").unwrap();

        // I9: Quarantine boot without reset evidence fails closed with init_failed receipt
        let mut q_scope: *mut DaggerScope = std::ptr::null_mut();
        let mut q_receipt = DaggerBytes {
            data: std::ptr::null(),
            len: 0,
        };
        let q_opts = DaggerScopeOptions {
            struct_size: size_of::<DaggerScopeOptions>(),
            flags: 0,
            lease_id: lease_id.as_ptr(),
            scope_urn: scope_urn.as_ptr(),
            capability_lock_sha384: std::ptr::null(),
            policy_bundle_sha384: std::ptr::null(),
            reset_evidence_json: std::ptr::null(),
            deadline_ms: 5_000,
            evidence_deadline_ms: 500,
            heartbeat_interval_ms: 500,
            budget_wall_ms: 5_000,
            budget_output_bytes: 4096,
            budget_steps: 10,
            budget_checkpoints: 4,
            budget_branches: 2,
            allowed_pool: 0,
            last_shutdown_cause: 7,
            allow_network: false,
        };
        assert_eq!(
            unsafe { dagger_scope_boot(&q_opts, &mut q_scope, &mut q_receipt, &mut err) },
            DaggerStatus::ErrScopeQuarantined as c_int
        );
        assert!(q_scope.is_null());
        assert!(q_receipt.len > 0);
        unsafe {
            dagger_bytes_free(&mut q_receipt);
            dagger_error_free(err);
        }

        // I9: Quarantine boot with valid ML-DSA-87 human reset evidence from pinned authority succeeds
        let signer = MlDsa87Signer::generate_random().unwrap();
        let signer_vk_sha = sha384_hex(&hex::decode(signer.verifying_key_hex()).unwrap());
        RESET_AUTHORITIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert("human:operator".to_string(), signer_vk_sha);
        let ev = ResetEvidence::new(
            "urn:ckx:scope:rust-ffi-test",
            "sha384:deadbeef",
            "human:operator",
            "verified clean state",
            scope_now_unix_ms(),
        )
        .unwrap();
        let signed = libdagger_adapters::SignedResetEvidence::sign(&signer, ev).unwrap();
        let reset_json = CString::new(
            serde_json::to_string(&json!({
                "scope_urn": signed.evidence.scope_urn,
                "quarantined_receipt_sha384": signed.evidence.quarantined_receipt_sha384,
                "approved_by_actor": signed.evidence.approved_by_actor,
                "reason": signed.evidence.reason,
                "issued_at_unix_ms": signed.evidence.issued_at_unix_ms,
                "reset_sha384": signed.evidence.reset_sha384,
                "algorithm": signed.algorithm,
                "verifying_key_hex": signed.verifying_key_hex,
                "signature_hex": signed.signature_hex,
            }))
            .unwrap(),
        )
        .unwrap();
        let ok_opts = DaggerScopeOptions {
            reset_evidence_json: reset_json.as_ptr(),
            ..q_opts
        };
        let mut root_scope: *mut DaggerScope = std::ptr::null_mut();
        let mut boot_receipt = DaggerBytes {
            data: std::ptr::null(),
            len: 0,
        };
        assert_eq!(
            unsafe { dagger_scope_boot(&ok_opts, &mut root_scope, &mut boot_receipt, &mut err) },
            DaggerStatus::Ok as c_int
        );
        assert!(!root_scope.is_null());
        unsafe {
            dagger_bytes_free(&mut boot_receipt);
        }

        let sd_opts = DaggerScopeShutdownOptions {
            struct_size: size_of::<DaggerScopeShutdownOptions>(),
            flags: 0,
            shutdown_deadline_ms: 2_000,
            settle_ms: 500,
            cancel_ms: 500,
            abort_ms: 400,
            finalize_ms: 400,
            release_ms: 200,
        };
        let mut sd_receipt = DaggerBytes {
            data: std::ptr::null(),
            len: 0,
        };
        // Invalid UTF-8 detail must fail closed with ErrInvalidArg
        let bad_detail: [u8; 3] = [0xff, 0xfe, 0x00];
        let mut bad_err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                dagger_scope_cancel(
                    root_scope,
                    1,
                    1,
                    bad_detail.as_ptr() as *const c_char,
                    &mut bad_err,
                )
            },
            DaggerStatus::ErrInvalidArg as c_int
        );
        unsafe { dagger_error_free(bad_err) };

        assert_eq!(
            unsafe { dagger_scope_shutdown(root_scope, &sd_opts, &mut sd_receipt, &mut err) },
            DaggerStatus::Ok as c_int
        );
        unsafe {
            dagger_bytes_free(&mut sd_receipt);
            dagger_scope_free(root_scope);
        }

        // Failed dagger_init must not clobber existing RESET_AUTHORITIES
        let ra_before = RESET_AUTHORITIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let fail_init = DaggerInitOptions {
            struct_size: size_of::<DaggerInitOptions>(),
            flags: 0,
            crypto_profile: CRYPTO_PROFILE_CNSA2_STRICT,
            require_fips_post: false,
            simulate_post_failure: true,
            trusted_root_path: std::ptr::null(),
        };
        let mut fail_err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_init(&fail_init, &mut fail_err) },
            DaggerStatus::ErrFipsPostFailed as c_int
        );
        unsafe { dagger_error_free(fail_err) };
        let ra_after = RESET_AUTHORITIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(ra_before, ra_after);
    }

    #[test]
    fn ffi_adversarial_memory_safety_null_misaligned_double_free_and_bounds() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        init_transitional();

        // 1. safe_slice helper: zero-len with null ptr succeeds; non-zero with null, huge len, or overflow fail.
        assert_eq!(unsafe { safe_slice(std::ptr::null(), 0) }, Ok(&[][..]));
        assert_eq!(
            unsafe { safe_slice(std::ptr::null(), 8) },
            Err(DaggerStatus::ErrInvalidArg)
        );
        let dummy_byte = 0u8;
        assert_eq!(
            unsafe { safe_slice(&dummy_byte, usize::MAX) },
            Err(DaggerStatus::ErrInvalidArg)
        );
        assert_eq!(
            unsafe { safe_slice(std::ptr::without_provenance::<u8>(usize::MAX - 2), 8) },
            Err(DaggerStatus::ErrInvalidArg)
        );

        // 1b. Invalid UTF-8 in oidc_jwks_path fails closed instead of silently skipping validation.
        let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
        let mut cli_ptr: *mut DaggerClient = std::ptr::null_mut();
        let mut jwks_err: *mut DaggerError = std::ptr::null_mut();
        let bad_cli_opts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: c"http://127.0.0.1:1/query".as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: bad_utf8.as_ptr() as *const c_char,
            allow_private_network_issuer: false,
        };
        assert_eq!(
            unsafe { dagger_client_open(&bad_cli_opts, &mut cli_ptr, &mut jwks_err) },
            DaggerStatus::ErrInvalidArg as c_int
        );
        assert!(cli_ptr.is_null());
        unsafe { dagger_error_free(jwks_err) };

        // 2. Null & misaligned pointers rejected safely without dereferencing.
        let mut err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_init(std::ptr::null(), &mut err) },
            DaggerStatus::ErrInvalidArg as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        let misaligned_init = std::ptr::without_provenance::<DaggerInitOptions>(1);
        assert_eq!(
            unsafe { dagger_init(misaligned_init, &mut err) },
            DaggerStatus::ErrInvalidArg as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        let misaligned_err = std::ptr::without_provenance_mut::<*mut DaggerError>(1);
        assert_eq!(
            unsafe { dagger_init(std::ptr::null(), misaligned_err) },
            DaggerStatus::ErrInvalidArg as c_int
        );

        let misaligned_client = std::ptr::without_provenance::<DaggerClient>(1);
        assert_eq!(unsafe { dagger_client_poll_fd(misaligned_client) }, -1);
        assert_eq!(unsafe { dagger_client_poll_fd(std::ptr::null()) }, -1);

        let misaligned_err_obj = std::ptr::without_provenance::<DaggerError>(1);
        let empty_msg = unsafe { dagger_error_message(misaligned_err_obj) };
        assert!(!empty_msg.is_null());
        assert_eq!(unsafe { CStr::from_ptr(empty_msg) }.to_bytes(), b"");

        // 3. Wrong struct_size and non-zero flags fail closed.
        let mut bad_init = DaggerInitOptions {
            struct_size: size_of::<DaggerInitOptions>() - 1,
            flags: 0,
            crypto_profile: CRYPTO_PROFILE_CNSA2_STRICT,
            require_fips_post: false,
            simulate_post_failure: false,
            trusted_root_path: std::ptr::null(),
        };
        assert_eq!(
            unsafe { dagger_init(&bad_init, &mut err) },
            DaggerStatus::ErrStructSize as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        bad_init.struct_size = size_of::<DaggerInitOptions>();
        bad_init.flags = 1;
        assert_eq!(
            unsafe { dagger_init(&bad_init, &mut err) },
            DaggerStatus::ErrUnknownFlags as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        // 4. Double dagger_bytes_free and null free calls safely no-op.
        let mut b = alloc_dagger_bytes(b"hello-world");
        unsafe {
            dagger_bytes_free(&mut b);
            assert!(b.data.is_null());
            assert_eq!(b.len, 0);
            dagger_bytes_free(&mut b);
            dagger_bytes_free(std::ptr::null_mut());
            dagger_bytes_free(std::ptr::without_provenance_mut::<DaggerBytes>(1));
            dagger_client_close(std::ptr::null_mut());
            dagger_handle_release(std::ptr::null_mut());
            dagger_cancel_token_free(std::ptr::null_mut());
            dagger_query_builder_free(std::ptr::null_mut());
            dagger_scope_free(std::ptr::null_mut());
            dagger_error_free(std::ptr::null_mut());
        }

        // 5. Secret bounds: oversized secret and null plaintext with non-zero len fail closed;
        //    zero-len with null plaintext succeeds.
        let uri = CString::new("unix:///tmp/unused-adversarial.sock").unwrap();
        let copts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut client: *mut DaggerClient = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_open(&copts, &mut client, &mut err) },
            DaggerStatus::Ok as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        let sec_uri = CString::new("vault://secret/ci/test").unwrap();
        let mut handle: *mut DaggerHandle = std::ptr::null_mut();
        let big = vec![b'A'; SECRET_MAX_BYTES + 1];
        let sopts_big = DaggerSecretOptions {
            struct_size: size_of::<DaggerSecretOptions>(),
            flags: 0,
            provider_uri: sec_uri.as_ptr(),
            cache_key: std::ptr::null(),
            plaintext: big.as_ptr(),
            plaintext_len: big.len(),
        };
        assert_eq!(
            unsafe { dagger_client_set_secret(client, &sopts_big, &mut handle, &mut err) },
            DaggerStatus::ErrSecretTooLarge as c_int
        );
        assert!(handle.is_null());
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        let sopts_null_nz = DaggerSecretOptions {
            struct_size: size_of::<DaggerSecretOptions>(),
            flags: 0,
            provider_uri: sec_uri.as_ptr(),
            cache_key: std::ptr::null(),
            plaintext: std::ptr::null(),
            plaintext_len: 16,
        };
        assert_eq!(
            unsafe { dagger_client_set_secret(client, &sopts_null_nz, &mut handle, &mut err) },
            DaggerStatus::ErrInvalidArg as c_int
        );
        assert!(handle.is_null());
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        let sopts_zero = DaggerSecretOptions {
            struct_size: size_of::<DaggerSecretOptions>(),
            flags: 0,
            provider_uri: sec_uri.as_ptr(),
            cache_key: std::ptr::null(),
            plaintext: std::ptr::null(),
            plaintext_len: 0,
        };
        assert_eq!(
            unsafe { dagger_client_set_secret(client, &sopts_zero, &mut handle, &mut err) },
            DaggerStatus::Ok as c_int
        );
        assert!(!handle.is_null());
        unsafe {
            dagger_handle_release(handle);
            dagger_error_free(err);
            dagger_client_close(client);
        }
    }

    #[test]
    fn run_ffi_fd_returns_minus_one_on_panic() {
        let fd = run_ffi_fd(|| panic!("injected poll_fd panic"));
        assert_eq!(fd, -1);
    }

    #[cfg(unix)]
    #[test]
    fn level_triggered_poll_fd_handles_partial_drain_overflow_and_rewake() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fn is_readable(fd: c_int) -> bool {
            let mut pfd = PollFd {
                fd,
                events: 0x0001,
                revents: 0,
            };
            unsafe { poll(&mut pfd, 1 as NfdsT, 0) == 1 && (pfd.revents & 0x0001) != 0 }
        }
        fn push_event(client: &DaggerClient, payload: &[u8]) {
            let mut inner = client.inner.lock().unwrap();
            let was_empty = inner.pending_events.is_empty();
            let req_id = inner.next_request_id;
            inner.next_request_id += 1;
            if inner.pending_events.len() >= MAX_PENDING_EVENTS {
                if let Some(removed) = inner.pending_events.pop_front() {
                    inner.pending_event_bytes = inner
                        .pending_event_bytes
                        .saturating_sub(removed.payload.len());
                }
                inner.evicted_events = inner.evicted_events.saturating_add(1);
            }
            let pvec = payload.to_vec();
            inner.pending_event_bytes = inner.pending_event_bytes.saturating_add(pvec.len());
            inner.pending_events.push_back(PendingEvent {
                request_id: req_id,
                status: DaggerStatus::Ok as c_int,
                payload: pvec,
                is_submit: false,
            });
            if was_empty {
                assert!(unsafe { sys_write_wake_byte(inner.pipe_write_fd) });
            }
        }

        let mut err: *mut DaggerError = std::ptr::null_mut();
        let iopts = DaggerInitOptions {
            struct_size: size_of::<DaggerInitOptions>(),
            flags: 0,
            crypto_profile: CRYPTO_PROFILE_CNSA2_STRICT,
            require_fips_post: false,
            simulate_post_failure: false,
            trusted_root_path: std::ptr::null(),
        };
        assert_eq!(
            unsafe { dagger_init(&iopts, &mut err) },
            DaggerStatus::Ok as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        let uri = CString::new("unix:///tmp/unused-level-poll.sock").unwrap();
        let copts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut client_ptr: *mut DaggerClient = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_open(&copts, &mut client_ptr, &mut err) },
            DaggerStatus::Ok as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        let client = unsafe { &*client_ptr };
        let fd = unsafe { dagger_client_poll_fd(client_ptr) };
        assert!(fd >= 0);
        assert!(!is_readable(fd), "fresh client poll_fd must be idle");

        // Push 3 events, partial drain 1 -> fd MUST stay readable.
        for _ in 0..3 {
            push_event(client, b"ok");
        }
        assert!(is_readable(fd));
        let mut buf = [DaggerEvent {
            request_id: 0,
            status: 0,
            payload: DaggerBytes {
                data: std::ptr::null(),
                len: 0,
            },
        }];
        let mut count = 0usize;
        assert_eq!(
            unsafe {
                dagger_client_drain_events(client_ptr, buf.as_mut_ptr(), 1, &mut count, &mut err)
            },
            DaggerStatus::Ok as c_int
        );
        assert_eq!(count, 1);
        unsafe { dagger_bytes_free(&mut buf[0].payload) };
        assert!(
            is_readable(fd),
            "poll_fd must stay readable after partial drain"
        );

        // Drain remaining 2 -> fd MUST become idle.
        let mut buf4 = [
            DaggerEvent {
                request_id: 0,
                status: 0,
                payload: DaggerBytes {
                    data: std::ptr::null(),
                    len: 0,
                },
            },
            DaggerEvent {
                request_id: 0,
                status: 0,
                payload: DaggerBytes {
                    data: std::ptr::null(),
                    len: 0,
                },
            },
            DaggerEvent {
                request_id: 0,
                status: 0,
                payload: DaggerBytes {
                    data: std::ptr::null(),
                    len: 0,
                },
            },
            DaggerEvent {
                request_id: 0,
                status: 0,
                payload: DaggerBytes {
                    data: std::ptr::null(),
                    len: 0,
                },
            },
        ];
        assert_eq!(
            unsafe {
                dagger_client_drain_events(client_ptr, buf4.as_mut_ptr(), 4, &mut count, &mut err)
            },
            DaggerStatus::Ok as c_int
        );
        assert_eq!(count, 2);
        for ev in buf4.iter_mut().take(count) {
            unsafe { dagger_bytes_free(&mut ev.payload) };
        }
        assert!(!is_readable(fd), "poll_fd must be idle after full drain");

        // Overflow MAX_PENDING_EVENTS + 64 without draining -> never blocks, records evictions.
        let overflow_total = MAX_PENDING_EVENTS + 64;
        for _ in 0..overflow_total {
            push_event(client, b"ovf");
        }
        assert_eq!(client.inner.lock().unwrap().evicted_events, 64);
        assert!(is_readable(fd));

        let mut drained_total = 0usize;
        let mut batch = Vec::with_capacity(256);
        for _ in 0..256 {
            batch.push(DaggerEvent {
                request_id: 0,
                status: 0,
                payload: DaggerBytes {
                    data: std::ptr::null(),
                    len: 0,
                },
            });
        }
        loop {
            count = 0;
            assert_eq!(
                unsafe {
                    dagger_client_drain_events(
                        client_ptr,
                        batch.as_mut_ptr(),
                        batch.len(),
                        &mut count,
                        &mut err,
                    )
                },
                DaggerStatus::Ok as c_int
            );
            for ev in batch.iter_mut().take(count) {
                unsafe { dagger_bytes_free(&mut ev.payload) };
            }
            drained_total += count;
            if count == 0 {
                break;
            }
        }
        assert_eq!(drained_total, MAX_PENDING_EVENTS);
        assert!(
            !is_readable(fd),
            "poll_fd must be idle after overflow drain"
        );

        // Re-wake after overflow drain.
        push_event(client, b"rewake");
        assert!(is_readable(fd), "poll_fd must re-wake for new event");
        assert_eq!(
            unsafe {
                dagger_client_drain_events(client_ptr, buf.as_mut_ptr(), 1, &mut count, &mut err)
            },
            DaggerStatus::Ok as c_int
        );
        assert_eq!(count, 1);
        unsafe { dagger_bytes_free(&mut buf[0].payload) };
        assert!(!is_readable(fd));

        unsafe {
            dagger_error_free(err);
            dagger_client_close(client_ptr);
        }
    }

    #[test]
    fn extensible_struct_size_and_wait_handle_and_eval_submit() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut err: *mut DaggerError = std::ptr::null_mut();

        #[repr(C)]
        struct InitV2 {
            base: DaggerInitOptions,
            extra: u64,
        }
        let mut v2 = InitV2 {
            base: DaggerInitOptions {
                struct_size: size_of::<InitV2>(),
                flags: 0,
                crypto_profile: CRYPTO_PROFILE_CNSA2_STRICT,
                require_fips_post: false,
                simulate_post_failure: false,
                trusted_root_path: std::ptr::null(),
            },
            extra: 0,
        };
        assert_eq!(
            unsafe { dagger_init(&v2.base, &mut err) },
            DaggerStatus::Ok as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        v2.extra = 1;
        assert_eq!(
            unsafe { dagger_init(&v2.base, &mut err) },
            DaggerStatus::ErrStructSize as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        // Wait handle contract: null for null client and null on POSIX.
        assert!(unsafe { dagger_client_wait_handle(std::ptr::null()) }.is_null());

        // Start delayed loopback server? Test failure delivery (H2) and pre-cancelled freed token.
        let uri = CString::new("http://127.0.0.1:1/query").unwrap();
        let copts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut cli: *mut DaggerClient = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_open(&copts, &mut cli, &mut err) },
            DaggerStatus::Ok as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        #[cfg(not(windows))]
        assert!(unsafe { dagger_client_wait_handle(cli) }.is_null());

        // Pre-cancelled token freed immediately after submit must not UAF.
        let mut tok: *mut DaggerCancelToken = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_cancel_token_new(&mut tok, &mut err) },
            DaggerStatus::Ok as c_int
        );
        unsafe { dagger_cancel_token_cancel(tok) };
        let q = b"{version}";
        let mut req_id = 0u64;
        assert_eq!(
            unsafe {
                dagger_eval_submit(
                    cli,
                    q.as_ptr().cast::<c_char>(),
                    q.len(),
                    tok,
                    &mut req_id,
                    &mut err,
                )
            },
            DaggerStatus::Ok as c_int
        );
        assert!(req_id > 0);
        unsafe {
            dagger_cancel_token_free(tok);
            dagger_error_free(err);
        }
        err = std::ptr::null_mut();

        // Drain the queued cancellation event.
        let mut ev = DaggerEvent {
            request_id: 0,
            status: 0,
            payload: DaggerBytes {
                data: std::ptr::null(),
                len: 0,
            },
        };
        let mut count = 0usize;
        for _ in 0..200 {
            assert_eq!(
                unsafe { dagger_client_drain_events(cli, &mut ev, 1, &mut count, &mut err) },
                DaggerStatus::Ok as c_int
            );
            if count == 1 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(count, 1);
        assert_eq!(ev.request_id, req_id);
        assert_eq!(ev.status, DaggerStatus::ErrCancelled as c_int);
        unsafe {
            dagger_bytes_free(&mut ev.payload);
            dagger_error_free(err);
            dagger_client_close(cli);
        }
    }

    #[test]
    fn d14_dagger_init_rejects_usize_only_allocation_without_ub() {
        let layout = std::alloc::Layout::new::<usize>();
        let raw = unsafe { std::alloc::alloc(layout) };
        assert!(!raw.is_null());
        unsafe {
            raw.cast::<usize>().write(size_of::<usize>());
        }
        let mut err: *mut DaggerError = std::ptr::null_mut();
        let st = unsafe { dagger_init(raw.cast::<DaggerInitOptions>(), &mut err) };
        assert_eq!(st, DaggerStatus::ErrStructSize as c_int);
        unsafe {
            dagger_error_free(err);
            std::alloc::dealloc(raw, layout);
        }
    }

    #[test]
    fn d02_foreign_and_freed_cancel_tokens_are_rejected_safely() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        init_transitional();

        let uri = CString::new("http://127.0.0.1:9/query").unwrap();
        let opts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut cli: *mut DaggerClient = std::ptr::null_mut();
        let mut err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(unsafe { dagger_client_open(&opts, &mut cli, &mut err) }, 0);

        // Foreign stack pointer aligned like DaggerCancelToken (never registered).
        let fake_val: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let fake_tok = (&fake_val as *const u64).cast::<DaggerCancelToken>();
        let fake_tok_mut = fake_tok as *mut DaggerCancelToken;
        unsafe {
            dagger_cancel_token_cancel(fake_tok_mut);
            dagger_cancel_token_free(fake_tok_mut);
        }

        let query = b"{version}";
        let mut resp = DaggerBytes {
            data: std::ptr::null(),
            len: 0,
        };
        assert_eq!(
            unsafe {
                dagger_execute_graphql(
                    cli,
                    query.as_ptr().cast::<c_char>(),
                    query.len(),
                    fake_tok,
                    &mut resp,
                    &mut err,
                )
            },
            DaggerStatus::ErrInvalidArg as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        assert_eq!(
            unsafe {
                dagger_eval_async(
                    cli,
                    query.as_ptr().cast::<c_char>(),
                    query.len(),
                    fake_tok,
                    None,
                    None,
                    std::ptr::null_mut(),
                    &mut err,
                )
            },
            DaggerStatus::ErrInvalidArg as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        let mut req_id = 0u64;
        assert_eq!(
            unsafe {
                dagger_eval_submit(
                    cli,
                    query.as_ptr().cast::<c_char>(),
                    query.len(),
                    fake_tok,
                    &mut req_id,
                    &mut err,
                )
            },
            DaggerStatus::ErrInvalidArg as c_int
        );
        assert_eq!(req_id, 0);
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        // Freed token is also rejected & double-free is a safe no-op.
        let mut real_tok: *mut DaggerCancelToken = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_cancel_token_new(&mut real_tok, &mut err) },
            0
        );
        unsafe {
            dagger_cancel_token_free(real_tok);
            dagger_cancel_token_cancel(real_tok);
            dagger_cancel_token_free(real_tok);
        }
        assert_eq!(
            unsafe {
                dagger_eval_submit(
                    cli,
                    query.as_ptr().cast::<c_char>(),
                    query.len(),
                    real_tok,
                    &mut req_id,
                    &mut err,
                )
            },
            DaggerStatus::ErrInvalidArg as c_int
        );
        unsafe {
            dagger_error_free(err);
            dagger_client_close(cli);
        }
    }

    #[test]
    fn d01_concurrent_eval_submit_and_double_close_are_safe() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        init_transitional();
        let _env = EnvGuard::set("DAGGER_SESSION_TOKEN", "loopback-fixture");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            for _ in 0..40 {
                if let Ok((mut sock, _)) = listener.accept() {
                    let _ = sock.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                    drain_http_req(&mut sock);
                    thread::sleep(std::time::Duration::from_millis(150));
                } else {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        });

        let uri = CString::new(format!("http://{addr}/query")).unwrap();
        let opts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut cli: *mut DaggerClient = std::ptr::null_mut();
        let mut err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(unsafe { dagger_client_open(&opts, &mut cli, &mut err) }, 0);
        let cli_addr = cli as usize;

        let mut handles = Vec::new();
        for _ in 0..4 {
            handles.push(thread::spawn(move || {
                let ptr = cli_addr as *mut DaggerClient;
                let q = b"{slow}";
                for _ in 0..5 {
                    let mut req_id = 0u64;
                    let mut local_err: *mut DaggerError = std::ptr::null_mut();
                    let _ = unsafe {
                        dagger_eval_submit(
                            ptr,
                            q.as_ptr().cast::<c_char>(),
                            q.len(),
                            std::ptr::null(),
                            &mut req_id,
                            &mut local_err,
                        )
                    };
                    let _ = unsafe { dagger_client_poll_fd(ptr) };
                    unsafe { dagger_error_free(local_err) };
                    thread::sleep(std::time::Duration::from_millis(5));
                }
            }));
        }

        thread::sleep(std::time::Duration::from_millis(20));
        let started = std::time::Instant::now();
        unsafe {
            dagger_client_close(cli);
            // Double-close must be a safe no-op.
            dagger_client_close(cli);
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(unsafe { dagger_client_poll_fd(cli) }, -1);
        srv.join().unwrap();
    }

    #[test]
    fn d10_eval_submit_respects_in_flight_submits_backpressure() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        init_transitional();

        let uri = CString::new("http://127.0.0.1:9/query").unwrap();
        let opts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut cli: *mut DaggerClient = std::ptr::null_mut();
        let mut err: *mut DaggerError = std::ptr::null_mut();
        assert_eq!(unsafe { dagger_client_open(&opts, &mut cli, &mut err) }, 0);

        // Simulate full capacity via pending_events + in_flight_submits.
        {
            let arc = acquire_client(cli).unwrap();
            let mut inner = arc.inner.lock().unwrap();
            inner.in_flight_submits = MAX_PENDING_EVENTS;
        }
        let q = b"{version}";
        let mut req_id = 0u64;
        let rc = unsafe {
            dagger_eval_submit(
                cli,
                q.as_ptr().cast::<c_char>(),
                q.len(),
                std::ptr::null(),
                &mut req_id,
                &mut err,
            )
        };
        assert_eq!(rc, DaggerStatus::ErrIo as c_int);
        assert_eq!(req_id, 0);
        unsafe {
            dagger_error_free(err);
            dagger_client_close(cli);
        }
    }

    #[test]
    fn d07_sanitize_async_error_strips_http_body_and_scrubs_snapshots() {
        let counter = Arc::new(AtomicUsize::new(0));
        let active = HashMap::new();
        let snap = vec![Arc::new(TrackedSecret {
            bytes: Zeroizing::new(b"top-secret-bearer".to_vec()),
            counter: Arc::clone(&counter),
        })];
        let http_err = DomainError::Io(
            "GraphQL session returned HTTP 502: leaking top-secret-bearer in body".to_string(),
        );
        let sanitized_http = sanitize_async_error(&http_err, &active, &snap);
        assert_eq!(sanitized_http, "dagger_eval_submit: session I/O failure");
        assert!(!sanitized_http.contains("top-secret-bearer"));

        let snap2 = vec![Arc::new(TrackedSecret {
            bytes: Zeroizing::new(b"my-ephemeral-secret".to_vec()),
            counter,
        })];
        let io_err = DomainError::Io("connect failed with my-ephemeral-secret".to_string());
        let sanitized_io = sanitize_async_error(&io_err, &active, &snap2);
        assert_eq!(sanitized_io, "dagger_eval_submit: session I/O failure");
        assert!(!sanitized_io.contains("my-ephemeral-secret"));
    }

    #[test]
    fn d02_distinct_cancel_tokens_do_not_collide() {
        let mut err: *mut DaggerError = std::ptr::null_mut();
        let mut tok1: *mut DaggerCancelToken = std::ptr::null_mut();
        let mut tok2: *mut DaggerCancelToken = std::ptr::null_mut();
        assert_eq!(unsafe { dagger_cancel_token_new(&mut tok1, &mut err) }, 0);
        assert_eq!(unsafe { dagger_cancel_token_new(&mut tok2, &mut err) }, 0);
        assert_ne!(tok1, tok2);

        unsafe { dagger_cancel_token_cancel(tok1) };
        let flag1 = resolve_cancel_token(tok1).unwrap().unwrap();
        let flag2 = resolve_cancel_token(tok2).unwrap().unwrap();
        assert!(flag1.load(Ordering::SeqCst));
        assert!(!flag2.load(Ordering::SeqCst));

        unsafe { dagger_cancel_token_free(tok1) };
        assert_eq!(
            resolve_cancel_token(tok1).unwrap_err(),
            DaggerStatus::ErrInvalidArg
        );
        let flag2_after = resolve_cancel_token(tok2).unwrap().unwrap();
        assert!(!flag2_after.load(Ordering::SeqCst));

        unsafe {
            dagger_cancel_token_free(tok2);
            dagger_error_free(err);
        }
    }

    #[test]
    fn h02_repeated_one_byte_e_secrets_do_not_explode_memory() {
        let counter = Arc::new(AtomicUsize::new(0));
        let mut active = HashMap::new();
        for id in 0..32u64 {
            assert!(try_reserve_secret_bytes(&counter, 1));
            active.insert(
                id,
                StoredSecret {
                    plaintext: Arc::new(TrackedSecret {
                        bytes: Zeroizing::new(b"e".to_vec()),
                        counter: Arc::clone(&counter),
                    }),
                },
            );
        }
        let snap: Vec<Arc<TrackedSecret>> = (0..32)
            .map(|_| {
                assert!(try_reserve_secret_bytes(&counter, 1));
                Arc::new(TrackedSecret {
                    bytes: Zeroizing::new(b"e".to_vec()),
                    counter: Arc::clone(&counter),
                })
            })
            .collect();
        let scrubbed = sanitize_async_error(&DomainError::Cancelled, &active, &snap);
        assert!(
            scrubbed.len() < 1024,
            "expected bounded linear output, got {} bytes",
            scrubbed.len()
        );
        assert!(
            !scrubbed.replace(REDACTED_MARKER, "").contains('e'),
            "found unredacted 'e' outside marker: {scrubbed}"
        );

        let patterns = collect_unique_patterns(&active, &snap);
        assert_eq!(patterns, vec!["e"]);
        let direct = scrub_with_patterns("request cancelled", &patterns);
        assert_eq!(direct, scrubbed);
        drop(active);
        drop(snap);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn g5_cow_secret_snapshot_enforces_hard_byte_cap_and_reclaims_on_drop() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _env = EnvGuard::set("DAGGER_SESSION_TOKEN", "loopback-fixture");
        let mut err: *mut DaggerError = std::ptr::null_mut();
        let iopts = DaggerInitOptions {
            struct_size: size_of::<DaggerInitOptions>(),
            flags: 0,
            crypto_profile: CRYPTO_PROFILE_CNSA2_STRICT,
            require_fips_post: false,
            simulate_post_failure: false,
            trusted_root_path: std::ptr::null(),
        };
        assert_eq!(
            unsafe { dagger_init(&iopts, &mut err) },
            DaggerStatus::Ok as c_int
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        let uri = CString::new("unix:///tmp/unused-g5-cap.sock").unwrap();
        let copts = DaggerClientOptions {
            struct_size: std::mem::size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut client: *mut DaggerClient = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_open(&copts, &mut client, &mut err) },
            0
        );
        let c = acquire_client(client).unwrap();

        let provider = CString::new("env://G5_CAP_TEST").unwrap();
        let secret_len = SECRET_MAX_BYTES;
        let max_count = MAX_CLIENT_RETAINED_SECRET_BYTES / secret_len;
        assert!(max_count > 1);

        let mut handles: Vec<*mut DaggerHandle> = Vec::with_capacity(max_count);
        for i in 0..max_count {
            let mut payload = vec![b'a' + ((i % 26) as u8); secret_len];
            // Make each secret distinct so snapshots hold distinct TrackedSecret allocations.
            let tag = format!("{i:08}");
            payload[..tag.len()].copy_from_slice(tag.as_bytes());
            let sopts = DaggerSecretOptions {
                struct_size: std::mem::size_of::<DaggerSecretOptions>(),
                flags: 0,
                provider_uri: provider.as_ptr(),
                plaintext: payload.as_ptr(),
                plaintext_len: payload.len(),
                cache_key: std::ptr::null(),
            };
            let mut h: *mut DaggerHandle = std::ptr::null_mut();
            let rc = unsafe { dagger_client_set_secret(client, &sopts, &mut h, &mut err) };
            assert_eq!(rc, DaggerStatus::Ok as c_int, "secret {i} should fit");
            handles.push(h);
        }

        let retained_counter = {
            let inner = c.inner.lock().unwrap();
            Arc::clone(&inner.retained_secret_bytes)
        };
        assert_eq!(
            retained_counter.load(Ordering::Acquire),
            max_count * secret_len
        );

        // Snapshot generation 1 keeps all TrackedSecrets alive via CoW Arc pointers.
        let snap1 = c.secret_snapshot();
        assert_eq!(snap1.len(), max_count);

        // Adding one more secret must fail with ErrSecretTooLarge.
        let overflow_payload = vec![b'Z'; secret_len];
        let overflow_opts = DaggerSecretOptions {
            struct_size: std::mem::size_of::<DaggerSecretOptions>(),
            flags: 0,
            provider_uri: provider.as_ptr(),
            plaintext: overflow_payload.as_ptr(),
            plaintext_len: overflow_payload.len(),
            cache_key: std::ptr::null(),
        };
        let mut h_overflow: *mut DaggerHandle = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_set_secret(client, &overflow_opts, &mut h_overflow, &mut err) },
            DaggerStatus::ErrSecretTooLarge as c_int
        );
        assert!(h_overflow.is_null());

        // Release all active handles while snap1 is still alive -> bytes stay accounted.
        for h in handles {
            unsafe { dagger_handle_release(h) };
        }
        assert_eq!(
            retained_counter.load(Ordering::Acquire),
            max_count * secret_len
        );

        // While snap1 retains the bytes, registering a new secret still fails closed.
        assert_eq!(
            unsafe { dagger_client_set_secret(client, &overflow_opts, &mut h_overflow, &mut err) },
            DaggerStatus::ErrSecretTooLarge as c_int
        );

        // Drop snap1 -> all TrackedSecrets drop, zeroize, and reclaim counter to 0.
        drop(snap1);
        assert_eq!(retained_counter.load(Ordering::Acquire), 0);

        // Now registration succeeds again and releases cleanly back to 0.
        assert_eq!(
            unsafe { dagger_client_set_secret(client, &overflow_opts, &mut h_overflow, &mut err) },
            DaggerStatus::Ok as c_int
        );
        assert_eq!(retained_counter.load(Ordering::Acquire), secret_len);
        unsafe { dagger_handle_release(h_overflow) };
        assert_eq!(retained_counter.load(Ordering::Acquire), 0);

        drop(c);
        unsafe {
            dagger_error_free(err);
            dagger_client_close(client);
        }
    }

    #[test]
    fn h03_legacy_enqueue_respects_submit_reservations() {
        let mut fds = [-1i32; 2];
        assert_eq!(unsafe { sys_pipe(fds.as_mut_ptr()) }, 0);
        let mut inner = ClientInner {
            next_request_id: 1,
            pending_events: VecDeque::new(),
            pending_event_bytes: 0,
            submit_queue: VecDeque::new(),
            queued_submit_bytes: 0,
            in_flight_submits: 100,
            closing: false,
            evicted_events: 0,
            secrets: HashMap::new(),
            secret_snapshot: Arc::new(Vec::new()),
            retained_secret_bytes: Arc::new(AtomicUsize::new(0)),
            explicit_session_token: None,
            explicit_timeout: None,
            pipe_write_fd: fds[1],
            #[cfg(windows)]
            wait_handle: 0,
        };
        let legacy_limit = MAX_PENDING_EVENTS - 100;
        for id in 0..(legacy_limit + 10) {
            let ok = enqueue_pending_event(
                &mut inner,
                PendingEvent {
                    request_id: id as u64,
                    status: 0,
                    payload: Vec::new(),
                    is_submit: false,
                },
            );
            assert!(ok);
            assert!(
                inner.pending_events.len() + inner.submit_queue.len() + inner.in_flight_submits
                    <= MAX_PENDING_EVENTS
            );
            assert!(
                inner.pending_events.capacity()
                    >= inner.pending_events.len()
                        + inner.submit_queue.len()
                        + inner.in_flight_submits
            );
        }
        assert_eq!(inner.pending_events.len(), legacy_limit);
        assert_eq!(inner.evicted_events, 10);

        // When submit reservations consume the entire budget, legacy enqueue fails closed.
        inner.in_flight_submits = MAX_PENDING_EVENTS;
        assert!(!enqueue_pending_event(
            &mut inner,
            PendingEvent {
                request_id: 99999,
                status: 0,
                payload: Vec::new(),
                is_submit: false,
            },
        ));
        unsafe {
            sys_close(fds[0]);
            sys_close(fds[1]);
        }
    }

    #[test]
    fn windows_wait_handle_reset_guard_keeps_event_signaled_when_closing() {
        let mut inner = ClientInner {
            next_request_id: 1,
            pending_events: VecDeque::new(),
            pending_event_bytes: 0,
            submit_queue: VecDeque::new(),
            queued_submit_bytes: 0,
            in_flight_submits: 0,
            closing: true,
            evicted_events: 0,
            secrets: HashMap::new(),
            secret_snapshot: Arc::new(Vec::new()),
            retained_secret_bytes: Arc::new(AtomicUsize::new(0)),
            explicit_session_token: None,
            explicit_timeout: None,
            pipe_write_fd: -1,
            #[cfg(windows)]
            wait_handle: 1,
        };
        assert!(!should_reset_windows_wait_handle(&inner));
        inner.closing = false;
        assert!(should_reset_windows_wait_handle(&inner));
        inner.pending_events.push_back(PendingEvent {
            request_id: 1,
            status: 0,
            payload: Vec::new(),
            is_submit: false,
        });
        assert!(!should_reset_windows_wait_handle(&inner));
    }

    #[test]
    fn queued_submit_byte_cap_rejects_over_budget_and_reclaims_on_close() {
        let uri = CString::new("http://127.0.0.1:1/query").unwrap();
        let opts = DaggerClientOptions {
            struct_size: std::mem::size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut client: *mut DaggerClient = std::ptr::null_mut();
        let mut err: *mut DaggerError = std::ptr::null_mut();
        let rc = unsafe { dagger_client_open(&opts, &mut client, &mut err) };
        assert_eq!(rc, DaggerStatus::Ok as c_int);
        assert!(!client.is_null());

        let c = acquire_client(client).unwrap();
        {
            let mut inner = c.inner.lock().unwrap();
            inner.queued_submit_bytes = MAX_QUEUED_SUBMIT_QUERY_BYTES - 4;
            inner.closing = false;
        }
        let query = "{version}";
        let mut req_id = 0u64;
        let rc2 = unsafe {
            dagger_eval_submit(
                client,
                query.as_ptr() as *const c_char,
                query.len(),
                std::ptr::null(),
                &mut req_id,
                &mut err,
            )
        };
        assert_eq!(rc2, DaggerStatus::ErrIo as c_int);
        assert_eq!(req_id, 0);
        let msg = unsafe { CStr::from_ptr(dagger_error_message(err)) }
            .to_string_lossy()
            .into_owned();
        assert!(
            msg.contains("queued query byte budget exceeded"),
            "got {msg}"
        );
        unsafe { dagger_error_free(err) };
        err = std::ptr::null_mut();

        // Confirm pop accounting formula reclaims exact query byte length.
        {
            let mut inner = c.inner.lock().unwrap();
            inner.queued_submit_bytes = inner
                .queued_submit_bytes
                .saturating_sub(MAX_QUEUED_SUBMIT_QUERY_BYTES - 4);
            assert_eq!(inner.queued_submit_bytes, 0);
        }

        // Seed queued bytes again and confirm dagger_client_close resets it to 0.
        {
            let mut inner = c.inner.lock().unwrap();
            inner.queued_submit_bytes = 1234;
        }
        unsafe { dagger_client_close(client) };
        {
            let inner = c.inner.lock().unwrap();
            assert_eq!(inner.queued_submit_bytes, 0);
        }
        drop(c);
        unsafe { dagger_error_free(err) };
    }

    #[cfg(unix)]
    #[test]
    fn connect_unix_bounded_succeeds_and_honors_cancel_and_deadline() {
        use std::os::unix::net::UnixListener;

        let sock_path = std::env::temp_dir().join(format!(
            "libdagger-bounded-uds-{}-{}.sock",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let sock_srv = sock_path.clone();
        let srv = std::thread::spawn(move || {
            let _ = listener.accept();
            let _ = std::fs::remove_file(&sock_srv);
        });

        let cancel = Arc::new(AtomicBool::new(true));
        let res_cancel = connect_unix_bounded(
            &sock_path,
            Some(std::time::Instant::now() + std::time::Duration::from_secs(2)),
            std::time::Duration::from_secs(2),
            HttpCancel {
                caller: Some(&cancel),
                shutdown: None,
                scope: None,
            },
        );
        assert!(matches!(res_cancel, Err(DomainError::Cancelled)));

        let shutdown = Arc::new(AtomicBool::new(true));
        let res_shutdown = connect_unix_bounded(
            &sock_path,
            Some(std::time::Instant::now() + std::time::Duration::from_secs(2)),
            std::time::Duration::from_secs(2),
            HttpCancel {
                caller: None,
                shutdown: Some(&shutdown),
                scope: None,
            },
        );
        assert!(matches!(res_shutdown, Err(DomainError::Cancelled)));

        let res_expired = connect_unix_bounded(
            &sock_path,
            std::time::Instant::now().checked_sub(std::time::Duration::from_millis(10)),
            std::time::Duration::from_secs(2),
            HttpCancel::default(),
        );
        assert!(matches!(res_expired, Err(DomainError::Io(ref m)) if m.contains("timed out")));

        let stream = connect_unix_bounded(
            &sock_path,
            Some(std::time::Instant::now() + std::time::Duration::from_secs(2)),
            std::time::Duration::from_secs(2),
            HttpCancel::default(),
        );
        assert!(stream.is_ok(), "got {stream:?}");
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let s = stream.as_ref().unwrap();
            let fd_flags = unsafe { fcntl(s.as_raw_fd(), 1) }; // F_GETFD = 1
            assert!(
                fd_flags >= 0 && (fd_flags & FD_CLOEXEC) != 0,
                "expected FD_CLOEXEC on unix socket, got flags={fd_flags}"
            );
        }
        drop(stream);
        srv.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn m08_pending_event_bytes_cap_bounds_memory_and_preserves_submit_delivery() {
        let mut fds = [-1i32; 2];
        assert_eq!(unsafe { sys_pipe(fds.as_mut_ptr()) }, 0);
        let mut inner = ClientInner {
            next_request_id: 1,
            pending_events: VecDeque::new(),
            pending_event_bytes: 0,
            submit_queue: VecDeque::new(),
            queued_submit_bytes: 0,
            in_flight_submits: 0,
            closing: false,
            evicted_events: 0,
            secrets: HashMap::new(),
            secret_snapshot: Arc::new(Vec::new()),
            retained_secret_bytes: Arc::new(AtomicUsize::new(0)),
            explicit_session_token: None,
            explicit_timeout: None,
            pipe_write_fd: fds[1],
            #[cfg(windows)]
            wait_handle: 0,
        };

        // Single oversized legacy payload is rejected without growing queue.
        assert!(!enqueue_pending_event(
            &mut inner,
            PendingEvent {
                request_id: 1,
                status: 0,
                payload: vec![0u8; MAX_PENDING_EVENT_BYTES + 1],
                is_submit: false,
            },
        ));
        assert_eq!(inner.pending_event_bytes, 0);

        // Fill near cap with legacy events, then push submit event that forces eviction.
        let chunk = MAX_PENDING_EVENT_BYTES / 2;
        assert!(enqueue_pending_event(
            &mut inner,
            PendingEvent {
                request_id: 2,
                status: 0,
                payload: vec![1u8; chunk],
                is_submit: false,
            },
        ));
        assert!(enqueue_pending_event(
            &mut inner,
            PendingEvent {
                request_id: 3,
                status: 0,
                payload: vec![2u8; chunk],
                is_submit: false,
            },
        ));
        assert_eq!(inner.pending_event_bytes, MAX_PENDING_EVENT_BYTES);

        // Legacy event evicts oldest legacy event.
        assert!(enqueue_pending_event(
            &mut inner,
            PendingEvent {
                request_id: 4,
                status: 0,
                payload: vec![3u8; 1024],
                is_submit: false,
            },
        ));
        assert!(inner.pending_event_bytes <= MAX_PENDING_EVENT_BYTES);
        assert_eq!(inner.evicted_events, 1);

        // Submit event exceeding cap after evicting legacy events is downgraded to error
        // while preserving completion delivery.
        enqueue_pending_event_no_evict(
            &mut inner,
            PendingEvent {
                request_id: 5,
                status: DaggerStatus::Ok as c_int,
                payload: vec![4u8; MAX_PENDING_EVENT_BYTES + 16],
                is_submit: true,
            },
        );
        let submit_ev = inner
            .pending_events
            .iter()
            .find(|e| e.request_id == 5)
            .unwrap();
        assert_eq!(submit_ev.status, DaggerStatus::ErrIo as c_int);
        assert_eq!(
            submit_ev.payload,
            b"dagger_eval_submit: pending event byte budget exceeded"
        );
        assert!(inner.pending_event_bytes <= MAX_PENDING_EVENT_BYTES);

        // Reset and fill queue completely with 2 × 32 MiB protected submits; pushing a 3rd
        // submit must downgrade to ErrIo with empty payload so pending_event_bytes stays exact.
        inner.pending_events.clear();
        inner.pending_event_bytes = 0;
        let half = MAX_PENDING_EVENT_BYTES / 2;
        enqueue_pending_event_no_evict(
            &mut inner,
            PendingEvent {
                request_id: 10,
                status: DaggerStatus::Ok as c_int,
                payload: vec![5u8; half],
                is_submit: true,
            },
        );
        enqueue_pending_event_no_evict(
            &mut inner,
            PendingEvent {
                request_id: 11,
                status: DaggerStatus::Ok as c_int,
                payload: vec![6u8; half],
                is_submit: true,
            },
        );
        assert_eq!(inner.pending_event_bytes, MAX_PENDING_EVENT_BYTES);
        enqueue_pending_event_no_evict(
            &mut inner,
            PendingEvent {
                request_id: 12,
                status: DaggerStatus::Ok as c_int,
                payload: vec![7u8; 1024],
                is_submit: true,
            },
        );
        let overflow_ev = inner
            .pending_events
            .iter()
            .find(|e| e.request_id == 12)
            .unwrap();
        assert_eq!(overflow_ev.status, DaggerStatus::ErrIo as c_int);
        assert!(overflow_ev.payload.is_empty());
        assert_eq!(inner.pending_event_bytes, MAX_PENDING_EVENT_BYTES);

        unsafe {
            sys_close(fds[0]);
            sys_close(fds[1]);
        }
    }

    #[test]
    fn m02_execute_graphql_scoped_aborts_mid_flight_on_scope_cancel() {
        let _guard = TEST_FIPS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        init_transitional();
        let _env = EnvGuard::set("DAGGER_SESSION_TOKEN", "scoped-cancel-tok");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let connected = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let srv_connected = std::sync::Arc::clone(&connected);
        let srv_stop = std::sync::Arc::clone(&stop_srv);
        let srv = std::thread::spawn(move || {
            let mut accepted = None;
            while !srv_stop.load(std::sync::atomic::Ordering::SeqCst) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        accepted = Some(sock);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            if let Some(mut sock) = accepted {
                let _ = sock.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                let mut buf = [0u8; 2048];
                let _ = std::io::Read::read(&mut sock, &mut buf);
                srv_connected.store(true, std::sync::atomic::Ordering::SeqCst);
                let hold_dl = std::time::Instant::now() + std::time::Duration::from_secs(3);
                while !srv_stop.load(std::sync::atomic::Ordering::SeqCst)
                    && std::time::Instant::now() < hold_dl
                {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        });

        let mut err: *mut DaggerError = std::ptr::null_mut();
        let uri = CString::new(format!("http://{addr}/query")).unwrap();
        let copts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: uri.as_ptr(),
            spiffe_socket_path: std::ptr::null(),
            ca_pem_path: std::ptr::null(),
            oidc_jwks_path: std::ptr::null(),
            allow_private_network_issuer: false,
        };
        let mut client: *mut DaggerClient = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_client_open(&copts, &mut client, &mut err) },
            DaggerStatus::Ok as c_int
        );

        let lease_id = CString::new("lease-m02").unwrap();
        let scope_urn = CString::new("urn:ckx:scope:m02").unwrap();
        let cap_hash = CString::new(sha384_hex(b"cap")).unwrap();
        let pol_hash = CString::new(sha384_hex(b"pol")).unwrap();
        let sopts = DaggerScopeOptions {
            struct_size: size_of::<DaggerScopeOptions>(),
            flags: 0,
            lease_id: lease_id.as_ptr(),
            scope_urn: scope_urn.as_ptr(),
            capability_lock_sha384: cap_hash.as_ptr(),
            policy_bundle_sha384: pol_hash.as_ptr(),
            reset_evidence_json: std::ptr::null(),
            deadline_ms: 10_000,
            evidence_deadline_ms: 1_000,
            heartbeat_interval_ms: 500,
            budget_wall_ms: 10_000,
            budget_output_bytes: 1_048_576,
            budget_steps: 10,
            budget_checkpoints: 10,
            budget_branches: 10,
            allowed_pool: 0,
            last_shutdown_cause: 0,
            allow_network: false,
        };
        let mut scope: *mut DaggerScope = std::ptr::null_mut();
        assert_eq!(
            unsafe { dagger_scope_boot(&sopts, &mut scope, std::ptr::null_mut(), &mut err) },
            DaggerStatus::Ok as c_int
        );

        let scope_addr = scope as usize;
        let trig_connected = std::sync::Arc::clone(&connected);
        let trig_stop = std::sync::Arc::clone(&stop_srv);
        let trigger = std::thread::spawn(move || {
            while !trig_connected.load(std::sync::atomic::Ordering::SeqCst)
                && !trig_stop.load(std::sync::atomic::Ordering::SeqCst)
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            if trig_stop.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            let mut cerr: *mut DaggerError = std::ptr::null_mut();
            let _ = unsafe {
                dagger_scope_cancel(
                    scope_addr as *mut DaggerScope,
                    1,
                    1,
                    std::ptr::null(),
                    &mut cerr,
                )
            };
            if !cerr.is_null() {
                unsafe { dagger_error_free(cerr) };
            }
        });

        let query = b"{slow}";
        let mut resp = DaggerBytes {
            data: std::ptr::null(),
            len: 0,
        };
        let mut cancel_rcpt = DaggerBytes {
            data: std::ptr::null(),
            len: 0,
        };
        let started = std::time::Instant::now();
        let rc = unsafe {
            dagger_execute_graphql_scoped(
                client,
                scope,
                query.as_ptr() as *const c_char,
                query.len(),
                &mut resp,
                &mut cancel_rcpt,
                &mut err,
            )
        };
        let elapsed = started.elapsed();
        stop_srv.store(true, std::sync::atomic::Ordering::SeqCst);
        trigger.join().unwrap();
        srv.join().unwrap();
        assert_eq!(rc, DaggerStatus::ErrCancelled as c_int);
        assert!(
            cancel_rcpt.len > 0,
            "expected cancellation receipt on aborted scoped execute"
        );
        unsafe { dagger_bytes_free(&mut cancel_rcpt) };
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "dagger_execute_graphql_scoped cancel took too long: {elapsed:?}"
        );

        if !err.is_null() {
            unsafe { dagger_error_free(err) };
        }
        unsafe { dagger_scope_free(scope) };
        unsafe { dagger_client_close(client) };
    }
}
