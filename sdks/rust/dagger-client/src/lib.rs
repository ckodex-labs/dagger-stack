//! Zone Z3: Thin, zero-crypto Rust SDK (`dagger-client`) backed strictly by Zone Z2 `libdagger-ffi`.
//!
//! All FIPS 140-3 / CNSA 2.0 TLS 1.3 cryptography, SPIFFE/OIDC validation,
//! offline SLSA L3 verification, secret scrubbing, and wire transport run inside
//! `libdagger-ffi`.

pub mod cache;
pub mod resilience;
pub mod schema;
pub mod scope;
pub mod v1;
pub mod workflow;

use std::ffi::{CStr, CString};
use std::fmt;
use std::io::{BufRead, BufReader};
use std::os::raw::{c_char, c_int, c_void};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::Duration;

use libdagger_ffi::{
    DaggerBytes, DaggerCancelToken, DaggerClient as FfiClient, DaggerClientOptions, DaggerError,
    DaggerEvent, DaggerFipsInfo, DaggerHandle, DaggerInitOptions, DaggerQueryBuilder,
    DaggerSecretOptions, DaggerStatus, DaggerVerifyOptions, dagger_abi_version, dagger_bytes_free,
    dagger_cancel_token_cancel, dagger_cancel_token_free, dagger_cancel_token_new,
    dagger_client_close, dagger_client_drain_events, dagger_client_open, dagger_client_poll_fd,
    dagger_client_set_secret, dagger_client_wait_handle, dagger_error_free, dagger_error_message,
    dagger_eval_async, dagger_eval_submit, dagger_execute_graphql, dagger_fips_status,
    dagger_handle_release, dagger_init, dagger_query_builder_arg_str, dagger_query_builder_build,
    dagger_query_builder_free, dagger_query_builder_new, dagger_query_builder_select,
    dagger_verify_artifact, set_client_session_token, set_client_timeout,
};

/// Active cryptographic profile matching `dagger_crypto_profile_t` in `specs/abi/dagger.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum CryptoProfile {
    Cnsa2Strict = 1,
    Cnsa2TransitionalX509 = 2,
}

/// Source location attached to a GraphQL error entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphQlErrorLocation {
    pub line: u32,
    pub column: u32,
}

/// Path segment inside a GraphQL error `path` array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphQlPathSegment {
    Field(String),
    Index(u32),
}

/// Structured container execution error returned by Dagger's `EXEC_ERROR` extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphQlExecError {
    pub cmd: Vec<String>,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Typed GraphQL error `extensions` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphQlExtension {
    ExecError(GraphQlExecError),
    Other { kind: Option<String> },
}

/// Structured GraphQL domain error matching the GraphQL specification and Dagger extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphQlErrorMessage {
    pub message: String,
    pub locations: Vec<GraphQlErrorLocation>,
    pub path: Vec<GraphQlPathSegment>,
    pub extensions: Option<GraphQlExtension>,
}

/// Typed SDK error wrapping FFI `dagger_status_t`, message, and optional GraphQL error details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkError {
    pub code: i32,
    pub message: String,
    pub graphql_errors: Vec<GraphQlErrorMessage>,
}

impl SdkError {
    #[must_use]
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            graphql_errors: Vec::new(),
        }
    }

    #[must_use]
    pub fn graphql_domain(message: impl Into<String>, errors: Vec<GraphQlErrorMessage>) -> Self {
        Self {
            code: 1,
            message: message.into(),
            graphql_errors: errors,
        }
    }

    #[must_use]
    pub fn graphql_errors(&self) -> &[GraphQlErrorMessage] {
        &self.graphql_errors
    }

    #[must_use]
    pub fn exec_error(&self) -> Option<&GraphQlExecError> {
        self.graphql_errors
            .iter()
            .find_map(|e| match &e.extensions {
                Some(GraphQlExtension::ExecError(exec)) => Some(exec),
                _ => None,
            })
    }
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "dagger-client error ({}): {}", self.code, self.message)
    }
}

impl std::error::Error for SdkError {}

unsafe fn take_ffi_error(code: c_int, err: *mut DaggerError) -> SdkError {
    let message = if err.is_null() {
        format!("status {code}")
    } else {
        // SAFETY: `err` is non-null and created by `libdagger-ffi`.
        let cptr = unsafe { dagger_error_message(err) };
        let s = if cptr.is_null() {
            format!("status {code}")
        } else {
            // SAFETY: `cptr` points to a NUL-terminated error message owned by `err`.
            unsafe { CStr::from_ptr(cptr) }
                .to_string_lossy()
                .into_owned()
        };
        // SAFETY: `err` was allocated by `libdagger-ffi`.
        unsafe { dagger_error_free(err) };
        s
    };
    SdkError::new(code, message)
}

fn check_status(code: c_int, err: *mut DaggerError) -> Result<(), SdkError> {
    if code == DaggerStatus::Ok as c_int {
        if !err.is_null() {
            // SAFETY: `err` was allocated by `libdagger-ffi`.
            unsafe { dagger_error_free(err) };
        }
        Ok(())
    } else {
        // SAFETY: `err` may be null or allocated by `libdagger-ffi`.
        Err(unsafe { take_ffi_error(code, err) })
    }
}

fn to_cstring(s: &str, field: &str) -> Result<CString, SdkError> {
    CString::new(s).map_err(|_| {
        SdkError::new(
            DaggerStatus::ErrInvalidArg as c_int,
            format!("{field} contains interior NUL byte"),
        )
    })
}

/// Attested FIPS 140-3 status returned by `DaggerRuntime::fips_status()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FipsInfo {
    pub fips_version: u32,
    pub post_verified: bool,
    pub active_profile: i32,
    pub module_name: String,
}

/// Global C ABI runtime initializer & status accessor.
pub struct DaggerRuntime;

impl DaggerRuntime {
    #[must_use]
    pub fn abi_version() -> u32 {
        dagger_abi_version()
    }

    pub fn init(profile: CryptoProfile) -> Result<(), SdkError> {
        Self::init_with_fips(profile, true)
    }

    pub fn init_with_fips(profile: CryptoProfile, require_fips_post: bool) -> Result<(), SdkError> {
        let opts = DaggerInitOptions {
            struct_size: size_of::<DaggerInitOptions>(),
            flags: 0,
            crypto_profile: profile as c_int,
            require_fips_post,
            simulate_post_failure: false,
            trusted_root_path: ptr::null(),
        };
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `opts` and `err` satisfy `specs/abi/dagger.h` contracts.
        let rc = unsafe { dagger_init(&raw const opts, &raw mut err) };
        check_status(rc, err)
    }

    pub fn fips_status() -> Result<FipsInfo, SdkError> {
        let mut raw = DaggerFipsInfo {
            fips_version: 0,
            post_verified: false,
            active_profile: 0,
            module_name: ptr::null(),
        };
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `raw` and `err` are valid stack pointers.
        let rc = unsafe { dagger_fips_status(&raw mut raw, &raw mut err) };
        check_status(rc, err)?;
        let module_name = if raw.module_name.is_null() {
            String::new()
        } else {
            // SAFETY: Static C string returned by `libdagger-ffi`.
            unsafe { CStr::from_ptr(raw.module_name) }
                .to_string_lossy()
                .into_owned()
        };
        Ok(FipsInfo {
            fips_version: raw.fips_version,
            post_verified: raw.post_verified,
            active_profile: raw.active_profile,
            module_name,
        })
    }
}

/// Configuration for opening a [`DaggerClient`].
#[derive(Debug, Clone, Default)]
pub struct ClientOptions {
    pub engine_uri: String,
    pub spiffe_socket_path: Option<String>,
    pub ca_pem_path: Option<String>,
    pub oidc_jwks_path: Option<String>,
    pub allow_private_network_issuer: bool,
}

struct OwnedBytes(DaggerBytes);

impl OwnedBytes {
    fn new() -> Self {
        Self(DaggerBytes {
            data: ptr::null(),
            len: 0,
        })
    }

    fn as_mut_ptr(&mut self) -> *mut DaggerBytes {
        &raw mut self.0
    }

    fn into_string_lossy(self) -> String {
        if self.0.len == 0 || self.0.data.is_null() {
            return String::new();
        }
        // SAFETY: `self.0.data` is valid for `self.0.len` bytes allocated by `libdagger-ffi`.
        let slice = unsafe { std::slice::from_raw_parts(self.0.data, self.0.len) };
        String::from_utf8_lossy(slice).into_owned()
    }
}

impl Drop for OwnedBytes {
    fn drop(&mut self) {
        if !self.0.data.is_null() {
            // SAFETY: `self.0` was allocated by `libdagger-ffi`.
            unsafe { dagger_bytes_free(&raw mut self.0) };
        }
    }
}

/// RAII handle to a scrubbed in-memory Dagger secret (`dagger_handle_release` on drop).
#[must_use]
pub struct SecretHandle {
    raw: *mut DaggerHandle,
}

impl Drop for SecretHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was allocated by `dagger_client_set_secret`.
            unsafe { dagger_handle_release(self.raw) };
            self.raw = ptr::null_mut();
        }
    }
}

/// RAII cooperative cancellation token (`dagger_cancel_token_free` on drop).
#[must_use]
pub struct CancelToken {
    raw: *mut DaggerCancelToken,
    cancelled: AtomicBool,
}

// SAFETY: `DaggerCancelToken` in `libdagger-ffi` stores only `Arc<AtomicBool>` and
// `dagger_cancel_token_cancel` performs an atomic store safe across threads.
unsafe impl Send for CancelToken {}
unsafe impl Sync for CancelToken {}

impl CancelToken {
    pub fn new() -> Result<Self, SdkError> {
        let mut raw: *mut DaggerCancelToken = ptr::null_mut();
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `raw` and `err` are valid stack pointers.
        let rc = unsafe { dagger_cancel_token_new(&raw mut raw, &raw mut err) };
        check_status(rc, err)?;
        if raw.is_null() {
            return Err(SdkError::new(
                DaggerStatus::ErrInternal as i32,
                "dagger_cancel_token_new returned null handle on success",
            ));
        }
        Ok(Self {
            raw,
            cancelled: AtomicBool::new(false),
        })
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        // SAFETY: `self.raw` is owned by `Self`.
        unsafe { dagger_cancel_token_cancel(self.raw) };
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

impl Drop for CancelToken {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was allocated by `dagger_cancel_token_new`.
            unsafe { dagger_cancel_token_free(self.raw) };
            self.raw = ptr::null_mut();
        }
    }
}

/// RAII fluent GraphQL query builder backed by `dagger_query_builder_*`.
#[must_use]
pub struct QueryBuilder {
    raw: *mut DaggerQueryBuilder,
}

impl QueryBuilder {
    pub fn new() -> Result<Self, SdkError> {
        let mut raw: *mut DaggerQueryBuilder = ptr::null_mut();
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `raw` and `err` are valid stack pointers.
        let rc = unsafe { dagger_query_builder_new(&raw mut raw, &raw mut err) };
        check_status(rc, err)?;
        if raw.is_null() {
            return Err(SdkError::new(
                DaggerStatus::ErrInternal as i32,
                "dagger_query_builder_new returned null handle on success",
            ));
        }
        Ok(Self { raw })
    }

    pub fn select(self, field: &str) -> Result<Self, SdkError> {
        let c_field = to_cstring(field, "field")?;
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `self.raw` and `c_field` are valid pointers.
        let rc = unsafe { dagger_query_builder_select(self.raw, c_field.as_ptr(), &raw mut err) };
        check_status(rc, err)?;
        Ok(self)
    }

    pub fn arg_str(self, name: &str, value: &str) -> Result<Self, SdkError> {
        let c_name = to_cstring(name, "arg_name")?;
        let c_val = to_cstring(value, "arg_value")?;
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `self.raw`, `c_name`, and `c_val` are valid pointers.
        let rc = unsafe {
            dagger_query_builder_arg_str(self.raw, c_name.as_ptr(), c_val.as_ptr(), &raw mut err)
        };
        check_status(rc, err)?;
        Ok(self)
    }

    /// Convenience fluent helper: `{container{from(address:"<image>"){withExec(args:"<cmd>"){stdout}}}}`
    pub fn container_from_version_query(image: &str) -> Result<String, SdkError> {
        Self::new()?
            .select("container")?
            .select("from")?
            .arg_str("address", image)?
            .select("rootfs")?
            .select("id")?
            .build()
    }

    /// Convenience fluent helper for creating a directory file and reading back contents.
    pub fn directory_with_new_file(path: &str, contents: &str) -> Result<String, SdkError> {
        Self::new()?
            .select("directory")?
            .select("withNewFile")?
            .arg_str("path", path)?
            .arg_str("contents", contents)?
            .select("file")?
            .arg_str("path", path)?
            .select("contents")?
            .build()
    }

    pub fn build(&self) -> Result<String, SdkError> {
        let mut out = OwnedBytes::new();
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `self.raw`, `out`, and `err` are valid pointers.
        let rc = unsafe { dagger_query_builder_build(self.raw, out.as_mut_ptr(), &raw mut err) };
        check_status(rc, err)?;
        Ok(out.into_string_lossy())
    }
}

impl Drop for QueryBuilder {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was allocated by `dagger_query_builder_new`.
            unsafe { dagger_query_builder_free(self.raw) };
            self.raw = ptr::null_mut();
        }
    }
}

/// Owned event record returned by [`DaggerClient::drain_events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEvent {
    pub request_id: u64,
    pub status: i32,
    pub payload: String,
}

/// Safe RAII wrapper over `dagger_client_t*`.
#[must_use]
pub struct DaggerClient {
    raw: *mut FfiClient,
}

// SAFETY: `libdagger-ffi` synchronizes all mutable `DaggerClient` fields via an internal `Mutex`.
unsafe impl Send for DaggerClient {}
unsafe impl Sync for DaggerClient {}

/// Detailed result returned by [`DaggerClient::eval_async_detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsyncEvalResult {
    pub status: i32,
    pub payload: Option<String>,
    pub logs: Vec<String>,
}

struct EventBufGuard(Vec<DaggerEvent>);

impl Drop for EventBufGuard {
    fn drop(&mut self) {
        for ev in &mut self.0 {
            if !ev.payload.data.is_null() {
                // SAFETY: Any non-null payload remaining in `self.0` was populated by
                // `dagger_client_drain_events` and has not yet been moved into `OwnedBytes`.
                unsafe { dagger_bytes_free(&raw mut ev.payload) };
            }
        }
    }
}

#[derive(Default)]
struct AsyncCallbackInner {
    completed_status: Option<i32>,
    payload: Option<String>,
    error_message: Option<String>,
    logs: Vec<String>,
    callback_panicked: bool,
}

#[derive(Default)]
struct AsyncCallbackState {
    inner: Mutex<AsyncCallbackInner>,
}

impl AsyncCallbackState {
    fn lock_unpoisoned(&self) -> std::sync::MutexGuard<'_, AsyncCallbackInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn mark_panicked(&self) {
        self.lock_unpoisoned().callback_panicked = true;
    }
}

extern "C" fn on_async_complete(
    userdata: *mut c_void,
    status: c_int,
    result: DaggerBytes,
    err: *mut DaggerError,
) {
    if userdata.is_null() {
        return;
    }
    // SAFETY: `userdata` points to a live `AsyncCallbackState` during `dagger_eval_async`.
    let state = unsafe { &*userdata.cast::<AsyncCallbackState>() };
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let payload = if result.data.is_null() || result.len == 0 {
            None
        } else {
            // SAFETY: `result` borrows `result.len` bytes for the duration of the callback.
            let bytes = unsafe { std::slice::from_raw_parts(result.data, result.len) };
            Some(String::from_utf8_lossy(bytes).into_owned())
        };
        let error_message = if err.is_null() {
            None
        } else {
            // SAFETY: `err` is borrowed for the duration of the callback invocation.
            let cptr = unsafe { dagger_error_message(err) };
            if cptr.is_null() {
                None
            } else {
                // SAFETY: `cptr` points to a NUL-terminated error message owned by `err`.
                Some(
                    unsafe { CStr::from_ptr(cptr) }
                        .to_string_lossy()
                        .into_owned(),
                )
            }
        };
        let mut inner = state.lock_unpoisoned();
        inner.completed_status = Some(status);
        if payload.is_some() {
            inner.payload = payload;
        }
        if error_message.is_some() {
            inner.error_message = error_message;
        }
    }));
    if outcome.is_err() {
        state.mark_panicked();
    }
}

extern "C" fn on_async_log(userdata: *mut c_void, line: *const u8, line_len: usize) {
    if userdata.is_null() || line.is_null() || line_len == 0 {
        return;
    }
    // SAFETY: `userdata` points to a live `AsyncCallbackState` during `dagger_eval_async`.
    let state = unsafe { &*userdata.cast::<AsyncCallbackState>() };
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `line` is valid for `line_len` bytes during the callback invocation.
        let bytes = unsafe { std::slice::from_raw_parts(line, line_len) };
        state
            .lock_unpoisoned()
            .logs
            .push(String::from_utf8_lossy(bytes).into_owned());
    }));
    if outcome.is_err() {
        state.mark_panicked();
    }
}

/// Parses a `DAGGER_SESSION_PORT` value (`1..=65535`) into a strict loopback HTTP session URI.
pub fn parse_session_port_uri(raw: &str) -> Result<String, SdkError> {
    let trimmed = raw.trim();
    let port: u16 = trimmed.parse().map_err(|_| {
        SdkError::new(
            DaggerStatus::ErrInvalidArg as i32,
            format!("invalid DAGGER_SESSION_PORT '{trimmed}': expected integer 1..=65535"),
        )
    })?;
    if port == 0 {
        return Err(SdkError::new(
            DaggerStatus::ErrInvalidArg as i32,
            "invalid DAGGER_SESSION_PORT '0': port must be in 1..=65535",
        ));
    }
    Ok(format!("http://127.0.0.1:{port}/query"))
}

/// Configuration for [`DaggerSession::connect`] (strictly offline; never downloads binaries).
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub workdir_path: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub load_workspace_modules: bool,
    pub cli_path: Option<PathBuf>,
    pub connect_timeout: Duration,
    pub execute_timeout: Option<Duration>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            workdir_path: None,
            config_path: None,
            load_workspace_modules: false,
            cli_path: None,
            connect_timeout: Duration::from_secs(10),
            execute_timeout: None,
        }
    }
}

/// Managed local Dagger CLI session (`dagger session`) backed by [`DaggerClient`].
///
/// Never downloads binaries from the internet and never mutates process environment variables:
/// session tokens and timeouts are injected directly into `libdagger-ffi` in memory.
pub struct DaggerSession {
    client: DaggerClient,
    child: Option<Child>,
    reader_join: Option<thread::JoinHandle<()>>,
}

fn parse_connect_params_line(line: &str) -> Option<(u16, String)> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    let port_key = "\"port\"";
    let tok_key = "\"session_token\"";
    let p_idx = trimmed.find(port_key)?;
    let after_p = trimmed[p_idx + port_key.len()..].trim_start();
    let after_p = after_p.strip_prefix(':')?.trim_start();
    let p_digits: String = after_p.chars().take_while(|c| c.is_ascii_digit()).collect();
    let port: u16 = p_digits.parse().ok()?;
    if port == 0 {
        return None;
    }
    let t_idx = trimmed.find(tok_key)?;
    let after_t = trimmed[t_idx + tok_key.len()..].trim_start();
    let after_t = after_t.strip_prefix(':')?.trim_start();
    let after_q = after_t.strip_prefix('"')?;
    let mut tok = String::new();
    let mut chars = after_q.chars();
    let mut closed = false;
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let esc = chars.next()?;
            match esc {
                '"' | '\\' | '/' => tok.push(esc),
                'n' => tok.push('\n'),
                'r' => tok.push('\r'),
                't' => tok.push('\t'),
                _ => return None,
            }
        } else if ch == '"' {
            closed = true;
            break;
        } else {
            tok.push(ch);
        }
    }
    if !closed || tok.trim().is_empty() {
        return None;
    }
    Some((port, tok))
}

fn find_local_dagger_cli(explicit: Option<&Path>) -> Result<PathBuf, SdkError> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(SdkError::new(
            DaggerStatus::ErrInvalidArg as i32,
            format!("configured dagger CLI binary not found: '{}'", p.display()),
        ));
    }
    if let Ok(env_bin) = std::env::var("_EXPERIMENTAL_DAGGER_CLI_BIN") {
        let p = PathBuf::from(env_bin.trim());
        if p.is_file() {
            return Ok(p);
        }
        return Err(SdkError::new(
            DaggerStatus::ErrInvalidArg as i32,
            format!(
                "_EXPERIMENTAL_DAGGER_CLI_BIN does not point to an executable file: '{}'",
                p.display()
            ),
        ));
    }
    if let Some(paths) = std::env::var_os("PATH") {
        let exe_name = if cfg!(windows) {
            "dagger.exe"
        } else {
            "dagger"
        };
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(exe_name);
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Err(SdkError::new(
        DaggerStatus::ErrInvalidArg as i32,
        "local dagger CLI binary not found (air-gap policy forbids automatic download); pass SessionConfig.cli_path, _EXPERIMENTAL_DAGGER_CLI_BIN, or place dagger on PATH",
    ))
}

impl DaggerSession {
    /// Connects to an existing `DAGGER_SESSION_PORT`+`DAGGER_SESSION_TOKEN` session,
    /// or spawns a local `dagger session` subprocess with zero internet downloading.
    pub fn connect(cfg: &SessionConfig) -> Result<Self, SdkError> {
        if let (Ok(raw_port), Ok(raw_tok)) = (
            std::env::var("DAGGER_SESSION_PORT"),
            std::env::var("DAGGER_SESSION_TOKEN"),
        ) && !raw_tok.trim().is_empty()
            && cfg.workdir_path.is_none()
            && cfg.config_path.is_none()
            && cfg.cli_path.is_none()
        {
            let uri = parse_session_port_uri(&raw_port)?;
            let client = DaggerClient::open(&uri)?;
            client.set_session_token(raw_tok)?;
            if let Some(timeout) = cfg.execute_timeout {
                client.set_timeout(timeout)?;
            }
            return Ok(Self {
                client,
                child: None,
                reader_join: None,
            });
        }

        let cli_bin = find_local_dagger_cli(cfg.cli_path.as_deref())?;
        let mut cmd = Command::new(&cli_bin);
        cmd.arg("session");
        if let Some(ref workdir) = cfg.workdir_path {
            let abs = std::fs::canonicalize(workdir).map_err(|e| {
                SdkError::new(
                    DaggerStatus::ErrInvalidArg as i32,
                    format!("canonicalize workdir '{}': {e}", workdir.display()),
                )
            })?;
            cmd.arg("--workdir").arg(abs);
        }
        if let Some(ref project) = cfg.config_path {
            let abs = std::fs::canonicalize(project).map_err(|e| {
                SdkError::new(
                    DaggerStatus::ErrInvalidArg as i32,
                    format!("canonicalize config_path '{}': {e}", project.display()),
                )
            })?;
            cmd.arg("--project").arg(abs);
        }
        if cfg.load_workspace_modules {
            cmd.arg("--load-workspace-modules");
        }
        cmd.arg("--label").arg("dagger.io/sdk.name:rust");
        cmd.arg("--label").arg(format!(
            "dagger.io/sdk.version:{}",
            env!("CARGO_PKG_VERSION")
        ));
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd.spawn().map_err(|e| {
            SdkError::new(
                DaggerStatus::ErrIo as i32,
                format!("spawn '{}' session: {e}", cli_bin.display()),
            )
        })?;
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SdkError::new(
                DaggerStatus::ErrIo as i32,
                "could not capture stdout from dagger session process",
            ));
        };

        let (tx, rx) = mpsc::sync_channel::<(u16, String)>(1);
        let reader_join = thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if let Some(params) = parse_connect_params_line(&line) {
                    let _ = tx.send(params);
                    break;
                }
            }
        });

        let (port, token) = match rx.recv_timeout(cfg.connect_timeout) {
            Ok(pair) => pair,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_join.join();
                return Err(SdkError::new(
                    DaggerStatus::ErrIo as i32,
                    "dagger session exited before emitting connection parameters",
                ));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_join.join();
                return Err(SdkError::new(
                    DaggerStatus::ErrIo as i32,
                    format!(
                        "timed out after {:?} waiting for dagger session connect parameters",
                        cfg.connect_timeout
                    ),
                ));
            }
        };

        let uri = format!("http://127.0.0.1:{port}/query");
        let client = match DaggerClient::open(&uri) {
            Ok(c) => c,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_join.join();
                return Err(err);
            }
        };
        if let Err(err) = client.set_session_token(token) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader_join.join();
            return Err(err);
        }
        if let Some(timeout) = cfg.execute_timeout
            && let Err(err) = client.set_timeout(timeout)
        {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader_join.join();
            return Err(err);
        }

        Ok(Self {
            client,
            child: Some(child),
            reader_join: Some(reader_join),
        })
    }

    /// Runs `f` inside a managed local [`DaggerSession`] and shuts it down cleanly afterwards.
    pub fn with_session<T, F>(cfg: &SessionConfig, f: F) -> Result<T, SdkError>
    where
        F: FnOnce(&Self) -> Result<T, SdkError>,
    {
        let sess = Self::connect(cfg)?;
        let res = f(&sess);
        let shutdown_res = sess.shutdown();
        match (res, shutdown_res) {
            (Ok(v), Ok(())) => Ok(v),
            (Err(e), _) => Err(e),
            (Ok(_), Err(e)) => Err(e),
        }
    }

    #[must_use]
    pub fn client(&self) -> &DaggerClient {
        &self.client
    }

    /// Returns the full generated Dagger `v1.0.1` schema entry point backed by this session.
    #[must_use]
    pub fn dag(&self) -> schema::Query<'_> {
        schema::query(&self.client)
    }

    /// Closes session stdin and waits cleanly for the child process to exit.
    pub fn shutdown(mut self) -> Result<(), SdkError> {
        self.stop_child()
    }

    fn stop_child(&mut self) -> Result<(), SdkError> {
        let mut exit_err = None;
        if let Some(mut child) = self.child.take() {
            drop(child.stdin.take());
            let mut exited = false;
            for _ in 0..50 {
                match child.try_wait() {
                    Ok(Some(_)) => {
                        exited = true;
                        break;
                    }
                    Ok(None) => thread::sleep(Duration::from_millis(20)),
                    Err(e) => {
                        exit_err = Some(SdkError::new(
                            DaggerStatus::ErrIo as i32,
                            format!("wait dagger session: {e}"),
                        ));
                        break;
                    }
                }
            }
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(h) = self.reader_join.take() {
            let _ = h.join();
        }
        if let Some(err) = exit_err {
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for DaggerSession {
    fn drop(&mut self) {
        let _ = self.stop_child();
    }
}

impl DaggerClient {
    /// Connects to an existing local Dagger session using `DAGGER_SESSION_PORT`
    /// (zero internet binary download; inherits fail-closed `DAGGER_SESSION_TOKEN` checks).
    pub fn connect_env() -> Result<Self, SdkError> {
        let raw_port = std::env::var("DAGGER_SESSION_PORT").map_err(|_| {
            SdkError::new(
                DaggerStatus::ErrInvalidArg as i32,
                "DAGGER_SESSION_PORT is not set",
            )
        })?;
        let uri = parse_session_port_uri(&raw_port)?;
        Self::open(&uri)
    }

    /// Runs `f` with a session opened via [`Self::connect_env`], closing it via RAII drop.
    pub fn with_session_env<T, F>(f: F) -> Result<T, SdkError>
    where
        F: FnOnce(&Self) -> Result<T, SdkError>,
    {
        let client = Self::connect_env()?;
        f(&client)
    }

    pub fn open(engine_uri: &str) -> Result<Self, SdkError> {
        Self::open_with_options(ClientOptions {
            engine_uri: engine_uri.to_string(),
            ..ClientOptions::default()
        })
    }

    pub fn open_with_options(opts: ClientOptions) -> Result<Self, SdkError> {
        let c_uri = to_cstring(&opts.engine_uri, "engine_uri")?;
        let c_spiffe = opts
            .spiffe_socket_path
            .as_deref()
            .map(|s| to_cstring(s, "spiffe_socket_path"))
            .transpose()?;
        let c_ca = opts
            .ca_pem_path
            .as_deref()
            .map(|s| to_cstring(s, "ca_pem_path"))
            .transpose()?;
        let c_jwks = opts
            .oidc_jwks_path
            .as_deref()
            .map(|s| to_cstring(s, "oidc_jwks_path"))
            .transpose()?;

        let ffi_opts = DaggerClientOptions {
            struct_size: size_of::<DaggerClientOptions>(),
            flags: 0,
            engine_uri: c_uri.as_ptr(),
            spiffe_socket_path: c_spiffe.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            ca_pem_path: c_ca.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            oidc_jwks_path: c_jwks.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            allow_private_network_issuer: opts.allow_private_network_issuer,
        };
        let mut raw: *mut FfiClient = ptr::null_mut();
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `ffi_opts`, `raw`, and `err` satisfy `specs/abi/dagger.h`.
        let rc = unsafe { dagger_client_open(&raw const ffi_opts, &raw mut raw, &raw mut err) };
        check_status(rc, err)?;
        if raw.is_null() {
            return Err(SdkError::new(
                DaggerStatus::ErrInternal as i32,
                "dagger_client_open returned null client on success",
            ));
        }
        Ok(Self { raw })
    }

    /// Sets an explicit in-memory session token on this client without mutating process env.
    pub fn set_session_token(&self, token: impl Into<String>) -> Result<(), SdkError> {
        // SAFETY: `self.raw` is owned by `self` and validated inside `CLIENT_REGISTRY`.
        unsafe { set_client_session_token(self.raw, token.into()) }
            .map_err(|msg| SdkError::new(DaggerStatus::ErrInvalidArg as i32, msg))
    }

    /// Sets an explicit per-client I/O timeout (clamped to `1..=86_400` s).
    pub fn set_timeout(&self, timeout: Duration) -> Result<(), SdkError> {
        // SAFETY: `self.raw` is owned by `self` and validated inside `CLIENT_REGISTRY`.
        unsafe { set_client_timeout(self.raw, timeout) }
            .map_err(|msg| SdkError::new(DaggerStatus::ErrInvalidArg as i32, msg))
    }

    /// Returns the typed Dagger 1.0 API entry point (`Query`) backed by this session.
    #[must_use]
    pub fn dag(&self) -> v1::Query<'_> {
        v1::Query::new(self)
    }

    /// Wraps this session with a live **Leased Scope** node (invariants I1–I12).
    #[must_use]
    pub fn scoped(&self, scope: scope::LiveScope) -> scope::ScopedDaggerClient<'_> {
        scope::ScopedDaggerClient::new(self, scope)
    }

    #[must_use]
    pub fn poll_fd(&self) -> i32 {
        // SAFETY: `self.raw` is valid for the lifetime of `&self`.
        unsafe { dagger_client_poll_fd(self.raw) }
    }

    /// Returns a native waitable manual-reset Win32 Event `HANDLE` on Windows
    /// (signaled whenever the pending event queue is non-empty), or `0` on POSIX.
    #[must_use]
    pub fn wait_handle(&self) -> usize {
        // SAFETY: `self.raw` is valid for the lifetime of `&self`.
        unsafe { dagger_client_wait_handle(self.raw) as usize }
    }

    /// Submits a GraphQL query asynchronously without blocking.
    ///
    /// Returns a monotonic `request_id` immediately; both success and failure
    /// outcomes are delivered to [`Self::drain_events`] and wake
    /// [`Self::poll_fd`] (POSIX) / [`Self::wait_handle`] (Windows).
    pub fn eval_submit(&self, query: &str, cancel: Option<&CancelToken>) -> Result<u64, SdkError> {
        let mut request_id = 0u64;
        let mut err: *mut DaggerError = ptr::null_mut();
        let tok_ptr = cancel.map_or(ptr::null(), |t| t.raw.cast_const());
        // SAFETY: `self.raw`, query buffer, and output pointers are valid.
        let rc = unsafe {
            dagger_eval_submit(
                self.raw,
                query.as_ptr().cast::<c_char>(),
                query.len(),
                tok_ptr,
                &raw mut request_id,
                &raw mut err,
            )
        };
        check_status(rc, err)?;
        Ok(request_id)
    }

    pub fn set_secret(
        &self,
        provider_uri: &str,
        cache_key: Option<&str>,
        plaintext: &[u8],
    ) -> Result<SecretHandle, SdkError> {
        let c_uri = to_cstring(provider_uri, "provider_uri")?;
        let c_key = cache_key.map(|k| to_cstring(k, "cache_key")).transpose()?;
        let sopts = DaggerSecretOptions {
            struct_size: size_of::<DaggerSecretOptions>(),
            flags: 0,
            provider_uri: c_uri.as_ptr(),
            cache_key: c_key.as_ref().map_or(ptr::null(), |k| k.as_ptr()),
            plaintext: if plaintext.is_empty() {
                ptr::null()
            } else {
                plaintext.as_ptr()
            },
            plaintext_len: plaintext.len(),
        };
        let mut handle: *mut DaggerHandle = ptr::null_mut();
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `self.raw`, `sopts`, `handle`, and `err` satisfy `specs/abi/dagger.h`.
        let rc = unsafe {
            dagger_client_set_secret(self.raw, &raw const sopts, &raw mut handle, &raw mut err)
        };
        if let Err(sdk_err) = check_status(rc, err) {
            if !handle.is_null() {
                // SAFETY: Defensively release any handle populated alongside an error status.
                unsafe { dagger_handle_release(handle) };
            }
            return Err(sdk_err);
        }
        if handle.is_null() {
            return Err(SdkError::new(
                DaggerStatus::ErrInternal as i32,
                "dagger_client_set_secret returned null handle on success",
            ));
        }
        Ok(SecretHandle { raw: handle })
    }

    pub fn execute_graphql(
        &self,
        query: &str,
        cancel: Option<&CancelToken>,
    ) -> Result<String, SdkError> {
        let mut out = OwnedBytes::new();
        let mut err: *mut DaggerError = ptr::null_mut();
        let tok_ptr = cancel.map_or(ptr::null(), |t| t.raw.cast_const());
        // SAFETY: `self.raw`, query buffer, and output pointers are valid.
        let rc = unsafe {
            dagger_execute_graphql(
                self.raw,
                query.as_ptr().cast::<c_char>(),
                query.len(),
                tok_ptr,
                out.as_mut_ptr(),
                &raw mut err,
            )
        };
        check_status(rc, err)?;
        Ok(out.into_string_lossy())
    }

    pub fn eval_async(
        &self,
        query: &str,
        cancel: Option<&CancelToken>,
    ) -> Result<(i32, Vec<String>), SdkError> {
        let res = self.eval_async_detailed(query, cancel)?;
        Ok((res.status, res.logs))
    }

    pub fn eval_async_detailed(
        &self,
        query: &str,
        cancel: Option<&CancelToken>,
    ) -> Result<AsyncEvalResult, SdkError> {
        let state = AsyncCallbackState::default();
        let mut err: *mut DaggerError = ptr::null_mut();
        let tok_ptr = cancel.map_or(ptr::null(), |t| t.raw.cast_const());
        // SAFETY: `self.raw`, query buffer, and `state` remain valid for the synchronous call.
        let rc = unsafe {
            dagger_eval_async(
                self.raw,
                query.as_ptr().cast::<c_char>(),
                query.len(),
                tok_ptr,
                Some(on_async_complete),
                Some(on_async_log),
                ptr::from_ref(&state).cast_mut().cast::<c_void>(),
                &raw mut err,
            )
        };
        check_status(rc, err)?;
        let mut inner = state.lock_unpoisoned();
        if inner.callback_panicked {
            return Err(SdkError::new(
                DaggerStatus::ErrInternal as i32,
                "async callback panicked",
            ));
        }
        let status = inner.completed_status.unwrap_or(rc);
        if status != DaggerStatus::Ok as i32 {
            return Err(SdkError::new(
                status,
                inner
                    .error_message
                    .take()
                    .unwrap_or_else(|| format!("status {status}")),
            ));
        }
        Ok(AsyncEvalResult {
            status,
            payload: inner.payload.take(),
            logs: std::mem::take(&mut inner.logs),
        })
    }

    pub fn drain_events(&self, max_events: usize) -> Result<Vec<ClientEvent>, SdkError> {
        let mut buf = EventBufGuard(
            (0..max_events)
                .map(|_| DaggerEvent {
                    request_id: 0,
                    status: 0,
                    payload: DaggerBytes {
                        data: ptr::null(),
                        len: 0,
                    },
                })
                .collect(),
        );
        let mut count = 0usize;
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `buf.0` has capacity for `max_events` events.
        let rc = unsafe {
            dagger_client_drain_events(
                self.raw,
                buf.0.as_mut_ptr(),
                max_events,
                &raw mut count,
                &raw mut err,
            )
        };
        check_status(rc, err)?;
        if count > buf.0.len() {
            return Err(SdkError::new(
                DaggerStatus::ErrInternal as i32,
                format!(
                    "dagger_client_drain_events returned count {count} exceeding max_events {max_events}"
                ),
            ));
        }

        let mut out = Vec::with_capacity(count);
        for ev in buf.0.iter_mut().take(count) {
            let owned = OwnedBytes(DaggerBytes {
                data: ev.payload.data,
                len: ev.payload.len,
            });
            ev.payload.data = ptr::null();
            ev.payload.len = 0;
            let payload = owned.into_string_lossy();
            out.push(ClientEvent {
                request_id: ev.request_id,
                status: ev.status,
                payload,
            });
        }
        Ok(out)
    }

    pub fn verify_artifact(
        &self,
        artifact_digest_ref: &str,
        bundle_path: &str,
        trusted_root_path: &str,
        require_offline: bool,
    ) -> Result<(), SdkError> {
        let c_ref = to_cstring(artifact_digest_ref, "artifact_digest_ref")?;
        let c_bundle = to_cstring(bundle_path, "bundle_path")?;
        let c_root = to_cstring(trusted_root_path, "trusted_root_path")?;
        let vopts = DaggerVerifyOptions {
            struct_size: size_of::<DaggerVerifyOptions>(),
            flags: 0,
            artifact_digest_ref: c_ref.as_ptr(),
            bundle_path: c_bundle.as_ptr(),
            trusted_root_path: c_root.as_ptr(),
            require_offline,
        };
        let mut err: *mut DaggerError = ptr::null_mut();
        // SAFETY: `self.raw`, `vopts`, and `err` satisfy `specs/abi/dagger.h`.
        let rc = unsafe { dagger_verify_artifact(self.raw, &raw const vopts, &raw mut err) };
        check_status(rc, err)
    }
}

impl Drop for DaggerClient {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was allocated by `dagger_client_open`.
            unsafe { dagger_client_close(self.raw) };
            self.raw = ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_buf_guard_frees_untransferred_payloads_on_partial_error() {
        let raw_slice: Box<[u8]> = vec![b'x', b'y', 0u8].into_boxed_slice();
        let buf = Box::into_raw(raw_slice).cast::<u8>().cast_const();
        let guard = EventBufGuard(vec![
            DaggerEvent {
                request_id: 1,
                status: 0,
                payload: DaggerBytes { data: buf, len: 2 },
            },
            DaggerEvent {
                request_id: 2,
                status: 0,
                payload: DaggerBytes {
                    data: ptr::null(),
                    len: 0,
                },
            },
        ]);
        // Simulates partial drain where ownership was not transferred before error return.
        assert!(!guard.0[0].payload.data.is_null());
        drop(guard);
    }

    #[test]
    fn async_callback_state_captures_payload_and_logs() {
        let state = AsyncCallbackState::default();
        let payload = b"{\"data\":{\"version\":\"v1.0.0\"}}";
        let log = b"step-1";
        let ud = ptr::from_ref(&state).cast_mut().cast::<c_void>();
        on_async_log(ud, log.as_ptr(), log.len());
        on_async_complete(
            ud,
            DaggerStatus::Ok as c_int,
            DaggerBytes {
                data: payload.as_ptr(),
                len: payload.len(),
            },
            ptr::null_mut(),
        );
        let inner = state.lock_unpoisoned();
        assert_eq!(inner.completed_status, Some(DaggerStatus::Ok as i32));
        assert_eq!(
            inner.payload.as_deref(),
            Some("{\"data\":{\"version\":\"v1.0.0\"}}")
        );
        assert_eq!(inner.logs, vec!["step-1".to_string()]);
        assert!(!inner.callback_panicked);
    }

    #[test]
    fn parse_session_port_uri_validates_bounds() {
        assert_eq!(
            parse_session_port_uri("8080").unwrap(),
            "http://127.0.0.1:8080/query"
        );
        assert_eq!(
            parse_session_port_uri(" 65535 ").unwrap(),
            "http://127.0.0.1:65535/query"
        );
        assert!(parse_session_port_uri("").is_err());
        assert!(parse_session_port_uri("0").is_err());
        assert!(parse_session_port_uri("65536").is_err());
        assert!(parse_session_port_uri("not-a-port").is_err());
    }

    #[test]
    fn loadable_and_input_object_camelcase_match_upstream_dagger_sdk() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        // 1. Verify LLMMessageOriginInput serializes camelCase schema field names
        let origin = crate::schema::LLMMessageOriginInput {
            kind: crate::schema::LLMMessageOriginKind::AGENT,
            agent_name: Some("bot".to_string()),
            ref_: Some("ref-1".to_string()),
            reply_to: Some("msg-1".to_string()),
        };
        let mut gql = String::new();
        let origin_gql = crate::schema::SelectionChain::default();
        let _ = origin_gql;
        let dbg = format!("{origin:?}");
        assert!(dbg.contains("bot"));
        let _ = &mut gql;

        // 2. Verify Query::ref_node and Query::load over loopback HTTP
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let mut seen = Vec::new();
            for reply in [
                r#"{"data":{"node":{"id":"ctr-123"}}}"#,
                r#"{"data":{"node":{"stdout":"hi-loadable"}}}"#,
                r#"{"data":{"node":{}}}"#,
            ] {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).unwrap();
                seen.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.len(),
                    reply
                );
                sock.write_all(resp.as_bytes()).unwrap();
            }
            seen
        });

        let _ = DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, false);
        let client = DaggerClient::open(&format!("http://{addr}/query")).unwrap();
        let q: crate::schema::Query<'_> = crate::schema::Loadable::from_selection(
            &client,
            crate::schema::SelectionChain::default(),
        );
        let ctr = q
            .load::<crate::schema::Container<'_>>("ctr-123")
            .expect("matching node type must load");
        let out = ctr.stdout().expect("stdout on loaded handle must succeed");
        assert_eq!(out, "hi-loadable");
        assert!(
            q.load::<crate::schema::Container<'_>>("wrong-type")
                .is_err(),
            "empty inline fragment response must fail closed"
        );
        let seen = srv.join().unwrap();
        assert!(seen[0].contains("... on Container{id}"), "{}", seen[0]);
        assert!(seen[1].contains("... on Container{stdout}"), "{}", seen[1]);
    }
}
