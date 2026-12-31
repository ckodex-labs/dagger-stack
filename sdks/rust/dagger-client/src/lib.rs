//! Zone Z3: Thin, zero-crypto Rust SDK (`dagger-client`) backed strictly by Zone Z2 `libdagger-ffi`.
//!
//! All FIPS 140-3 / CNSA 2.0 TLS 1.3 cryptography, SPIFFE/OIDC validation,
//! offline SLSA L3 verification, secret scrubbing, and wire transport run inside
//! `libdagger-ffi`.

pub mod resilience;
pub mod schema;
pub mod scope;
pub mod v1;
pub mod workflow;

use std::ffi::{CStr, CString};
use std::fmt;
use std::os::raw::{c_char, c_int, c_void};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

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
    dagger_verify_artifact,
};

/// Active cryptographic profile matching `dagger_crypto_profile_t` in `specs/abi/dagger.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum CryptoProfile {
    Cnsa2Strict = 1,
    Cnsa2TransitionalX509 = 2,
}

/// Typed SDK error wrapping FFI `dagger_status_t` and message from `libdagger-ffi`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkError {
    pub code: i32,
    pub message: String,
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
    SdkError { code, message }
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
    CString::new(s).map_err(|_| SdkError {
        code: DaggerStatus::ErrInvalidArg as c_int,
        message: format!("{field} contains interior NUL byte"),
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
            return Err(SdkError {
                code: DaggerStatus::ErrInternal as i32,
                message: "dagger_cancel_token_new returned null handle on success".to_string(),
            });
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
            return Err(SdkError {
                code: DaggerStatus::ErrInternal as i32,
                message: "dagger_query_builder_new returned null handle on success".to_string(),
            });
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

impl DaggerClient {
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
            return Err(SdkError {
                code: DaggerStatus::ErrInternal as i32,
                message: "dagger_client_open returned null client on success".to_string(),
            });
        }
        Ok(Self { raw })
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
            return Err(SdkError {
                code: DaggerStatus::ErrInternal as i32,
                message: "dagger_client_set_secret returned null handle on success".to_string(),
            });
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
            return Err(SdkError {
                code: DaggerStatus::ErrInternal as i32,
                message: "async callback panicked".to_string(),
            });
        }
        let status = inner.completed_status.unwrap_or(rc);
        if status != DaggerStatus::Ok as i32 {
            return Err(SdkError {
                code: status,
                message: inner
                    .error_message
                    .take()
                    .unwrap_or_else(|| format!("status {status}")),
            });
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
            return Err(SdkError {
                code: DaggerStatus::ErrInternal as i32,
                message: format!(
                    "dagger_client_drain_events returned count {count} exceeding max_events {max_events}"
                ),
            });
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
}
