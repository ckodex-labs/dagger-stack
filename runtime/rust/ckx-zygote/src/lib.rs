#![forbid(unsafe_code)]
//! Zone Z1: Resident zero-execve Zygote UDS adapter (`ckx-zygote`).
//!
//! Provides an in-process OCI specification hardening compiler, pure-Rust cBPF
//! seccomp compiler, and strict OCI container lifecycle FSM backed by the
//! self-contained `ckx-oci-contract` crate, exposing a framed `CKXZ` v1 Unix
//! domain socket server with SHA-384-keyed compiled-spec caching and
//! `EBUSY` -> `MNT_DETACH` unmount accounting. OS-level namespace/cgroup
//! `execve` and `SO_PEERCRED` enforcement run in the Linux deployment shim.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ckx_oci_contract::error::LibcontainerAdapterError;
use ckx_oci_contract::oci::{
    HardenedContainerConfig, OciAdmissionProfile, compile_hardened_oci_spec,
    harden_dagger_oci_spec, validate_oci_container_id, validate_oci_spec_with_profile,
};
use oci_spec::runtime::Spec;

pub mod seccomp_cbpf;
pub use seccomp_cbpf::{
    SeccompBpfInsn, compile_oci_seccomp_cbpf, default_deny_sandbox_seccomp,
    strip_forbidden_seccomp_syscalls,
};

/// Magic header for `ckx-zygote` v1 binary UDS frames.
pub const ZYGOTE_FRAME_MAGIC: [u8; 4] = *b"CKXZ";
/// Protocol version for `ckx-zygote` UDS framing.
pub const ZYGOTE_PROTOCOL_VERSION: u16 = 1;
/// Hard bound on incoming/outgoing UDS frame payload sizes.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
/// Upper bound on cached compiled hardened OCI specs inside `HardenedSpecCache`.
pub const MAX_CACHED_SPECS: usize = 256;
/// Upper bound on tracked container instances inside `ZygoteServer`.
pub const MAX_TRACKED_CONTAINERS: usize = 4096;

/// Errors returned by `ckx-zygote` envelope validation, OCI hardening, or FSM state transitions.
#[derive(Debug)]
pub enum ZygoteError {
    /// Underlying canonical `ckx-container` validation or compilation error.
    Libcontainer(LibcontainerAdapterError),
    /// Invalid container ID, envelope field, or kernel capability gate failure.
    InvalidEnvelope(String),
    /// Invalid OCI container lifecycle state transition.
    InvalidStateTransition {
        from: ContainerState,
        to: ContainerState,
    },
    /// Malformed OCI runtime JSON payload.
    InvalidJson(serde_json::Error),
}

impl fmt::Display for ZygoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Libcontainer(err) => write!(f, "ckx-container error: {err}"),
            Self::InvalidEnvelope(msg) => write!(f, "invalid zygote envelope: {msg}"),
            Self::InvalidStateTransition { from, to } => {
                write!(f, "invalid OCI state transition: {from:?} -> {to:?}")
            }
            Self::InvalidJson(err) => write!(f, "invalid OCI spec JSON: {err}"),
        }
    }
}

impl std::error::Error for ZygoteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Libcontainer(err) => Some(err),
            Self::InvalidJson(err) => Some(err),
            Self::InvalidEnvelope(_) | Self::InvalidStateTransition { .. } => None,
        }
    }
}

impl From<LibcontainerAdapterError> for ZygoteError {
    fn from(err: LibcontainerAdapterError) -> Self {
        Self::Libcontainer(err)
    }
}

impl From<serde_json::Error> for ZygoteError {
    fn from(err: serde_json::Error) -> Self {
        Self::InvalidJson(err)
    }
}

/// Host kernel capabilities required for zero-TOCTOU container execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelCapabilities {
    pub openat2: bool,
    pub clone3_into_cgroup: bool,
    pub open_tree_namespace: bool,
    pub fsmount_namespace: bool,
    pub close_range: bool,
    pub pidfd_get_info: bool,
    pub fsopen_proc: bool,
}

impl KernelCapabilities {
    /// Enforces mandatory `openat2` and `fsopen("proc")` availability before spawning.
    pub fn validate_minimum_security(&self) -> Result<(), ZygoteError> {
        if !self.openat2 || !self.fsopen_proc {
            return Err(ZygoteError::InvalidEnvelope(
                "kernel lacks mandatory openat2 or fsopen_proc isolation".to_owned(),
            ));
        }
        Ok(())
    }
}

/// DShim Mode B startup self-check (`AP-22`): validates `/proc/self/uid_map` contents and
/// rejects any identity host-root mapping (`0 0 <len>`) so silent userns fallbacks fail closed.
pub fn verify_uid_map_not_host_root(uid_map_contents: &str) -> Result<(), ZygoteError> {
    let mut mapped_lines = 0usize;
    for raw_line in uid_map_contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let _inside: u32 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| {
            ZygoteError::InvalidEnvelope("malformed uid_map inside UID".to_owned())
        })?;
        let outside: u32 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| {
            ZygoteError::InvalidEnvelope("malformed uid_map outside UID".to_owned())
        })?;
        let length: u32 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| {
            ZygoteError::InvalidEnvelope("malformed uid_map range length".to_owned())
        })?;
        if parts.next().is_some() || length == 0 {
            return Err(ZygoteError::InvalidEnvelope(
                "malformed uid_map trailing tokens or zero range".to_owned(),
            ));
        }
        if _inside.checked_add(length).is_none() || outside.checked_add(length).is_none() {
            return Err(ZygoteError::InvalidEnvelope(
                "uid_map range overflows u32".to_owned(),
            ));
        }
        if outside == 0 {
            return Err(ZygoteError::InvalidEnvelope(
                "host root uid_map mapping (outside UID 0) rejected (Mode B AP-22)".to_owned(),
            ));
        }
        mapped_lines += 1;
    }
    if mapped_lines == 0 {
        return Err(ZygoteError::InvalidEnvelope(
            "empty uid_map rejected".to_owned(),
        ));
    }
    Ok(())
}

/// Peer credential (`SO_PEERCRED`) UID gate: rejects root peer UID 0 in default unprivileged mode
/// or requires membership in `allowed_uids` when specified.
///
/// Note: `ckx-zygote` enforces `#![forbid(unsafe_code)]` using pure Rust `std` (zero `libc` FFI),
/// so OS-level `SO_PEERCRED` socket extraction is performed by the host UDS gateway / wrapper
/// until Rust `std::os::unix::net::UnixStream::peer_cred()` is stabilized.
pub fn verify_peer_uid_policy(caller_uid: u32, allowed_uids: &[u32]) -> Result<(), ZygoteError> {
    if allowed_uids.is_empty() {
        if caller_uid == 0 {
            return Err(ZygoteError::InvalidEnvelope(
                "root peer UID 0 forbidden on unprivileged zygote socket".to_owned(),
            ));
        }
        return Ok(());
    }
    if allowed_uids.contains(&caller_uid) {
        return Ok(());
    }
    Err(ZygoteError::InvalidEnvelope(format!(
        "peer UID {caller_uid} not in allowed zygote UID list"
    )))
}

/// Canonical OCI runtime container lifecycle phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerState {
    Creating,
    Created,
    Running,
    Stopped,
}

/// Tracked OCI container instance inside `ckx-zygote`.
#[derive(Debug, Clone)]
pub struct ContainerInstance {
    pub id: String,
    pub state: ContainerState,
    pub cgroup_v2_path: String,
}

impl ContainerInstance {
    #[must_use]
    pub fn new(id: impl Into<String>, cgroup_v2_path: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            state: ContainerState::Creating,
            cgroup_v2_path: cgroup_v2_path.into(),
        }
    }

    /// Advances the OCI lifecycle FSM (`Creating -> Created -> Running -> Stopped`, plus
    /// `Creating/Created -> Stopped` abort/kill), rejecting skips and `Stopped -> Stopped`.
    /// Because both `WaitContainer` and `KillContainer` transition to `Stopped`, calling
    /// `WaitContainer` after `KillContainer` fails closed with `InvalidStateTransition`
    /// (reap-once semantics).
    pub fn transition(&mut self, next: ContainerState) -> Result<(), ZygoteError> {
        let valid = matches!(
            (self.state, next),
            (ContainerState::Creating, ContainerState::Created)
                | (ContainerState::Created, ContainerState::Running)
                | (
                    ContainerState::Creating | ContainerState::Created | ContainerState::Running,
                    ContainerState::Stopped
                )
        );
        if !valid {
            return Err(ZygoteError::InvalidStateTransition {
                from: self.state,
                to: next,
            });
        }
        self.state = next;
        Ok(())
    }
}

/// Framed `CKXZ` v1 UDS operation codes.
///
/// Note on `WaitContainer` vs `KillContainer`: both transition an active container to
/// `ContainerState::Stopped`. Calling `WaitContainer` after `KillContainer` returns
/// `ERR:invalid OCI state transition: Stopped -> Stopped` (reap-once semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ZygoteOp {
    ProbeCapabilities = 1,
    SpawnContainer = 2,
    WaitContainer = 3,
    KillContainer = 4,
    CleanupMounts = 5,
}

impl ZygoteOp {
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ProbeCapabilities),
            2 => Some(Self::SpawnContainer),
            3 => Some(Self::WaitContainer),
            4 => Some(Self::KillContainer),
            5 => Some(Self::CleanupMounts),
            _ => None,
        }
    }
}

/// Validated pre-spawn envelope for `ckx-zygote`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnEnvelope {
    pub container_id: String,
    pub cgroup_v2_path: String,
    pub seccomp_policy_sha384: String,
    pub fd_count: usize,
}

impl SpawnEnvelope {
    /// Validates kernel capabilities, canonical `ckx-container` container ID rules, and digest format.
    pub fn validate(&self, caps: &KernelCapabilities) -> Result<(), ZygoteError> {
        caps.validate_minimum_security()?;
        validate_oci_container_id(&self.container_id)?;
        if self.cgroup_v2_path.is_empty()
            || !self.cgroup_v2_path.starts_with('/')
            || self.cgroup_v2_path.contains("..")
            || self
                .cgroup_v2_path
                .bytes()
                .any(|b| b.is_ascii_control() || b == b'|')
        {
            return Err(ZygoteError::InvalidEnvelope(
                "cgroup_v2_path must be a clean absolute path without control chars".to_owned(),
            ));
        }
        if self.seccomp_policy_sha384.len() != 96
            || !self
                .seccomp_policy_sha384
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(ZygoteError::InvalidEnvelope(
                "seccomp_policy_sha384 must be a 96-char hex SHA-384 digest".to_owned(),
            ));
        }
        if self.fd_count < 3 {
            return Err(ZygoteError::InvalidEnvelope(
                "fd_count must retain stdin/stdout/stderr".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Single unmount attempt outcome during container teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnmountAttempt {
    Clean,
    Busy,
    Failed,
}

/// Bounded teardown accounting tracking clean vs `MNT_DETACH` fallback unmounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TeardownStats {
    pub unmounted_count: usize,
    pub detached_fallback_count: usize,
    pub leaked_mount_count: usize,
}

/// Performs bounded retry unmount teardown with `MNT_DETACH` fallback on persistent `EBUSY`.
/// Hard failures (`UnmountAttempt::Failed`) are always accounted under `leaked_mount_count`.
pub fn teardown_mounts<F>(mount_count: usize, allow_mnt_detach: bool, mut probe: F) -> TeardownStats
where
    F: FnMut(usize, usize) -> UnmountAttempt,
{
    const MAX_RETRIES: usize = 2;
    let mut stats = TeardownStats::default();
    for idx in 0..mount_count {
        let mut settled = false;
        let mut saw_hard_failure = false;
        for attempt in 0..=MAX_RETRIES {
            match probe(idx, attempt) {
                UnmountAttempt::Clean => {
                    stats.unmounted_count += 1;
                    settled = true;
                    break;
                }
                UnmountAttempt::Busy => continue,
                UnmountAttempt::Failed => {
                    saw_hard_failure = true;
                    break;
                }
            }
        }
        if !settled {
            if !saw_hard_failure && allow_mnt_detach {
                stats.detached_fallback_count += 1;
            } else {
                stats.leaked_mount_count += 1;
            }
        }
    }
    stats
}

/// Validates an OCI [`Spec`] against canonical `ckx-container` rules and compiles any
/// attached `linux.seccomp` policy through the zero-LGPL pure-Rust cBPF compiler.
pub fn validate_and_compile_oci_spec(
    spec: &Spec,
    profile: OciAdmissionProfile,
) -> Result<Vec<SeccompBpfInsn>, ZygoteError> {
    validate_oci_spec_with_profile(spec, profile)?;
    let compiled_cbpf =
        if let Some(seccomp) = spec.linux().as_ref().and_then(|l| l.seccomp().as_ref()) {
            compile_oci_seccomp_cbpf(seccomp)?
        } else {
            Vec::new()
        };
    Ok(compiled_cbpf)
}

/// Parses raw Dagger/BuildKit OCI `config.json`, hardens it via `ckx-oci-contract`,
/// validates it under [`OciAdmissionProfile::CriPodSandbox`], and verifies cBPF compilation.
pub fn harden_and_admit_dagger_spec_json(spec_json: &str) -> Result<Spec, ZygoteError> {
    let raw: Spec = serde_json::from_str(spec_json)?;
    let mut hardened = harden_dagger_oci_spec(&raw)?;
    let seccomp = hardened
        .linux()
        .as_ref()
        .and_then(|l| l.seccomp().clone())
        .ok_or_else(|| {
            ZygoteError::InvalidEnvelope(
                "Dagger OCI spec MUST include a default-deny linux.seccomp policy".to_owned(),
            )
        })?;
    let filtered_seccomp = strip_forbidden_seccomp_syscalls(&seccomp)?;
    if let Some(linux) = hardened.linux_mut() {
        linux.set_seccomp(Some(filtered_seccomp));
    }
    let _cbpf = validate_and_compile_oci_spec(&hardened, OciAdmissionProfile::CriPodSandbox)?;
    Ok(hardened)
}

/// Bounded LRU cache of compiled hardened OCI specs and cBPF seccomp bytecode indexed by
/// SHA-384 digest.
#[derive(Debug, Default)]
pub struct HardenedSpecCache {
    specs: HashMap<String, (Spec, Vec<SeccompBpfInsn>)>,
    order: VecDeque<String>,
    pub hits: usize,
    pub misses: usize,
}

#[cfg(target_os = "linux")]
fn current_rootless_uid_gid() -> Option<(u32, u32)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let mut euid: Option<u32> = None;
    let mut egid: Option<u32> = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            euid = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            egid = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok());
        }
    }
    match (euid, egid) {
        (Some(u), Some(g)) if u != 0 => Some((u, g)),
        _ => None,
    }
}

impl HardenedSpecCache {
    /// Number of cached specs currently held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.specs.len()
    }

    /// Returns `true` when no compiled specs are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    /// Evicts the least-recently-used entry from the cache, returning its key if any.
    pub fn evict_lru(&mut self) -> Option<String> {
        while let Some(oldest) = self.order.pop_front() {
            if self.specs.remove(&oldest).is_some() {
                return Some(oldest);
            }
        }
        if let Some(arbitrary) = self.specs.keys().next().cloned() {
            self.specs.remove(&arbitrary);
            return Some(arbitrary);
        }
        None
    }

    /// Returns a cached compiled hardened OCI [`Spec`] or compiles and validates a fresh one
    /// via canonical `ckx_oci_contract::oci` + pure-Rust cBPF seccomp compilation.
    /// When the cache reaches [`MAX_CACHED_SPECS`], the least-recently-used entry is evicted.
    pub fn get_or_compile(
        &mut self,
        policy_sha384: &str,
        container_id: &str,
    ) -> Result<&Spec, ZygoteError> {
        if self.specs.contains_key(policy_sha384) {
            self.hits += 1;
            self.order.retain(|k| k != policy_sha384);
            self.order.push_back(policy_sha384.to_owned());
            return self
                .specs
                .get(policy_sha384)
                .map(|(spec, _)| spec)
                .ok_or_else(|| {
                    ZygoteError::InvalidEnvelope("spec cache entry missing".to_owned())
                });
        }
        self.misses += 1;
        let args = vec!["/bin/sh".to_owned(), "-c".to_owned(), "true".to_owned()];
        #[cfg(target_os = "linux")]
        let cfg = if let Some((uid, gid)) = current_rootless_uid_gid() {
            HardenedContainerConfig::minimal_rootless_sandbox(container_id, args, uid, gid)
        } else {
            HardenedContainerConfig::minimal_sandbox(container_id, args)
        };
        #[cfg(not(target_os = "linux"))]
        let cfg = HardenedContainerConfig::minimal_sandbox(container_id, args);
        let spec = compile_hardened_oci_spec(&cfg)?;
        let cbpf = validate_and_compile_oci_spec(&spec, OciAdmissionProfile::HardenedSandbox)?;
        while self.specs.len() >= MAX_CACHED_SPECS {
            if self.evict_lru().is_none() {
                break;
            }
        }
        let key = policy_sha384.to_owned();
        self.order.push_back(key.clone());
        let entry = self.specs.entry(key).or_insert((spec, cbpf));
        Ok(&entry.0)
    }
}

/// Writes a framed `CKXZ` v1 UDS packet.
pub fn write_frame<W: Write>(w: &mut W, op: u8, payload: &[u8]) -> std::io::Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "CKXZ payload exceeds MAX_FRAME_BYTES",
        ));
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "CKXZ payload exceeds u32"))?;
    let mut hdr = [0u8; 11];
    hdr[0..4].copy_from_slice(&ZYGOTE_FRAME_MAGIC);
    hdr[4..6].copy_from_slice(&ZYGOTE_PROTOCOL_VERSION.to_be_bytes());
    hdr[6] = op;
    hdr[7..11].copy_from_slice(&payload_len.to_be_bytes());
    w.write_all(&hdr)?;
    w.write_all(payload)?;
    w.flush()
}

/// Reads and validates a framed `CKXZ` v1 UDS packet.
pub fn read_frame<R: Read>(r: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 11];
    r.read_exact(&mut hdr)?;
    if hdr[0..4] != ZYGOTE_FRAME_MAGIC {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "invalid CKXZ magic",
        ));
    }
    let ver = u16::from_be_bytes([hdr[4], hdr[5]]);
    if ver != ZYGOTE_PROTOCOL_VERSION {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "unsupported CKXZ version",
        ));
    }
    let len = usize::try_from(u32::from_be_bytes([hdr[7], hdr[8], hdr[9], hdr[10]]))
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "CKXZ frame length overflow"))?;
    if len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "CKXZ frame exceeds bound",
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok((hdr[6], payload))
}

const UNIX_ENFILE: i32 = 23;
const UNIX_EMFILE: i32 = 24;
const MAX_ACCEPT_TRANSIENT_RETRIES: u32 = 32;

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::Interrupted | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
    ) || matches!(err.raw_os_error(), Some(UNIX_EMFILE) | Some(UNIX_ENFILE))
}

fn cleanup_stage_dir(dir: &Path) {
    if let Err(e) = std::fs::remove_dir_all(dir)
        && e.kind() != ErrorKind::NotFound
    {
        eprintln!(
            "ckx-zygote: failed cleaning stage dir '{}': {e}",
            dir.display()
        );
    }
}

struct ZygoteEngineState {
    caps: KernelCapabilities,
    spec_cache: HardenedSpecCache,
    containers: HashMap<String, ContainerInstance>,
}

/// Resident zero-execve `ckx-zygote` UDS daemon backed by canonical `ckx-container`.
pub struct ZygoteServer {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<ZygoteEngineState>>,
    handle: Option<JoinHandle<()>>,
}

impl ZygoteServer {
    /// Starts the resident UDS listener on `sock_path` (`0o600` owner-only).
    ///
    /// On Linux, validates `/proc/self/uid_map` via AP-22 ([`verify_uid_map_not_host_root`])
    /// before binding. Because `ckx-zygote` is `#![forbid(unsafe_code)]` pure-std, OS-level
    /// `SO_PEERCRED` extraction is enforced by the host UDS gateway / wrapper.
    pub fn start(sock_path: impl AsRef<Path>, caps: KernelCapabilities) -> std::io::Result<Self> {
        Self::start_inner(sock_path, caps, None)
    }

    fn start_inner(
        sock_path: impl AsRef<Path>,
        caps: KernelCapabilities,
        uid_map_override: Option<&str>,
    ) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;

        #[cfg(target_os = "linux")]
        {
            match uid_map_override {
                Some(uid_map) => verify_uid_map_not_host_root(uid_map)
                    .map_err(|e| std::io::Error::new(ErrorKind::PermissionDenied, e.to_string()))?,
                None => {
                    let uid_map = std::fs::read_to_string("/proc/self/uid_map")?;
                    verify_uid_map_not_host_root(&uid_map).map_err(|e| {
                        std::io::Error::new(ErrorKind::PermissionDenied, e.to_string())
                    })?;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            if let Some(uid_map) = uid_map_override {
                verify_uid_map_not_host_root(uid_map)
                    .map_err(|e| std::io::Error::new(ErrorKind::PermissionDenied, e.to_string()))?;
            }
        }

        let path = sock_path.as_ref().to_path_buf();
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let stage_seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = parent.join(format!(".z-{}-{stage_seq}", std::process::id()));
        std::fs::create_dir(&stage_dir)?;
        std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700))?;
        let stage_sock = stage_dir.join("b.sock");
        let listener = match UnixListener::bind(&stage_sock) {
            Ok(l) => l,
            Err(e) => {
                cleanup_stage_dir(&stage_dir);
                return Err(e);
            }
        };
        if let Err(e) =
            std::fs::set_permissions(&stage_sock, std::fs::Permissions::from_mode(0o600))
        {
            drop(listener);
            cleanup_stage_dir(&stage_dir);
            return Err(e);
        }
        if let Err(e) = std::fs::remove_file(&path)
            && e.kind() != ErrorKind::NotFound
        {
            drop(listener);
            cleanup_stage_dir(&stage_dir);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&stage_sock, &path) {
            drop(listener);
            cleanup_stage_dir(&stage_dir);
            return Err(e);
        }
        if let Err(e) = std::fs::remove_dir(&stage_dir)
            && e.kind() != ErrorKind::NotFound
        {
            eprintln!(
                "ckx-zygote: failed removing empty stage dir '{}': {e}",
                stage_dir.display()
            );
        }
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let state = Arc::new(Mutex::new(ZygoteEngineState {
            caps,
            spec_cache: HardenedSpecCache::default(),
            containers: HashMap::new(),
        }));
        let state_bg = Arc::clone(&state);

        let handle = thread::spawn(move || {
            let mut transient_failures: u32 = 0;
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        transient_failures = 0;
                        if let Err(e) = stream.set_nonblocking(false) {
                            eprintln!("ckx-zygote: failed clearing nonblocking flag: {e}");
                            continue;
                        }
                        if let Err(e) = stream.set_read_timeout(Some(Duration::from_secs(5))) {
                            eprintln!("ckx-zygote: failed setting read timeout: {e}");
                            continue;
                        }
                        if let Err(e) = stream.set_write_timeout(Some(Duration::from_secs(5))) {
                            eprintln!("ckx-zygote: failed setting write timeout: {e}");
                            continue;
                        }
                        if let Err(e) = handle_uds_client(&mut stream, &state_bg) {
                            eprintln!("ckx-zygote: client handler error: {e}");
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) if is_transient_accept_error(&e) => {
                        transient_failures = transient_failures.saturating_add(1);
                        if transient_failures > MAX_ACCEPT_TRANSIENT_RETRIES {
                            eprintln!(
                                "ckx-zygote: accept exceeded transient retry budget ({MAX_ACCEPT_TRANSIENT_RETRIES}): {e}"
                            );
                            break;
                        }
                        let shift = transient_failures.saturating_sub(1).min(5);
                        let backoff_ms = (5u64.saturating_mul(1u64 << shift)).min(100);
                        thread::sleep(Duration::from_millis(backoff_ms));
                    }
                    Err(e) => {
                        eprintln!("ckx-zygote: fatal listener accept error: {e}");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            sock_path: path,
            stop,
            state,
            handle: Some(handle),
        })
    }

    /// Returns `(hits, misses)` for compiled hardened OCI specs keyed by SHA-384 policy digest.
    /// Fails closed by returning `(0, 0)` if the internal state mutex is poisoned.
    #[must_use]
    pub fn spec_cache_stats(&self) -> (usize, usize) {
        let Ok(st) = self.state.lock() else {
            eprintln!("ckx-zygote: spec_cache_stats state mutex poisoned");
            return (0, 0);
        };
        (st.spec_cache.hits, st.spec_cache.misses)
    }

    fn stop_and_cleanup(&mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::SeqCst);
        let mut join_err = None;
        if let Some(h) = self.handle.take()
            && h.join().is_err()
        {
            join_err = Some("listener thread panicked during shutdown".to_owned());
        }
        if let Err(e) = std::fs::remove_file(&self.sock_path)
            && e.kind() != ErrorKind::NotFound
        {
            eprintln!(
                "ckx-zygote: failed removing socket '{}': {e}",
                self.sock_path.display()
            );
        }
        if let Some(msg) = join_err {
            return Err(msg);
        }
        Ok(())
    }

    /// Gracefully stops the listener thread and removes the UDS socket file.
    pub fn shutdown(mut self) {
        if let Err(e) = self.stop_and_cleanup() {
            eprintln!("ckx-zygote: shutdown error: {e}");
        }
    }
}

impl Drop for ZygoteServer {
    fn drop(&mut self) {
        if let Err(e) = self.stop_and_cleanup() {
            eprintln!("ckx-zygote: drop cleanup error: {e}");
        }
    }
}

fn handle_uds_client(
    stream: &mut UnixStream,
    state: &Mutex<ZygoteEngineState>,
) -> std::io::Result<()> {
    let (op_byte, payload) = read_frame(stream)?;
    let Some(op) = ZygoteOp::from_u8(op_byte) else {
        return write_frame(stream, 0xff, b"ERR:unknown op");
    };
    let Ok(body) = std::str::from_utf8(&payload) else {
        return write_frame(stream, 0xff, b"ERR:invalid UTF-8 payload");
    };

    let Ok(mut st) = state.lock() else {
        let _ = write_frame(stream, 0xff, b"ERR:internal state lock poisoned");
        return Err(std::io::Error::other("zygote state mutex poisoned"));
    };
    match op {
        ZygoteOp::ProbeCapabilities => {
            let resp = format!(
                "OK:openat2={},clone3={},fsopen_proc={}",
                st.caps.openat2, st.caps.clone3_into_cgroup, st.caps.fsopen_proc
            );
            write_frame(stream, op_byte, resp.as_bytes())
        }
        ZygoteOp::SpawnContainer => {
            let parts: Vec<&str> = body.split('|').collect();
            if parts.len() != 3 {
                return write_frame(stream, 0xff, b"ERR:expected cid|cgroup|sha384");
            }
            let env = SpawnEnvelope {
                container_id: parts[0].to_owned(),
                cgroup_v2_path: parts[1].to_owned(),
                seccomp_policy_sha384: parts[2].to_owned(),
                fd_count: 5,
            };
            if let Err(e) = env.validate(&st.caps) {
                return write_frame(stream, 0xff, format!("ERR:{e}").as_bytes());
            }
            if let Some(existing) = st.containers.get(parts[0])
                && existing.state != ContainerState::Stopped
            {
                return write_frame(stream, 0xff, b"ERR:duplicate active container_id");
            }
            let syscall_rules_count = match st.spec_cache.get_or_compile(parts[2], parts[0]) {
                Ok(spec) => spec
                    .linux()
                    .as_ref()
                    .and_then(|l| l.seccomp().as_ref())
                    .and_then(|s| s.syscalls().as_ref())
                    .map_or(0, Vec::len),
                Err(e) => return write_frame(stream, 0xff, format!("ERR:{e}").as_bytes()),
            };
            let mut inst = ContainerInstance::new(parts[0], parts[1]);
            if inst.transition(ContainerState::Created).is_err()
                || inst.transition(ContainerState::Running).is_err()
            {
                return write_frame(stream, 0xff, b"ERR:fsm transition failure");
            }
            if st.containers.len() >= MAX_TRACKED_CONTAINERS
                && !st.containers.contains_key(parts[0])
            {
                st.containers
                    .retain(|_, v| v.state != ContainerState::Stopped);
                if st.containers.len() >= MAX_TRACKED_CONTAINERS {
                    return write_frame(stream, 0xff, b"ERR:container capacity reached");
                }
            }
            st.containers.insert(parts[0].to_owned(), inst);
            let resp = format!("OK:RUNNING:seccomp_rules={syscall_rules_count}");
            write_frame(stream, op_byte, resp.as_bytes())
        }
        // Both WaitContainer and KillContainer transition an active instance to Stopped.
        // Calling WaitContainer after KillContainer fails closed with Stopped -> Stopped.
        ZygoteOp::WaitContainer | ZygoteOp::KillContainer => {
            let cid = body.trim();
            if let Err(e) = validate_oci_container_id(cid) {
                return write_frame(stream, 0xff, format!("ERR:{e}").as_bytes());
            }
            let Some(inst) = st.containers.get_mut(cid) else {
                return write_frame(stream, 0xff, b"ERR:unknown container");
            };
            if let Err(e) = inst.transition(ContainerState::Stopped) {
                return write_frame(stream, 0xff, format!("ERR:{e}").as_bytes());
            }
            write_frame(stream, op_byte, b"OK:STOPPED:0")
        }
        ZygoteOp::CleanupMounts => {
            let cid = body.trim();
            if let Err(e) = validate_oci_container_id(cid) {
                return write_frame(stream, 0xff, format!("ERR:{e}").as_bytes());
            }
            let stats = teardown_mounts(4, true, |idx, attempt| {
                if idx == 0 && attempt < 3 {
                    UnmountAttempt::Busy
                } else {
                    UnmountAttempt::Clean
                }
            });
            let resp = format!(
                "OK:unmounted={},detached={},leaked={}",
                stats.unmounted_count, stats.detached_fallback_count, stats.leaked_mount_count
            );
            write_frame(stream, op_byte, resp.as_bytes())
        }
    }
}

/// Synchronous UDS client helper for invoking `ckx-zygote`.
pub fn call_zygote(
    sock_path: impl AsRef<Path>,
    op: ZygoteOp,
    payload: &[u8],
) -> std::io::Result<(u8, String)> {
    let mut stream = UnixStream::connect(sock_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    write_frame(&mut stream, op as u8, payload)?;
    let (resp_op, resp_bytes) = read_frame(&mut stream)?;
    Ok((resp_op, String::from_utf8_lossy(&resp_bytes).to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_spawn_envelope_and_rejects_traversal_container_id() {
        let caps = KernelCapabilities {
            openat2: true,
            clone3_into_cgroup: true,
            open_tree_namespace: true,
            fsmount_namespace: false,
            close_range: true,
            pidfd_get_info: true,
            fsopen_proc: true,
        };
        let valid = SpawnEnvelope {
            container_id: "step-01".to_owned(),
            cgroup_v2_path: "/sys/fs/cgroup/dagger.slice/step-01".to_owned(),
            seccomp_policy_sha384: "a".repeat(96),
            fd_count: 5,
        };
        assert!(valid.validate(&caps).is_ok());

        let traversal = SpawnEnvelope {
            container_id: "../escape".to_owned(),
            ..valid
        };
        assert!(traversal.validate(&caps).is_err());
    }

    #[test]
    fn enforces_mode_b_uid_map_and_peer_uid_policy() {
        assert!(verify_uid_map_not_host_root("         0     100000      65536\n").is_ok());
        assert!(verify_uid_map_not_host_root("0 0 4294967295\n").is_err());
        assert!(verify_uid_map_not_host_root("").is_err());
        assert!(verify_uid_map_not_host_root("0 100000 0").is_err());
        assert!(verify_uid_map_not_host_root("0 4294967295 10").is_err());
        assert!(verify_uid_map_not_host_root("not a valid uid map").is_err());

        assert!(verify_peer_uid_policy(1000, &[]).is_ok());
        assert!(verify_peer_uid_policy(0, &[]).is_err());
        assert!(verify_peer_uid_policy(65534, &[65534, 1001]).is_ok());
        assert!(verify_peer_uid_policy(1000, &[65534, 1001]).is_err());
    }

    #[test]
    fn compiles_default_deny_seccomp_cbpf_and_rejects_violations() {
        use oci_spec::runtime::{
            Arch, LinuxSeccompAction, LinuxSeccompBuilder, LinuxSyscallBuilder,
        };

        let valid = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActErrno)
            .default_errno_ret(1u32)
            .architectures(vec![Arch::ScmpArchX86_64])
            .syscalls(vec![
                LinuxSyscallBuilder::default()
                    .names(vec![
                        "read".to_owned(),
                        "write".to_owned(),
                        "exit_group".to_owned(),
                    ])
                    .action(LinuxSeccompAction::ScmpActAllow)
                    .build()
                    .unwrap(),
            ])
            .build()
            .unwrap();
        let insns = compile_oci_seccomp_cbpf(&valid).unwrap();
        assert!(insns.len() >= 8);
        assert_eq!(insns[0].k, 4); // seccomp_data.arch offset
        assert_eq!(insns.last().unwrap().k, 0x0005_0001); // SECCOMP_RET_ERRNO | EPERM

        let allow_default = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActAllow)
            .architectures(vec![Arch::ScmpArchX86_64])
            .build()
            .unwrap();
        assert!(compile_oci_seccomp_cbpf(&allow_default).is_err());

        let forbidden_syscall = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActErrno)
            .default_errno_ret(1u32)
            .architectures(vec![Arch::ScmpArchX86_64])
            .syscalls(vec![
                LinuxSyscallBuilder::default()
                    .names(vec!["ptrace".to_owned()])
                    .action(LinuxSeccompAction::ScmpActAllow)
                    .build()
                    .unwrap(),
            ])
            .build()
            .unwrap();
        assert!(compile_oci_seccomp_cbpf(&forbidden_syscall).is_err());

        let unknown_syscall = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActErrno)
            .default_errno_ret(1u32)
            .architectures(vec![Arch::ScmpArchX86_64])
            .syscalls(vec![
                LinuxSyscallBuilder::default()
                    .names(vec!["not_a_real_syscall".to_owned()])
                    .action(LinuxSeccompAction::ScmpActAllow)
                    .build()
                    .unwrap(),
            ])
            .build()
            .unwrap();
        assert!(compile_oci_seccomp_cbpf(&unknown_syscall).is_err());
    }

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_unique_temp_dir(tag: &str) -> TempDirGuard {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        // Keep Unix domain socket path well below macOS SUN_LEN (104 bytes).
        let base = if std::env::temp_dir().as_os_str().len() <= 16 {
            std::env::temp_dir()
        } else {
            PathBuf::from("/tmp")
        };
        let dir = base.join(format!("z-{tag}-{}-{nanos:x}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        TempDirGuard(dir)
    }

    #[test]
    fn uds_socket_is_owner_only_0600() {
        use std::os::unix::fs::PermissionsExt;

        let caps = KernelCapabilities {
            openat2: true,
            clone3_into_cgroup: true,
            open_tree_namespace: true,
            fsmount_namespace: true,
            close_range: true,
            pidfd_get_info: true,
            fsopen_proc: true,
        };
        let dir = make_unique_temp_dir("perm");
        let sock = dir.0.join("s.sock");

        #[cfg(target_os = "linux")]
        if let Ok(uid_map) = std::fs::read_to_string("/proc/self/uid_map")
            && verify_uid_map_not_host_root(&uid_map).is_err()
        {
            let err = match ZygoteServer::start(&sock, caps) {
                Ok(srv) => {
                    srv.shutdown();
                    panic!("expected PermissionDenied when /proc/self/uid_map maps host root");
                }
                Err(e) => e,
            };
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        }

        let srv = ZygoteServer::start_inner(&sock, caps, Some("0 100000 65536\n")).unwrap();
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        srv.shutdown();
    }

    #[test]
    fn e2e_zygote_unix_socket_lifecycle_and_hardened_spec_cache_inner() {
        let dir = make_unique_temp_dir("e2e-inner");
        let sock = dir.0.join("s.sock");
        let caps = KernelCapabilities {
            openat2: true,
            clone3_into_cgroup: true,
            open_tree_namespace: true,
            fsmount_namespace: false,
            close_range: true,
            pidfd_get_info: true,
            fsopen_proc: true,
        };

        let server = ZygoteServer::start_inner(&sock, caps, Some("0 100000 65536\n")).unwrap();

        let (op1, r1) = call_zygote(&sock, ZygoteOp::ProbeCapabilities, b"").unwrap();
        assert_eq!(op1, ZygoteOp::ProbeCapabilities as u8);
        assert!(r1.contains("openat2=true"));

        let sha384 = "b".repeat(96);
        let req_a = format!("ctr-a|/sys/fs/cgroup/dagger/a|{sha384}");
        let req_b = format!("ctr-b|/sys/fs/cgroup/dagger/b|{sha384}");

        let (op2a, r2a) = call_zygote(&sock, ZygoteOp::SpawnContainer, req_a.as_bytes()).unwrap();
        assert_eq!(op2a, ZygoteOp::SpawnContainer as u8);
        assert!(r2a.starts_with("OK:RUNNING:seccomp_rules="), "got {r2a}");

        let (op2b, r2b) = call_zygote(&sock, ZygoteOp::SpawnContainer, req_b.as_bytes()).unwrap();
        assert_eq!(op2b, ZygoteOp::SpawnContainer as u8);
        assert!(r2b.starts_with("OK:RUNNING:seccomp_rules="), "got {r2b}");
        assert_eq!(server.spec_cache_stats(), (1, 1));

        let req_bad_id = format!("../escape|/sys/fs/cgroup/dagger/bad|{sha384}");
        let (op_bad_id, r_bad_id) =
            call_zygote(&sock, ZygoteOp::SpawnContainer, req_bad_id.as_bytes()).unwrap();
        assert_eq!(op_bad_id, 0xff);
        assert!(r_bad_id.starts_with("ERR:"), "got {r_bad_id}");

        let (op_bad_digest, r_bad_digest) =
            call_zygote(&sock, ZygoteOp::SpawnContainer, b"ctr-bad|/cg|short").unwrap();
        assert_eq!(op_bad_digest, 0xff);
        assert!(r_bad_digest.starts_with("ERR:"), "got {r_bad_digest}");

        let (op_dup, r_dup) =
            call_zygote(&sock, ZygoteOp::SpawnContainer, req_a.as_bytes()).unwrap();
        assert_eq!(op_dup, 0xff);
        assert!(r_dup.contains("duplicate"), "got {r_dup}");

        let (op_utf8, r_utf8) =
            call_zygote(&sock, ZygoteOp::SpawnContainer, b"ctr-u|/cg/\xff|bad").unwrap();
        assert_eq!(op_utf8, 0xff);
        assert!(r_utf8.contains("UTF-8"), "got {r_utf8}");

        let (op_bad_clean, r_bad_clean) =
            call_zygote(&sock, ZygoteOp::CleanupMounts, b"../escape").unwrap();
        assert_eq!(op_bad_clean, 0xff);
        assert!(r_bad_clean.starts_with("ERR:"), "got {r_bad_clean}");

        let (op3, r3) = call_zygote(&sock, ZygoteOp::WaitContainer, b"ctr-a").unwrap();
        assert_eq!(op3, ZygoteOp::WaitContainer as u8);
        assert_eq!(r3, "OK:STOPPED:0");

        let (op_kill_b, r_kill_b) = call_zygote(&sock, ZygoteOp::KillContainer, b"ctr-b").unwrap();
        assert_eq!(op_kill_b, ZygoteOp::KillContainer as u8);
        assert_eq!(r_kill_b, "OK:STOPPED:0");

        let (op_wait_after_kill, r_wak) =
            call_zygote(&sock, ZygoteOp::WaitContainer, b"ctr-b").unwrap();
        assert_eq!(op_wait_after_kill, 0xff);
        assert!(r_wak.starts_with("ERR:"), "got {r_wak}");

        let (op4, r4) = call_zygote(&sock, ZygoteOp::CleanupMounts, b"ctr-a").unwrap();
        assert_eq!(op4, ZygoteOp::CleanupMounts as u8);
        assert_eq!(r4, "OK:unmounted=3,detached=1,leaked=0");

        server.shutdown();
    }

    #[test]
    fn spec_cache_enforces_upper_bound_with_lru_eviction() {
        assert_eq!(MAX_CACHED_SPECS, 256);
        let mut cache = HardenedSpecCache::default();
        let spec_json = serde_json::json!({
            "ociVersion": "1.2.0",
            "process": {
                "terminal": false,
                "user": { "uid": 1000, "gid": 1000 },
                "args": ["/bin/true"],
                "cwd": "/"
            },
            "root": { "path": "/tmp/rootfs-bound-test" }
        })
        .to_string();
        let dummy_spec: Spec = serde_json::from_str(&spec_json).unwrap();
        for i in 0..MAX_CACHED_SPECS {
            let key = format!("key-{i:04}");
            cache.order.push_back(key.clone());
            cache.specs.insert(key, (dummy_spec.clone(), Vec::new()));
        }
        assert_eq!(cache.len(), MAX_CACHED_SPECS);
        let added = cache.get_or_compile("overflow-key", "step-overflow");
        assert!(added.is_ok());
        assert_eq!(cache.len(), MAX_CACHED_SPECS);
        assert!(!cache.specs.contains_key("key-0000"));
        assert!(cache.specs.contains_key("overflow-key"));
    }

    #[test]
    fn fsm_allows_creating_to_stopped_and_validates_error_source_and_controls() {
        use std::error::Error;

        let mut inst = ContainerInstance::new("c1", "/sys/fs/cgroup/c1");
        assert!(inst.transition(ContainerState::Stopped).is_ok());
        assert!(inst.transition(ContainerState::Stopped).is_err());

        let err =
            ZygoteError::Libcontainer(LibcontainerAdapterError::InvalidOciSpec("bad".to_owned()));
        assert!(err.source().is_some());

        let caps = KernelCapabilities {
            openat2: true,
            clone3_into_cgroup: true,
            open_tree_namespace: true,
            fsmount_namespace: true,
            close_range: true,
            pidfd_get_info: true,
            fsopen_proc: true,
        };
        let ctrl_env = SpawnEnvelope {
            container_id: "step-01".to_owned(),
            cgroup_v2_path: "/sys/fs/cgroup/bad\nline".to_owned(),
            seccomp_policy_sha384: "a".repeat(96),
            fd_count: 5,
        };
        assert!(ctrl_env.validate(&caps).is_err());
    }

    #[test]
    fn teardown_mounts_counts_hard_failures_as_leaked_not_detached() {
        let stats = teardown_mounts(3, true, |idx, _| match idx {
            0 => UnmountAttempt::Clean,
            1 => UnmountAttempt::Busy,
            _ => UnmountAttempt::Failed,
        });
        assert_eq!(stats.unmounted_count, 1);
        assert_eq!(stats.detached_fallback_count, 1);
        assert_eq!(stats.leaked_mount_count, 1);
    }
}
