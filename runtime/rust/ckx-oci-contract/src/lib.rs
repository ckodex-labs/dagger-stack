#![forbid(unsafe_code)]
//! Standalone in-repo pure-OCI contract and hardening validator for `ckx-zygote`.
//!
//! Enforces mandatory namespaces (`pid`, `mnt`, `ipc`, `uts`, `net`, `cgroup`),
//! capability drops, `no_new_privileges = true`, container ID path-traversal checks,
//! read-only rootfs defaults, and default-deny seccomp validation with zero external
//! sibling repository dependencies.

use std::fmt;
use std::path::PathBuf;

use oci_spec::runtime::{
    Arch, LinuxBuilder, LinuxCapabilitiesBuilder, LinuxIdMappingBuilder, LinuxMemoryBuilder,
    LinuxNamespaceBuilder, LinuxNamespaceType, LinuxPidsBuilder, LinuxResourcesBuilder,
    LinuxSeccomp, LinuxSeccompAction, LinuxSeccompBuilder, LinuxSyscallBuilder, ProcessBuilder,
    RootBuilder, Spec, SpecBuilder,
};

pub mod error {
    use super::*;

    /// Typed errors produced by OCI contract validation and hardening.
    #[derive(Debug)]
    pub enum LibcontainerAdapterError {
        /// OCI runtime specification violated mandatory containment rules.
        InvalidOciSpec(String),
        /// Attempted path traversal or invalid container identifier.
        UnsafePath { path: String, reason: String },
        /// Error returned by `oci-spec`.
        OciSpec(oci_spec::OciSpecError),
        /// Filesystem I/O failure.
        Io(std::io::Error),
    }

    impl fmt::Display for LibcontainerAdapterError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::InvalidOciSpec(msg) => {
                    write!(f, "OCI specification rejected by CKX-SBX guard: {msg}")
                }
                Self::UnsafePath { path, reason } => {
                    write!(f, "unsafe bundle or rootfs path '{path}': {reason}")
                }
                Self::OciSpec(err) => write!(f, "OCI specification error: {err}"),
                Self::Io(err) => write!(f, "I/O error: {err}"),
            }
        }
    }

    impl std::error::Error for LibcontainerAdapterError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::OciSpec(err) => Some(err),
                Self::Io(err) => Some(err),
                Self::InvalidOciSpec(_) | Self::UnsafePath { .. } => None,
            }
        }
    }

    impl From<oci_spec::OciSpecError> for LibcontainerAdapterError {
        fn from(err: oci_spec::OciSpecError) -> Self {
            Self::OciSpec(err)
        }
    }

    impl From<std::io::Error> for LibcontainerAdapterError {
        fn from(err: std::io::Error) -> Self {
            Self::Io(err)
        }
    }
}

pub mod oci {
    use super::*;
    use crate::error::LibcontainerAdapterError;

    /// Canonical list of 20 breakout/escalation syscalls forbidden in sandbox allowlists.
    pub const FORBIDDEN_SYSCALLS: &[&str] = &[
        "ptrace",
        "chroot",
        "bpf",
        "kexec_load",
        "kexec_file_load",
        "init_module",
        "finit_module",
        "delete_module",
        "mount",
        "umount2",
        "pivot_root",
        "reboot",
        "swapon",
        "swapoff",
        "userfaultfd",
        "perf_event_open",
        "open_by_handle_at",
        "io_uring_setup",
        "process_vm_readv",
        "process_vm_writev",
    ];

    const FORBIDDEN_HOST_SOCKETS: &[&str] = &[
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/var/run/containerd/containerd.sock",
        "/run/containerd/containerd.sock",
        "/var/run/buildkit/buildkitd.sock",
        "/run/buildkit/buildkitd.sock",
        "/var/run/dagger/engine.sock",
        "/run/dagger/engine.sock",
    ];

    const FORBIDDEN_BIND_FS_ROOTS: &[&str] = &["/proc", "/sys", "/dev"];

    /// Admission profile applied when validating an OCI runtime specification.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OciAdmissionProfile {
        HardenedSandbox,
        CriPodSandbox,
    }

    /// Input parameters for compiling a hardened OCI runtime `Spec`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HardenedContainerConfig {
        pub cell_id: String,
        pub args: Vec<String>,
        pub env: Vec<String>,
        pub rootfs_path: PathBuf,
        pub working_dir: PathBuf,
        pub pids_max: i64,
        pub memory_max_bytes: i64,
        pub enable_seccomp: bool,
        pub user_namespace: Option<(u32, u32)>,
    }

    impl HardenedContainerConfig {
        /// Creates a minimal hardened sandbox configuration.
        #[must_use]
        pub fn minimal_sandbox(cell_id: impl Into<String>, args: Vec<String>) -> Self {
            Self {
                cell_id: cell_id.into(),
                args,
                env: vec!["PATH=/bin:/usr/bin".to_owned()],
                rootfs_path: PathBuf::from("rootfs"),
                working_dir: PathBuf::from("/"),
                pids_max: 256,
                memory_max_bytes: 512 * 1024 * 1024,
                enable_seccomp: true,
                user_namespace: None,
            }
        }

        /// Creates a minimal rootless hardened sandbox configuration.
        #[must_use]
        pub fn minimal_rootless_sandbox(
            cell_id: impl Into<String>,
            args: Vec<String>,
            host_uid: u32,
            host_gid: u32,
        ) -> Self {
            let mut cfg = Self::minimal_sandbox(cell_id, args);
            cfg.user_namespace = Some((host_uid, host_gid));
            cfg
        }
    }

    /// Validates an OCI container identifier against path traversal, leading `-`, and control bytes.
    pub fn validate_oci_container_id(container_id: &str) -> Result<(), LibcontainerAdapterError> {
        if container_id.is_empty()
            || container_id.len() > 128
            || container_id == "."
            || container_id == ".."
            || container_id.starts_with('-')
            || container_id.contains('/')
            || container_id.contains('\\')
            || container_id.contains("..")
            || container_id
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'))
        {
            return Err(LibcontainerAdapterError::UnsafePath {
                path: container_id.to_owned(),
                reason:
                    "invalid container ID (allowed: [A-Za-z0-9._-], no traversal or leading '-')"
                        .to_owned(),
            });
        }
        Ok(())
    }

    /// Builds the minimal default-deny (`SCMP_ACT_ERRNO | EPERM`) sandbox seccomp profile
    /// for hardened container workloads on the native architecture.
    pub fn default_deny_sandbox_seccomp() -> Result<LinuxSeccomp, LibcontainerAdapterError> {
        let allow = LinuxSyscallBuilder::default()
            .names(vec![
                "read".to_owned(),
                "write".to_owned(),
                "close".to_owned(),
                "fstat".to_owned(),
                "mmap".to_owned(),
                "mprotect".to_owned(),
                "munmap".to_owned(),
                "brk".to_owned(),
                "rt_sigaction".to_owned(),
                "rt_sigprocmask".to_owned(),
                "rt_sigreturn".to_owned(),
                "execve".to_owned(),
                "exit".to_owned(),
                "exit_group".to_owned(),
                "futex".to_owned(),
                "getrandom".to_owned(),
                "openat".to_owned(),
                "openat2".to_owned(),
                "newfstatat".to_owned(),
                "statx".to_owned(),
                "set_tid_address".to_owned(),
                "set_robust_list".to_owned(),
                "prlimit64".to_owned(),
                "rseq".to_owned(),
                "clone3".to_owned(),
                "close_range".to_owned(),
                "faccessat2".to_owned(),
                "clock_gettime".to_owned(),
            ])
            .action(LinuxSeccompAction::ScmpActAllow)
            .build()?;
        let seccomp = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActErrno)
            .default_errno_ret(1u32)
            .architectures(vec![Arch::ScmpArchNative])
            .syscalls(vec![allow])
            .build()?;
        Ok(seccomp)
    }

    fn validate_path_no_traversal(
        path: &std::path::Path,
        field: &str,
        require_absolute: bool,
    ) -> Result<String, LibcontainerAdapterError> {
        let Some(raw) = path.to_str() else {
            return Err(LibcontainerAdapterError::UnsafePath {
                path: path.to_string_lossy().into_owned(),
                reason: format!("{field} must be valid UTF-8"),
            });
        };
        if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_control()) {
            return Err(LibcontainerAdapterError::UnsafePath {
                path: raw.to_owned(),
                reason: format!("{field} must be non-empty without control bytes"),
            });
        }
        if require_absolute && !raw.starts_with('/') {
            return Err(LibcontainerAdapterError::UnsafePath {
                path: raw.to_owned(),
                reason: format!("{field} must be an absolute path"),
            });
        }
        if raw.split('/').any(|seg| seg == "..") {
            return Err(LibcontainerAdapterError::UnsafePath {
                path: raw.to_owned(),
                reason: format!("{field} must not contain '..' traversal segments"),
            });
        }
        Ok(raw.to_owned())
    }

    /// Compiles a hardened OCI runtime specification with isolated namespaces, resource limits,
    /// dropped capabilities, and optional default-deny seccomp profile.
    pub fn compile_hardened_oci_spec(
        cfg: &HardenedContainerConfig,
    ) -> Result<Spec, LibcontainerAdapterError> {
        validate_oci_container_id(&cfg.cell_id)?;
        if cfg.args.is_empty() || cfg.args[0].is_empty() {
            return Err(LibcontainerAdapterError::InvalidOciSpec(
                "process.args must not be empty".to_owned(),
            ));
        }
        if cfg.args.iter().any(|a| a.contains('\0')) {
            return Err(LibcontainerAdapterError::InvalidOciSpec(
                "process.args must not contain NUL bytes".to_owned(),
            ));
        }
        for entry in &cfg.env {
            let Some((key, val)) = entry.split_once('=') else {
                return Err(LibcontainerAdapterError::InvalidOciSpec(
                    "process.env entries must use KEY=VALUE format".to_owned(),
                ));
            };
            if key.is_empty() || key.bytes().any(|b| b.is_ascii_control()) || val.contains('\0') {
                return Err(LibcontainerAdapterError::InvalidOciSpec(
                    "process.env entry has empty key or control/NUL bytes".to_owned(),
                ));
            }
        }
        let rootfs_str = validate_path_no_traversal(&cfg.rootfs_path, "rootfs_path", false)?;
        let cwd_str = validate_path_no_traversal(&cfg.working_dir, "working_dir", true)?;
        if cfg.pids_max <= 0 {
            return Err(LibcontainerAdapterError::InvalidOciSpec(
                "pids_max must be positive".to_owned(),
            ));
        }
        if cfg.memory_max_bytes <= 0 {
            return Err(LibcontainerAdapterError::InvalidOciSpec(
                "memory_max_bytes must be positive".to_owned(),
            ));
        }
        if matches!(cfg.user_namespace, Some((0, _)) | Some((_, 0))) {
            return Err(LibcontainerAdapterError::InvalidOciSpec(
                "user_namespace must not map host root UID 0 or GID 0 (AP-22)".to_owned(),
            ));
        }
        let empty_caps = LinuxCapabilitiesBuilder::default()
            .bounding(std::collections::HashSet::new())
            .effective(std::collections::HashSet::new())
            .inheritable(std::collections::HashSet::new())
            .permitted(std::collections::HashSet::new())
            .ambient(std::collections::HashSet::new())
            .build()?;

        let process = ProcessBuilder::default()
            .terminal(false)
            .args(cfg.args.clone())
            .env(cfg.env.clone())
            .cwd(cwd_str)
            .no_new_privileges(true)
            .capabilities(empty_caps)
            .build()?;

        let root = RootBuilder::default()
            .path(rootfs_str)
            .readonly(true)
            .build()?;

        let mut namespaces = vec![
            LinuxNamespaceBuilder::default()
                .typ(LinuxNamespaceType::Pid)
                .build()?,
            LinuxNamespaceBuilder::default()
                .typ(LinuxNamespaceType::Mount)
                .build()?,
            LinuxNamespaceBuilder::default()
                .typ(LinuxNamespaceType::Ipc)
                .build()?,
            LinuxNamespaceBuilder::default()
                .typ(LinuxNamespaceType::Uts)
                .build()?,
            LinuxNamespaceBuilder::default()
                .typ(LinuxNamespaceType::Network)
                .build()?,
            LinuxNamespaceBuilder::default()
                .typ(LinuxNamespaceType::Cgroup)
                .build()?,
        ];

        let mut linux_builder = LinuxBuilder::default();
        if let Some((uid, gid)) = cfg.user_namespace {
            namespaces.push(
                LinuxNamespaceBuilder::default()
                    .typ(LinuxNamespaceType::User)
                    .build()?,
            );
            let uid_map = LinuxIdMappingBuilder::default()
                .container_id(0u32)
                .host_id(uid)
                .size(1u32)
                .build()?;
            let gid_map = LinuxIdMappingBuilder::default()
                .container_id(0u32)
                .host_id(gid)
                .size(1u32)
                .build()?;
            linux_builder = linux_builder
                .uid_mappings(vec![uid_map])
                .gid_mappings(vec![gid_map]);
        }

        let resources = LinuxResourcesBuilder::default()
            .pids(LinuxPidsBuilder::default().limit(cfg.pids_max).build()?)
            .memory(
                LinuxMemoryBuilder::default()
                    .limit(cfg.memory_max_bytes)
                    .build()?,
            )
            .build()?;

        if cfg.enable_seccomp {
            linux_builder = linux_builder.seccomp(default_deny_sandbox_seccomp()?);
        }

        let linux = linux_builder
            .namespaces(namespaces)
            .resources(resources)
            .build()?;

        let spec = SpecBuilder::default()
            .version("1.2.0")
            .root(root)
            .process(process)
            .linux(linux)
            .build()?;
        Ok(spec)
    }

    fn normalize_posix_path(path: &str) -> String {
        if !path.starts_with('/') {
            return path.to_owned();
        }
        let mut parts: Vec<&str> = Vec::new();
        for seg in path.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        }
    }

    fn is_bind_like_mount(m: &oci_spec::runtime::Mount) -> bool {
        let typ = m.typ().as_deref();
        if matches!(typ, Some("bind") | Some("rbind")) {
            return true;
        }
        if m.options()
            .as_deref()
            .is_some_and(|opts| opts.iter().any(|o| o == "bind" || o == "rbind"))
        {
            return true;
        }
        matches!(typ, None | Some("none"))
    }

    fn is_ancestor_or_equal(norm_src: &str, target_socket: &str) -> bool {
        if norm_src == "/" || norm_src == target_socket {
            return true;
        }
        target_socket
            .strip_prefix(norm_src)
            .is_some_and(|rest| rest.starts_with('/'))
    }

    fn is_equal_or_under(norm_path: &str, prefix: &str) -> bool {
        norm_path == prefix
            || norm_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    fn validate_host_path_against_escapes(
        raw_path: &str,
        label: &str,
        check_bind_fs_roots: bool,
    ) -> Result<(), LibcontainerAdapterError> {
        if raw_path.is_empty() || raw_path.bytes().any(|b| b.is_ascii_control()) {
            return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                "{label} '{raw_path}' must be non-empty without control bytes"
            )));
        }
        if !raw_path.starts_with('/') {
            return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                "{label} '{raw_path}' must be an absolute path"
            )));
        }
        if raw_path.split('/').any(|seg| seg == "..") {
            return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                "{label} '{raw_path}' must not contain '..' traversal segments"
            )));
        }
        let norm = normalize_posix_path(raw_path);
        if FORBIDDEN_HOST_SOCKETS
            .iter()
            .any(|sock| norm.contains(sock) || is_ancestor_or_equal(&norm, sock))
        {
            return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                "forbidden host socket or parent directory in {label} '{raw_path}'"
            )));
        }
        if is_equal_or_under(&norm, "/dev/kvm") {
            return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                "forbidden /dev/kvm mount path in {label} '{raw_path}'"
            )));
        }
        if check_bind_fs_roots
            && FORBIDDEN_BIND_FS_ROOTS
                .iter()
                .any(|root| is_equal_or_under(&norm, root))
        {
            return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                "forbidden host virtual/device bind mount in {label} '{raw_path}'"
            )));
        }
        Ok(())
    }

    fn validate_spec_mounts(spec: &Spec) -> Result<(), LibcontainerAdapterError> {
        let Some(mounts) = spec.mounts() else {
            return Ok(());
        };
        for m in mounts {
            let dst = validate_path_no_traversal(m.destination(), "mount.destination", true)
                .map_err(|e| LibcontainerAdapterError::InvalidOciSpec(e.to_string()))?;
            let norm_dst = normalize_posix_path(&dst);
            if FORBIDDEN_HOST_SOCKETS.iter().any(|s| norm_dst.contains(s)) {
                return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                    "forbidden host socket mount destination '{dst}'"
                )));
            }
            if is_equal_or_under(&norm_dst, "/dev/kvm") {
                return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                    "forbidden /dev/kvm mount destination '{dst}'"
                )));
            }
            if m.typ()
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("devtmpfs"))
            {
                return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                    "forbidden devtmpfs mount type targeting '{dst}'"
                )));
            }
            let bind_like = is_bind_like_mount(m);
            if bind_like
                && FORBIDDEN_BIND_FS_ROOTS
                    .iter()
                    .any(|root| is_equal_or_under(&norm_dst, root))
            {
                return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                    "forbidden bind mount targeting '{dst}'"
                )));
            }

            let src_opt = m.source().as_ref();
            if bind_like {
                let Some(src_path) = src_opt else {
                    return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                        "bind mount to '{dst}' must specify an absolute source"
                    )));
                };
                let src = validate_path_no_traversal(src_path, "mount.source", true)
                    .map_err(|e| LibcontainerAdapterError::InvalidOciSpec(e.to_string()))?;
                validate_host_path_against_escapes(&src, "mount.source", true)?;
            } else if let Some(src_path) = src_opt {
                let src = validate_path_no_traversal(src_path, "mount.source", false)
                    .map_err(|e| LibcontainerAdapterError::InvalidOciSpec(e.to_string()))?;
                if src.starts_with('/') {
                    validate_host_path_against_escapes(&src, "mount.source", false)?;
                } else if src.contains('/') {
                    return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                        "relative mount source '{src}' rejected for destination '{dst}'"
                    )));
                }
            }

            let is_overlay = m.typ().as_deref() == Some("overlay");
            if let Some(opts) = m.options() {
                for opt in opts {
                    if opt.contains(',') || opt.bytes().any(|b| b.is_ascii_control()) {
                        return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                            "mount option '{opt}' contains forbidden ',' or control bytes (CVE-2026-115520)"
                        )));
                    }
                    if let Some(lower) = opt.strip_prefix("lowerdir=") {
                        if lower.is_empty() {
                            return Err(LibcontainerAdapterError::InvalidOciSpec(
                                "overlay lowerdir must not be empty".to_owned(),
                            ));
                        }
                        for dir in lower.split(':') {
                            validate_host_path_against_escapes(dir, "overlay lowerdir", true)?;
                        }
                    } else if let Some(upper) = opt.strip_prefix("upperdir=") {
                        validate_host_path_against_escapes(upper, "overlay upperdir", true)?;
                    } else if let Some(work) = opt.strip_prefix("workdir=") {
                        validate_host_path_against_escapes(work, "overlay workdir", true)?;
                    } else if let Some(data) = opt.strip_prefix("datadir=") {
                        validate_host_path_against_escapes(data, "overlay datadir", true)?;
                    } else if is_overlay && opt.is_empty() {
                        return Err(LibcontainerAdapterError::InvalidOciSpec(
                            "overlay mount option must not be empty".to_owned(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Hardens an arbitrary incoming Dagger OCI spec in-memory (drops caps, enforces NNP & readonly rootfs).
    pub fn harden_dagger_oci_spec(raw: &Spec) -> Result<Spec, LibcontainerAdapterError> {
        let mut spec = raw.clone();
        if let Some(root) = spec.root_mut() {
            root.set_readonly(Some(true));
        }
        validate_spec_mounts(&spec)?;
        if let Some(proc_cfg) = spec.process()
            && let Some(caps) = proc_cfg.capabilities()
        {
            use oci_spec::runtime::Capability;
            let is_forbidden = |c: &Capability| {
                matches!(
                    c,
                    Capability::SysAdmin
                        | Capability::SysNice
                        | Capability::SysPtrace
                        | Capability::SysModule
                        | Capability::SysRawio
                        | Capability::Bpf
                        | Capability::Perfmon
                        | Capability::CheckpointRestore
                        | Capability::NetAdmin
                        | Capability::SysBoot
                        | Capability::DacReadSearch
                        | Capability::Setuid
                        | Capability::Setgid
                        | Capability::Mknod
                )
            };
            for set in [
                caps.bounding(),
                caps.effective(),
                caps.inheritable(),
                caps.permitted(),
                caps.ambient(),
            ]
            .into_iter()
            .flatten()
            {
                if let Some(bad) = set.iter().find(|c| is_forbidden(c)) {
                    return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                        "forbidden escalation capability {bad:?} in incoming Dagger spec"
                    )));
                }
            }
        }
        let empty_caps = LinuxCapabilitiesBuilder::default()
            .bounding(std::collections::HashSet::new())
            .effective(std::collections::HashSet::new())
            .inheritable(std::collections::HashSet::new())
            .permitted(std::collections::HashSet::new())
            .ambient(std::collections::HashSet::new())
            .build()?;
        if let Some(proc_cfg) = spec.process_mut() {
            proc_cfg.set_no_new_privileges(Some(true));
            proc_cfg.set_capabilities(Some(empty_caps));
        }
        if let Some(linux) = spec.linux_mut()
            && let Some(mut seccomp) = linux.seccomp().clone()
            && let Some(rules) = seccomp.syscalls().clone()
        {
            let filtered: Vec<_> = rules
                .into_iter()
                .filter_map(|mut rule| {
                    if matches!(
                        rule.action(),
                        LinuxSeccompAction::ScmpActAllow | LinuxSeccompAction::ScmpActLog
                    ) {
                        let kept: Vec<String> = rule
                            .names()
                            .iter()
                            .filter(|n| !FORBIDDEN_SYSCALLS.contains(&n.as_str()))
                            .cloned()
                            .collect();
                        if kept.is_empty() {
                            return None;
                        }
                        rule.set_names(kept);
                    }
                    Some(rule)
                })
                .collect();
            seccomp.set_syscalls(Some(filtered));
            linux.set_seccomp(Some(seccomp));
        }
        Ok(spec)
    }

    /// Validates an OCI runtime spec against the requested admission profile.
    pub fn validate_oci_spec_with_profile(
        spec: &Spec,
        profile: OciAdmissionProfile,
    ) -> Result<(), LibcontainerAdapterError> {
        let Some(proc_cfg) = spec.process() else {
            return Err(LibcontainerAdapterError::InvalidOciSpec(
                "missing process section".to_owned(),
            ));
        };
        if proc_cfg.no_new_privileges() != Some(true) {
            return Err(LibcontainerAdapterError::InvalidOciSpec(
                "process.noNewPrivileges must be true".to_owned(),
            ));
        }
        if let Some(caps) = proc_cfg.capabilities() {
            let has_cap = |c: &Option<std::collections::HashSet<_>>| {
                c.as_ref().is_some_and(|s| !s.is_empty())
            };
            if has_cap(caps.bounding())
                || has_cap(caps.effective())
                || has_cap(caps.inheritable())
                || has_cap(caps.permitted())
                || has_cap(caps.ambient())
            {
                return Err(LibcontainerAdapterError::InvalidOciSpec(
                    "all Linux capabilities must be dropped".to_owned(),
                ));
            }
        }
        validate_spec_mounts(spec)?;
        let Some(linux) = spec.linux() else {
            return Err(LibcontainerAdapterError::InvalidOciSpec(
                "missing linux section".to_owned(),
            ));
        };
        if let Some(uid_maps) = linux.uid_mappings() {
            for m in uid_maps {
                if m.size() == 0
                    || m.host_id() == 0
                    || m.container_id().checked_add(m.size()).is_none()
                    || m.host_id().checked_add(m.size()).is_none()
                {
                    return Err(LibcontainerAdapterError::InvalidOciSpec(
                        "invalid uid_mappings entry (host root UID 0, zero size, or overflow rejected)"
                            .to_owned(),
                    ));
                }
            }
        }
        if let Some(gid_maps) = linux.gid_mappings() {
            for m in gid_maps {
                if m.size() == 0
                    || m.host_id() == 0
                    || m.container_id().checked_add(m.size()).is_none()
                    || m.host_id().checked_add(m.size()).is_none()
                {
                    return Err(LibcontainerAdapterError::InvalidOciSpec(
                        "invalid gid_mappings entry (host root GID 0, zero size, or overflow rejected)"
                            .to_owned(),
                    ));
                }
            }
        }
        let required_ns: &[LinuxNamespaceType] = match profile {
            OciAdmissionProfile::HardenedSandbox => &[
                LinuxNamespaceType::Pid,
                LinuxNamespaceType::Mount,
                LinuxNamespaceType::Ipc,
                LinuxNamespaceType::Uts,
                LinuxNamespaceType::Network,
                LinuxNamespaceType::Cgroup,
            ],
            OciAdmissionProfile::CriPodSandbox => &[
                LinuxNamespaceType::Pid,
                LinuxNamespaceType::Mount,
                LinuxNamespaceType::Ipc,
                LinuxNamespaceType::Uts,
                LinuxNamespaceType::Cgroup,
            ],
        };
        let present = linux.namespaces().as_deref().unwrap_or(&[]);
        for &req in required_ns {
            if !present
                .iter()
                .any(|ns| ns.typ() == req && ns.path().is_none())
            {
                return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                    "missing isolated namespace {req:?}"
                )));
            }
        }
        if profile == OciAdmissionProfile::HardenedSandbox {
            if spec.root().as_ref().and_then(|r| r.readonly()) != Some(true) {
                return Err(LibcontainerAdapterError::InvalidOciSpec(
                    "rootfs must be read-only for HardenedSandbox".to_owned(),
                ));
            }
            let Some(seccomp) = linux.seccomp() else {
                return Err(LibcontainerAdapterError::InvalidOciSpec(
                    "linux.seccomp is required for HardenedSandbox".to_owned(),
                ));
            };
            validation::validate_seccomp_spec(seccomp, false)?;
        } else if let Some(seccomp) = linux.seccomp() {
            validation::validate_seccomp_spec(seccomp, false)?;
        }
        Ok(())
    }

    pub mod validation {
        use super::*;

        /// Rejects permissive default-allow seccomp profiles and forbidden breakout syscalls.
        pub fn validate_seccomp_spec(
            seccomp: &LinuxSeccomp,
            allow_notify: bool,
        ) -> Result<(), LibcontainerAdapterError> {
            let default_action = seccomp.default_action();
            let is_deny = matches!(
                default_action,
                LinuxSeccompAction::ScmpActErrno
                    | LinuxSeccompAction::ScmpActKill
                    | LinuxSeccompAction::ScmpActKillProcess
                    | LinuxSeccompAction::ScmpActKillThread
                    | LinuxSeccompAction::ScmpActTrap
            );
            if !is_deny {
                return Err(LibcontainerAdapterError::InvalidOciSpec(
                    "seccomp defaultAction must be default-deny".to_owned(),
                ));
            }
            if default_action == LinuxSeccompAction::ScmpActErrno {
                let errno = seccomp.default_errno_ret().unwrap_or(1);
                if errno == 0 || errno > 4095 {
                    return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                        "seccomp defaultErrnoRet {errno} out of valid range 1..=4095"
                    )));
                }
            }
            if let Some(archs) = seccomp.architectures() {
                for &arch in archs {
                    if !matches!(
                        arch,
                        Arch::ScmpArchX86_64 | Arch::ScmpArchAarch64 | Arch::ScmpArchNative
                    ) {
                        return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                            "unsupported or 32-bit compat seccomp architecture {arch:?}"
                        )));
                    }
                }
            }
            if let Some(syscalls) = seccomp.syscalls() {
                for rule in syscalls {
                    if rule.args().as_ref().is_some_and(|a| !a.is_empty()) {
                        return Err(LibcontainerAdapterError::InvalidOciSpec(
                            "argument-filtered OCI seccomp rules rejected (fail closed)".to_owned(),
                        ));
                    }
                    if rule.action() == LinuxSeccompAction::ScmpActTrace {
                        return Err(LibcontainerAdapterError::InvalidOciSpec(
                            "SCMP_ACT_TRACE rejected in seccomp policy".to_owned(),
                        ));
                    }
                    if rule.action() == LinuxSeccompAction::ScmpActLog {
                        return Err(LibcontainerAdapterError::InvalidOciSpec(
                            "SCMP_ACT_LOG rejected in seccomp policy".to_owned(),
                        ));
                    }
                    if !allow_notify && rule.action() == LinuxSeccompAction::ScmpActNotify {
                        return Err(LibcontainerAdapterError::InvalidOciSpec(
                            "SCMP_ACT_NOTIFY rejected when supervisor disabled".to_owned(),
                        ));
                    }
                    if rule.action() == LinuxSeccompAction::ScmpActErrno {
                        let errno = rule.errno_ret().unwrap_or(1);
                        if errno == 0 || errno > 4095 {
                            return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                                "seccomp rule errnoRet {errno} out of valid range 1..=4095"
                            )));
                        }
                    }
                    if rule.action() == LinuxSeccompAction::ScmpActAllow {
                        for name in rule.names() {
                            if FORBIDDEN_SYSCALLS.contains(&name.as_str()) {
                                return Err(LibcontainerAdapterError::InvalidOciSpec(format!(
                                    "forbidden syscall '{name}' permitted in seccomp rule"
                                )));
                            }
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::oci::{
        HardenedContainerConfig, OciAdmissionProfile, compile_hardened_oci_spec,
        harden_dagger_oci_spec, validate_oci_spec_with_profile,
    };
    use oci_spec::runtime::{Capability, LinuxCapabilitiesBuilder, MountBuilder};

    #[test]
    fn compile_wires_memory_and_seccomp_and_validates_bounds() {
        let cfg = HardenedContainerConfig::minimal_sandbox("cell-1", vec!["/bin/true".to_owned()]);
        let spec = compile_hardened_oci_spec(&cfg).unwrap();
        assert_eq!(
            spec.linux()
                .as_ref()
                .and_then(|l| l.resources().as_ref())
                .and_then(|r| r.memory().as_ref())
                .and_then(|m| m.limit()),
            Some(512 * 1024 * 1024)
        );
        assert!(
            spec.linux()
                .as_ref()
                .and_then(|l| l.seccomp().as_ref())
                .is_some()
        );
        assert!(
            validate_oci_spec_with_profile(&spec, OciAdmissionProfile::HardenedSandbox).is_ok()
        );

        let mut no_seccomp_cfg = cfg.clone();
        no_seccomp_cfg.enable_seccomp = false;
        let no_seccomp_spec = compile_hardened_oci_spec(&no_seccomp_cfg).unwrap();
        assert!(
            validate_oci_spec_with_profile(&no_seccomp_spec, OciAdmissionProfile::HardenedSandbox)
                .is_err()
        );

        let mut bad_pids = cfg.clone();
        bad_pids.pids_max = 0;
        assert!(compile_hardened_oci_spec(&bad_pids).is_err());

        let mut bad_mem = cfg.clone();
        bad_mem.memory_max_bytes = 0;
        assert!(compile_hardened_oci_spec(&bad_mem).is_err());

        let mut empty_args = cfg;
        empty_args.args.clear();
        assert!(compile_hardened_oci_spec(&empty_args).is_err());
    }

    #[test]
    fn harden_rejects_parent_directory_bind_mounts_and_forbidden_caps() {
        let base = compile_hardened_oci_spec(&HardenedContainerConfig::minimal_sandbox(
            "cell-1",
            vec!["/bin/true".to_owned()],
        ))
        .unwrap();

        for bad_src in [
            "/",
            "/var",
            "/run",
            "/run/",
            "/var/run",
            "/var/run/.",
            "/run/..",
            "/var/run/containerd",
            "/var/run/buildkit",
            "/var/run/dagger",
            "/run/containerd",
            "/run/buildkit",
            "/run/dagger",
        ] {
            let mut spec = base.clone();
            let mount = MountBuilder::default()
                .source(bad_src)
                .destination("/host-mnt")
                .typ("bind")
                .options(vec!["rbind".to_owned(), "ro".to_owned()])
                .build()
                .unwrap();
            spec.set_mounts(Some(vec![mount]));
            assert!(
                harden_dagger_oci_spec(&spec).is_err(),
                "expected bind mount from '{bad_src}' to be rejected"
            );
        }

        for cap in [Capability::NetAdmin, Capability::Setuid] {
            let mut spec = base.clone();
            let caps = LinuxCapabilitiesBuilder::default()
                .bounding(std::collections::HashSet::from([cap]))
                .build()
                .unwrap();
            if let Some(p) = spec.process_mut() {
                p.set_capabilities(Some(caps));
            }
            assert!(
                harden_dagger_oci_spec(&spec).is_err(),
                "expected capability {cap:?} to be rejected"
            );
        }

        let mut ok_spec = base;
        let tmpfs_run = MountBuilder::default()
            .source("tmpfs")
            .destination("/run")
            .typ("tmpfs")
            .build()
            .unwrap();
        let app_bind = MountBuilder::default()
            .source("/var/run/app")
            .destination("/app")
            .typ("bind")
            .build()
            .unwrap();
        ok_spec.set_mounts(Some(vec![tmpfs_run, app_bind]));
        assert!(harden_dagger_oci_spec(&ok_spec).is_ok());
    }

    #[test]
    fn validates_container_id_config_bounds_and_error_source() {
        use super::error::LibcontainerAdapterError;
        use super::oci::{FORBIDDEN_SYSCALLS, validate_oci_container_id};
        use std::error::Error;
        use std::path::PathBuf;

        assert_eq!(FORBIDDEN_SYSCALLS.len(), 20);
        assert!(validate_oci_container_id("-bad").is_err());
        assert!(validate_oci_container_id("ok-1.2_3").is_ok());

        let base = HardenedContainerConfig::minimal_sandbox("cell-1", vec!["/bin/true".to_owned()]);

        let mut root_userns = base.clone();
        root_userns.user_namespace = Some((0, 1000));
        assert!(compile_hardened_oci_spec(&root_userns).is_err());

        let mut bad_rootfs = base.clone();
        bad_rootfs.rootfs_path = PathBuf::from("../rootfs");
        assert!(compile_hardened_oci_spec(&bad_rootfs).is_err());

        let mut rel_cwd = base.clone();
        rel_cwd.working_dir = PathBuf::from("work");
        assert!(compile_hardened_oci_spec(&rel_cwd).is_err());

        let mut bad_env = base.clone();
        bad_env.env = vec!["NO_EQUALS".to_owned()];
        assert!(compile_hardened_oci_spec(&bad_env).is_err());

        let mut nul_arg = base.clone();
        nul_arg.args = vec!["/bin/sh\0-c".to_owned()];
        assert!(compile_hardened_oci_spec(&nul_arg).is_err());

        let io_err = LibcontainerAdapterError::Io(std::io::Error::other("disk"));
        assert!(io_err.source().is_some());
    }

    #[test]
    fn validates_mounts_overlay_comma_injection_uid_maps_and_seccomp_centralized() {
        use oci_spec::runtime::{
            Arch, LinuxIdMappingBuilder, LinuxSeccompAction, LinuxSeccompArgBuilder,
            LinuxSeccompBuilder, LinuxSeccompOperator, LinuxSyscallBuilder,
        };

        let base = compile_hardened_oci_spec(&HardenedContainerConfig::minimal_sandbox(
            "cell-1",
            vec!["/bin/true".to_owned()],
        ))
        .unwrap();

        // Relative / traversal bind source & destination
        for (src, dst, typ, opts) in [
            ("relative/dir", "/mnt", "bind", vec!["bind".to_owned()]),
            ("/safe/../etc", "/mnt", "bind", vec!["bind".to_owned()]),
            ("/safe", "/mnt/../etc", "bind", vec!["bind".to_owned()]),
            ("/safe", "rel/dst", "bind", vec!["bind".to_owned()]),
            ("/proc/self", "/mnt", "bind", vec!["bind".to_owned()]),
            ("/sys/kernel", "/mnt", "bind", vec!["bind".to_owned()]),
            ("/dev", "/mnt", "bind", vec!["bind".to_owned()]),
            ("/host/dev/kvm", "/dev/kvm", "bind", vec!["bind".to_owned()]),
            ("tmpfs", "/dev/kvm", "tmpfs", vec!["nosuid".to_owned()]),
            ("devtmpfs", "/dev", "devtmpfs", vec!["nosuid".to_owned()]),
            ("devtmpfs", "/custom-dev", "DEVTMPFS", vec![]),
            (
                "overlay",
                "/merged",
                "overlay",
                vec!["ro,nosuid".to_owned()],
            ),
            (
                "overlay",
                "/merged",
                "overlay",
                vec!["lowerdir=../bad".to_owned()],
            ),
            (
                "overlay",
                "/merged",
                "overlay",
                vec!["lowerdir=/ok:/proc".to_owned()],
            ),
            (
                "overlay",
                "/merged",
                "overlay",
                vec!["upperdir=/var/run/docker.sock".to_owned()],
            ),
            (
                "overlay",
                "/merged",
                "overlay",
                vec!["workdir=/dev".to_owned()],
            ),
        ] {
            let mut spec = base.clone();
            let mount = MountBuilder::default()
                .source(src)
                .destination(dst)
                .typ(typ)
                .options(opts)
                .build()
                .unwrap();
            spec.set_mounts(Some(vec![mount]));
            assert!(
                validate_oci_spec_with_profile(&spec, OciAdmissionProfile::HardenedSandbox)
                    .is_err(),
                "expected mount {src} -> {dst} ({typ}) to be rejected"
            );
        }

        // Valid overlay mount passes.
        let mut ok_overlay = base.clone();
        ok_overlay.set_mounts(Some(vec![
            MountBuilder::default()
                .source("overlay")
                .destination("/merged")
                .typ("overlay")
                .options(vec![
                    "lowerdir=/var/lib/layers/a:/var/lib/layers/b".to_owned(),
                    "upperdir=/var/lib/layers/upper".to_owned(),
                    "workdir=/var/lib/layers/work".to_owned(),
                ])
                .build()
                .unwrap(),
        ]));
        assert!(
            validate_oci_spec_with_profile(&ok_overlay, OciAdmissionProfile::HardenedSandbox)
                .is_ok()
        );

        // uid_mappings 0 0 rejected.
        let mut bad_uid = base.clone();
        if let Some(linux) = bad_uid.linux_mut() {
            linux.set_uid_mappings(Some(vec![
                LinuxIdMappingBuilder::default()
                    .container_id(0u32)
                    .host_id(0u32)
                    .size(1u32)
                    .build()
                    .unwrap(),
            ]));
        }
        assert!(
            validate_oci_spec_with_profile(&bad_uid, OciAdmissionProfile::HardenedSandbox).is_err()
        );

        // gid_mappings host_id 0 rejected.
        let mut bad_gid = base.clone();
        if let Some(linux) = bad_gid.linux_mut() {
            linux.set_gid_mappings(Some(vec![
                LinuxIdMappingBuilder::default()
                    .container_id(0u32)
                    .host_id(0u32)
                    .size(1u32)
                    .build()
                    .unwrap(),
            ]));
        }
        assert!(
            validate_oci_spec_with_profile(&bad_gid, OciAdmissionProfile::HardenedSandbox).is_err()
        );
        let mut root_gid_cfg =
            HardenedContainerConfig::minimal_sandbox("cell-1", vec!["/bin/true".to_owned()]);
        root_gid_cfg.user_namespace = Some((1000, 0));
        assert!(compile_hardened_oci_spec(&root_gid_cfg).is_err());

        // defaultErrnoRet == 0 rejected.
        let mut bad_errno = base.clone();
        if let Some(linux) = bad_errno.linux_mut() {
            linux.set_seccomp(Some(
                LinuxSeccompBuilder::default()
                    .default_action(LinuxSeccompAction::ScmpActErrno)
                    .default_errno_ret(0u32)
                    .architectures(vec![Arch::ScmpArchX86_64])
                    .build()
                    .unwrap(),
            ));
        }
        assert!(
            validate_oci_spec_with_profile(&bad_errno, OciAdmissionProfile::HardenedSandbox)
                .is_err()
        );

        // 32-bit compat arch rejected.
        let mut bad_arch = base.clone();
        if let Some(linux) = bad_arch.linux_mut() {
            linux.set_seccomp(Some(
                LinuxSeccompBuilder::default()
                    .default_action(LinuxSeccompAction::ScmpActErrno)
                    .default_errno_ret(1u32)
                    .architectures(vec![Arch::ScmpArchX86_64, Arch::ScmpArchX86])
                    .build()
                    .unwrap(),
            ));
        }
        assert!(
            validate_oci_spec_with_profile(&bad_arch, OciAdmissionProfile::HardenedSandbox)
                .is_err()
        );

        // rule.args() rejected.
        let mut bad_args = base.clone();
        if let Some(linux) = bad_args.linux_mut() {
            let arg = LinuxSeccompArgBuilder::default()
                .index(0usize)
                .value(1u64)
                .op(LinuxSeccompOperator::ScmpCmpEq)
                .build()
                .unwrap();
            linux.set_seccomp(Some(
                LinuxSeccompBuilder::default()
                    .default_action(LinuxSeccompAction::ScmpActErrno)
                    .default_errno_ret(1u32)
                    .architectures(vec![Arch::ScmpArchX86_64])
                    .syscalls(vec![
                        LinuxSyscallBuilder::default()
                            .names(vec!["read".to_owned()])
                            .action(LinuxSeccompAction::ScmpActAllow)
                            .args(vec![arg])
                            .build()
                            .unwrap(),
                    ])
                    .build()
                    .unwrap(),
            ));
        }
        assert!(
            validate_oci_spec_with_profile(&bad_args, OciAdmissionProfile::HardenedSandbox)
                .is_err()
        );

        // SCMP_ACT_TRACE rejected.
        let mut bad_trace = base.clone();
        if let Some(linux) = bad_trace.linux_mut() {
            linux.set_seccomp(Some(
                LinuxSeccompBuilder::default()
                    .default_action(LinuxSeccompAction::ScmpActErrno)
                    .default_errno_ret(1u32)
                    .architectures(vec![Arch::ScmpArchX86_64])
                    .syscalls(vec![
                        LinuxSyscallBuilder::default()
                            .names(vec!["read".to_owned()])
                            .action(LinuxSeccompAction::ScmpActTrace)
                            .build()
                            .unwrap(),
                    ])
                    .build()
                    .unwrap(),
            ));
        }
        assert!(
            validate_oci_spec_with_profile(&bad_trace, OciAdmissionProfile::HardenedSandbox)
                .is_err()
        );

        // SCMP_ACT_LOG rejected.
        let mut bad_log = base;
        if let Some(linux) = bad_log.linux_mut() {
            linux.set_seccomp(Some(
                LinuxSeccompBuilder::default()
                    .default_action(LinuxSeccompAction::ScmpActErrno)
                    .default_errno_ret(1u32)
                    .architectures(vec![Arch::ScmpArchX86_64])
                    .syscalls(vec![
                        LinuxSyscallBuilder::default()
                            .names(vec!["read".to_owned()])
                            .action(LinuxSeccompAction::ScmpActLog)
                            .build()
                            .unwrap(),
                    ])
                    .build()
                    .unwrap(),
            ));
        }
        assert!(
            validate_oci_spec_with_profile(&bad_log, OciAdmissionProfile::HardenedSandbox).is_err()
        );
    }
}
