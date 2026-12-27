#![forbid(unsafe_code)]
//! Zero-Tokio local `SO_PEERCRED`-authenticated UDS clients connecting
//! `ckx-agent-sandbox` to `ckx-runner admission-broker` (`AdmitDaggerSpec`) and
//! `GateScopeBridge` (`RevokeScope` push revocation to `LeaseWatchdog`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use libdagger_domain::AgentSandboxPolicy;

/// Maximum JSON-line frame size (`4 MiB`) matching `admission_broker.rs` & `gate_bridge.rs`.
pub const MAX_UDS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const UDS_TIMEOUT: Duration = Duration::from_secs(5);

/// Wire-compatible request for `ckx-runner admission-broker` (`AdmitDaggerSpec`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AdmissionBrokerRequest {
    AdmitDaggerSpec {
        container_id: String,
        raw_config_json: String,
        operation: String,
        #[serde(default)]
        requested_ttl_secs: Option<u64>,
        #[serde(default)]
        scope_lease_token: Option<String>,
        #[serde(default)]
        scope_lease_id: Option<String>,
        #[serde(default)]
        traceparent: Option<String>,
    },
}

/// Wire-compatible response from `ckx-runner admission-broker`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AdmissionBrokerResponse {
    Admitted {
        hardened_config_json: String,
        config_sha384_hex: String,
        signed_lease_json: String,
        policy_profile_name: Option<String>,
    },
    TeardownRenewed {
        signed_lease_json: String,
    },
    Denied {
        reason: String,
    },
}

/// Wire-compatible `GateBridgeRequest::RevokeScope` payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateRevokeUdsRequest {
    pub op: &'static str,
    pub lease_id: String,
    pub actor_spiffe_id: String,
    pub cause_kind: String,
    pub detail: String,
    pub level: Option<String>,
}

/// Synchronous zero-Tokio UDS client for `ckx-runner admission-broker`.
#[derive(Debug, Clone)]
pub struct UnixAdmissionBrokerClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl UnixAdmissionBrokerClient {
    pub fn connect(socket_path: impl AsRef<Path>) -> Result<Self, String> {
        let path = socket_path.as_ref().to_path_buf();
        check_uds_path(&path)?;
        Ok(Self {
            socket_path: path,
            timeout: UDS_TIMEOUT,
        })
    }

    pub fn admit_dagger_spec(
        &self,
        req: &AdmissionBrokerRequest,
    ) -> Result<AdmissionBrokerResponse, String> {
        let line = send_json_line_uds(&self.socket_path, self.timeout, req)?;
        serde_json::from_str::<AdmissionBrokerResponse>(line.trim())
            .map_err(|e| format!("parse admission-broker response: {e}"))
    }
}

/// Sends a best-effort push `RevokeScope` notification to `GateScopeBridge` over UDS.
pub fn push_gate_bridge_revoke(
    socket_path: &Path,
    lease_id: &str,
    actor_spiffe_id: &str,
    cause_kind: &str,
    detail: &str,
) -> Result<serde_json::Value, String> {
    check_uds_path(socket_path)?;
    let req = GateRevokeUdsRequest {
        op: "revoke_scope",
        lease_id: lease_id.to_string(),
        actor_spiffe_id: actor_spiffe_id.to_string(),
        cause_kind: cause_kind.to_string(),
        detail: detail.to_string(),
        level: Some("hard".to_string()),
    };
    let line = send_json_line_uds(socket_path, UDS_TIMEOUT, &req)?;
    serde_json::from_str::<serde_json::Value>(line.trim())
        .map_err(|e| format!("parse gate-bridge revoke response: {e}"))
}

/// Builds a minimal non-root OCI 1.2.0 runtime `config.json` accepted by
/// `ckx-runner admission-broker`'s `harden_dagger_oci_spec`.
///
/// Fails closed if `argv` is empty, contains NUL bytes, or if `working_dir` is
/// non-absolute or contains `..`, `\`, or control bytes.
pub fn build_sandbox_step_oci_spec_json(
    argv: &[String],
    working_dir: &str,
    policy: &AgentSandboxPolicy,
) -> Result<String, String> {
    if argv.is_empty() || argv[0].is_empty() {
        return Err("argv must be non-empty with a non-empty executable".to_string());
    }
    for arg in argv {
        if arg.contains('\0') {
            return Err("argv contains NUL byte".to_string());
        }
    }
    if !working_dir.starts_with('/')
        || working_dir.contains('\\')
        || working_dir.bytes().any(|b| b < 0x20 || b == 0x7f)
        || working_dir.split('/').any(|seg| seg == "..")
    {
        return Err(format!(
            "unsafe working_dir '{working_dir}': must be absolute without '..', backslashes, or control bytes"
        ));
    }
    let mem_bytes = u64::from(policy.budget.max_memory_mib.max(16)).saturating_mul(1024 * 1024);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let spec = serde_json::json!({
        "ociVersion": "1.2.0",
        "process": {
            "terminal": false,
            "user": { "uid": 1000, "gid": 1000 },
            "args": args,
            "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
            "cwd": working_dir,
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": [],
                "effective": [],
                "inheritable": [],
                "permitted": [],
                "ambient": []
            }
        },
        "root": { "path": "rootfs", "readonly": true },
        "mounts": [
            { "destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"] },
            { "destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"] }
        ],
        "linux": {
            "cgroupsPath": "/dagger/sandbox-step",
            "resources": {
                "memory": { "limit": mem_bytes },
                "pids": { "limit": 64 }
            },
            "namespaces": [
                { "type": "pid" },
                { "type": "ipc" },
                { "type": "uts" },
                { "type": "mount" },
                { "type": "network" },
                { "type": "cgroup" }
            ],
            "maskedPaths": [
                "/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys",
                "/proc/latency_stats", "/proc/timer_list", "/proc/timer_stats",
                "/proc/sched_debug", "/sys/firmware", "/proc/scsi"
            ],
            "readonlyPaths": [
                "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"
            ],
            "seccomp": {
                "defaultAction": "SCMP_ACT_ERRNO",
                "syscalls": [
                    { "names": ["read", "write", "exit", "exit_group"], "action": "SCMP_ACT_ALLOW" }
                ]
            }
        }
    });
    Ok(spec.to_string())
}

fn check_uds_path(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("stat UDS '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(format!(
                "path '{}' is not a Unix domain socket",
                path.display()
            ));
        }
        if meta.mode() & 0o002 != 0 {
            return Err(format!(
                "UDS '{}' must not be world-writable (mode={:o})",
                path.display(),
                meta.mode() & 0o7777
            ));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| format!("UDS '{}' has no parent directory", path.display()))?;
        let parent_meta = std::fs::symlink_metadata(parent)
            .map_err(|e| format!("stat UDS parent '{}': {e}", parent.display()))?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err(format!(
                "UDS parent '{}' must be a non-symlink directory",
                parent.display()
            ));
        }
        if parent_meta.mode() & 0o002 != 0 {
            return Err(format!(
                "UDS parent '{}' must not be world-writable (mode={:o})",
                parent.display(),
                parent_meta.mode() & 0o7777
            ));
        }
        if parent_meta.uid() != 0 && parent_meta.uid() != meta.uid() {
            return Err(format!(
                "UDS parent '{}' owner uid {} does not match socket owner uid {} or root",
                parent.display(),
                parent_meta.uid(),
                meta.uid()
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err("Unix domain sockets require a Unix host".to_string())
    }
}

fn send_json_line_uds<T: Serialize>(
    socket_path: &Path,
    timeout: Duration,
    req: &T,
) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixStream;

        let mut payload =
            serde_json::to_vec(req).map_err(|e| format!("serialize UDS request: {e}"))?;
        if payload.len() > MAX_UDS_MESSAGE_BYTES {
            return Err(format!(
                "UDS request exceeds {MAX_UDS_MESSAGE_BYTES} byte bound"
            ));
        }
        payload.push(b'\n');

        let mut stream = UnixStream::connect(socket_path)
            .map_err(|e| format!("connect UDS '{}': {e}", socket_path.display()))?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| format!("set read timeout: {e}"))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| format!("set write timeout: {e}"))?;
        stream
            .write_all(&payload)
            .map_err(|e| format!("write UDS request: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("flush UDS request: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = (&mut reader)
            .take((MAX_UDS_MESSAGE_BYTES + 1) as u64)
            .read_line(&mut line)
            .map_err(|e| format!("read UDS response: {e}"))?;
        if n == 0 {
            return Err("UDS server closed connection without responding".to_string());
        }
        if line.len() > MAX_UDS_MESSAGE_BYTES {
            return Err("UDS response exceeds 4 MiB bound".to_string());
        }
        Ok(line)
    }
    #[cfg(not(unix))]
    {
        let _ = (socket_path, timeout, req);
        Err("Unix domain sockets require a Unix host".to_string())
    }
}
