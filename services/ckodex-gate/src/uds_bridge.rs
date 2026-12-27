#![forbid(unsafe_code)]
//! Zero-Tokio local `SO_PEERCRED`-authenticated UDS client for `ckx-runner`'s
//! `GateScopeBridge` (`crates/ckx-transport/src/gate_bridge.rs`).
//!
//! Enforces strict safety bounds matching the server side:
//! - Rejects symlinks and non-socket paths via `std::fs::symlink_metadata`
//! - Bounds request and response frames to `4 MiB`
//! - Uses `5s` read/write socket timeouts so a stalled host bridge never hangs `ckodex-gate`

use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{ScopeHeartbeatRequest, ScopeRegisterRequest, ScopeResetRequest, ScopeRevokeRequest};

/// Maximum JSON-line frame size (`4 MiB`) matching `gate_bridge.rs`.
pub const MAX_GATE_BRIDGE_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
#[cfg(unix)]
const BRIDGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Wire-compatible JSON-line request sent to `GateScopeBridge`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GateBridgeRequest {
    RegisterScope(Box<ScopeRegisterRequest>),
    HeartbeatScope(ScopeHeartbeatRequest),
    RevokeScope(ScopeRevokeRequest),
    ResetScope(ScopeResetRequest),
    ScopeStatus {
        #[serde(default)]
        lease_id: Option<String>,
    },
    EvaluatePolicy {
        policy: String,
        input: Value,
    },
}

/// Wire-compatible JSON-line response returned by `GateScopeBridge`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GateBridgeResponse {
    Registered {
        http_status: String,
        body: Value,
    },
    Heartbeat {
        http_status: String,
        body: Value,
    },
    Revoked {
        http_status: String,
        body: Value,
        #[serde(default)]
        notified_cell_ids: Vec<String>,
    },
    Reset {
        http_status: String,
        body: Value,
    },
    StatusOne {
        scope: Option<Value>,
    },
    StatusList(Value),
    PolicyEvaluated {
        allowed: bool,
        policy: String,
        denies: Vec<String>,
    },
    Error {
        reason: String,
    },
}

/// Synchronous zero-Tokio client for the local `SO_PEERCRED` `GateScopeBridge` UDS.
#[derive(Debug, Clone)]
pub struct UnixGateBridgeClient {
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(unix)]
    timeout: Duration,
}

impl UnixGateBridgeClient {
    /// Targets `socket_path` after rejecting symlinks and non-socket filesystem entries.
    pub fn connect(socket_path: impl AsRef<Path>) -> Result<Self, String> {
        let path = socket_path.as_ref().to_path_buf();
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("stat gate-bridge socket '{}': {e}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(format!(
                    "gate-bridge path '{}' is not a Unix domain socket",
                    path.display()
                ));
            }
            Ok(Self {
                socket_path: path,
                timeout: BRIDGE_TIMEOUT,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err("GateScopeBridge Unix domain socket requires a Unix host".to_string())
        }
    }

    /// Sends one [`GateBridgeRequest`] over UDS and decodes the [`GateBridgeResponse`].
    pub fn call(&self, req: &GateBridgeRequest) -> Result<GateBridgeResponse, String> {
        #[cfg(unix)]
        {
            use std::io::{BufRead, BufReader, Read, Write};
            use std::os::unix::net::UnixStream;

            let mut payload =
                serde_json::to_vec(req).map_err(|e| format!("serialize gate-bridge req: {e}"))?;
            if payload.len().saturating_add(1) > MAX_GATE_BRIDGE_MESSAGE_BYTES {
                return Err(format!(
                    "gate-bridge request exceeds {MAX_GATE_BRIDGE_MESSAGE_BYTES} byte bound"
                ));
            }
            payload.push(b'\n');

            let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
                format!("connect gate-bridge '{}': {e}", self.socket_path.display())
            })?;
            stream
                .set_read_timeout(Some(self.timeout))
                .map_err(|e| format!("set read timeout: {e}"))?;
            stream
                .set_write_timeout(Some(self.timeout))
                .map_err(|e| format!("set write timeout: {e}"))?;
            stream
                .write_all(&payload)
                .map_err(|e| format!("write gate-bridge req: {e}"))?;
            stream
                .flush()
                .map_err(|e| format!("flush gate-bridge req: {e}"))?;

            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let n = (&mut reader)
                .take((MAX_GATE_BRIDGE_MESSAGE_BYTES + 1) as u64)
                .read_line(&mut line)
                .map_err(|e| format!("read gate-bridge resp: {e}"))?;
            if n == 0 {
                return Err("gate-bridge closed connection without responding".to_string());
            }
            if line.len() > MAX_GATE_BRIDGE_MESSAGE_BYTES {
                return Err("gate-bridge response exceeds 4 MiB bound".to_string());
            }
            serde_json::from_str::<GateBridgeResponse>(line.trim())
                .map_err(|e| format!("parse gate-bridge resp: {e}"))
        }
        #[cfg(not(unix))]
        {
            let _ = req;
            Err("GateScopeBridge Unix domain socket requires a Unix host".to_string())
        }
    }
}
