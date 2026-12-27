//! Structured NIST SP 800-53 AU-12 audit record formatting, sinks, and ML-DSA-87 signed receipts.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use libdagger_adapters::MlDsa87Signer;
use libdagger_domain::{DomainError, MerkleFlightRecorder, MerkleInclusionProof, sha384_hex};

/// Domain-separation context string for FIPS 204 ML-DSA-87 signed LB AU-12 audit records.
pub const LB_AUDIT_CONTEXT: &[u8] = b"ckodex.dagger-lb.audit.v1";

/// Maximum number of retained in-memory AU-12 audit records (ring-buffer cap).
pub const MAX_AUDIT_RECORDS: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditVerdict {
    Allow,
    Deny,
}

impl AuditVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub timestamp_unix_s: u64,
    pub spiffe_id: String,
    pub session_uuid: String,
    pub workspace_identity: String,
    pub check_target: String,
    pub target_pool: String,
    pub selected_engine_id: String,
    pub spilled_over: bool,
    pub from_existing_pin: bool,
    pub verdict: AuditVerdict,
    pub reason: String,
}

impl AuditRecord {
    pub fn now_unix_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn to_json_line(&self) -> String {
        format!(
            concat!(
                "{{\"control\":\"AU-12\",\"timestamp_unix_s\":{},\"spiffe_id\":{},",
                "\"session_uuid\":{},\"workspace_identity\":{},\"check_target\":{},",
                "\"target_pool\":{},\"selected_engine_id\":{},\"spilled_over\":{},",
                "\"from_existing_pin\":{},\"verdict\":{},\"reason\":{}}}"
            ),
            self.timestamp_unix_s,
            json_str(&self.spiffe_id),
            json_str(&self.session_uuid),
            json_str(&self.workspace_identity),
            json_str(&self.check_target),
            json_str(&self.target_pool),
            json_str(&self.selected_engine_id),
            self.spilled_over,
            self.from_existing_pin,
            json_str(self.verdict.as_str()),
            json_str(&self.reason),
        )
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) <= 0x1f => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub trait AuditSink: Send + Sync {
    fn emit(&self, record: AuditRecord);
}

#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    records: Arc<Mutex<VecDeque<AuditRecord>>>,
}

impl MemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<AuditRecord> {
        match self.records.lock() {
            Ok(guard) => guard.iter().cloned().collect(),
            Err(_) => {
                eprintln!("dagger-lb-rs: MemoryAuditSink mutex poisoned");
                Vec::new()
            }
        }
    }
}

impl AuditSink for MemoryAuditSink {
    fn emit(&self, record: AuditRecord) {
        match self.records.lock() {
            Ok(mut guard) => {
                if guard.len() >= MAX_AUDIT_RECORDS {
                    guard.pop_front();
                }
                guard.push_back(record);
            }
            Err(_) => {
                eprintln!("dagger-lb-rs: MemoryAuditSink mutex poisoned during emit");
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct StderrAuditSink;

impl AuditSink for StderrAuditSink {
    fn emit(&self, record: AuditRecord) {
        eprintln!("{}", record.to_json_line());
    }
}

/// AU-12 audit record deterministically signed with FIPS 204 `ML-DSA-87`
/// and anchored into an RFC 9162 SHA-384 Merkle Flight Recorder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAuditRecord {
    pub record: AuditRecord,
    pub algorithm: String,
    pub payload_sha384: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
    pub merkle_index: usize,
    pub merkle_root_hex: String,
}

impl SignedAuditRecord {
    #[must_use]
    pub fn merkle_leaf_bytes(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}",
            self.payload_sha384, self.verifying_key_hex, self.signature_hex
        )
        .into_bytes()
    }

    /// Verifies the SHA-384 payload digest and `ML-DSA-87` signature over `LB_AUDIT_CONTEXT`.
    pub fn verify(&self) -> Result<(), DomainError> {
        if self.algorithm != "ML-DSA-87" {
            return Err(DomainError::SlsaUnverified(format!(
                "unsupported audit signature algorithm '{}'",
                self.algorithm
            )));
        }
        let line = self.record.to_json_line();
        let expected_digest = sha384_hex(line.as_bytes());
        if expected_digest != self.payload_sha384 {
            return Err(DomainError::SlsaUnverified(
                "signed AU-12 audit payload digest mismatch".to_string(),
            ));
        }
        let pk_bytes = hex::decode(&self.verifying_key_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("invalid audit pk hex: {e}")))?;
        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|e| DomainError::SlsaUnverified(format!("invalid audit sig hex: {e}")))?;
        MlDsa87Signer::verify_with_context(&pk_bytes, line.as_bytes(), LB_AUDIT_CONTEXT, &sig_bytes)
    }
}

/// Thread-safe audit sink signing every AU-12 record with FIPS 204 `ML-DSA-87`
/// and appending each receipt to an RFC 9162 SHA-384 Merkle flight recorder.
pub struct SignedMemoryAuditSink {
    signer: Arc<MlDsa87Signer>,
    records: Arc<Mutex<VecDeque<SignedAuditRecord>>>,
    merkle: Arc<Mutex<MerkleFlightRecorder>>,
}

impl SignedMemoryAuditSink {
    #[must_use]
    pub fn new(signer: Arc<MlDsa87Signer>) -> Self {
        Self {
            signer,
            records: Arc::new(Mutex::new(VecDeque::new())),
            merkle: Arc::new(Mutex::new(MerkleFlightRecorder::new())),
        }
    }

    #[must_use]
    pub fn snapshot_signed(&self) -> Vec<SignedAuditRecord> {
        match self.records.lock() {
            Ok(guard) => guard.iter().cloned().collect(),
            Err(_) => {
                eprintln!("dagger-lb-rs: SignedMemoryAuditSink records mutex poisoned");
                Vec::new()
            }
        }
    }

    #[must_use]
    pub fn merkle_root_hex(&self) -> String {
        match self.merkle.lock() {
            Ok(guard) => guard.root_hex(),
            Err(_) => {
                eprintln!("dagger-lb-rs: SignedMemoryAuditSink merkle mutex poisoned");
                String::new()
            }
        }
    }

    pub fn inclusion_proof(&self, index: usize) -> Result<MerkleInclusionProof, DomainError> {
        self.merkle
            .lock()
            .map_err(|_| DomainError::Io("audit merkle mutex poisoned".to_string()))?
            .inclusion_proof(index)
    }
}

impl AuditSink for SignedMemoryAuditSink {
    fn emit(&self, record: AuditRecord) {
        let line = record.to_json_line();
        let payload_sha384 = sha384_hex(line.as_bytes());
        let Ok(sig) = self
            .signer
            .sign_with_context(line.as_bytes(), LB_AUDIT_CONTEXT)
        else {
            eprintln!("dagger-lb-rs: ML-DSA-87 audit signing failed");
            return;
        };
        let signature_hex = hex::encode(sig);
        let verifying_key_hex = self.signer.verifying_key_hex();
        let leaf = format!("{payload_sha384}|{verifying_key_hex}|{signature_hex}");

        let (merkle_index, merkle_root_hex) = match self.merkle.lock() {
            Ok(mut guard) => guard.append(leaf.as_bytes()),
            Err(_) => {
                eprintln!("dagger-lb-rs: SignedMemoryAuditSink merkle mutex poisoned during emit");
                return;
            }
        };

        let signed = SignedAuditRecord {
            record,
            algorithm: "ML-DSA-87".to_string(),
            payload_sha384,
            verifying_key_hex,
            signature_hex,
            merkle_index,
            merkle_root_hex,
        };
        match self.records.lock() {
            Ok(mut guard) => {
                if guard.len() >= MAX_AUDIT_RECORDS {
                    guard.pop_front();
                }
                guard.push_back(signed);
            }
            Err(_) => {
                eprintln!("dagger-lb-rs: SignedMemoryAuditSink records mutex poisoned during emit");
            }
        }
    }
}
