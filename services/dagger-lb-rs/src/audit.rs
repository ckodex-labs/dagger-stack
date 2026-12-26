//! Structured NIST SP 800-53 AU-12 audit record formatting, sinks, and ML-DSA-87 signed receipts.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use libdagger_adapters::MlDsa87Signer;
use libdagger_domain::{DomainError, MerkleFlightRecorder, MerkleInclusionProof, sha384_hex};

/// Domain-separation context string for FIPS 204 ML-DSA-87 signed LB AU-12 audit records.
pub const LB_AUDIT_CONTEXT: &[u8] = b"ckodex.dagger-lb.audit.v1";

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
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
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
    records: Arc<Mutex<Vec<AuditRecord>>>,
}

impl MemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<AuditRecord> {
        self.records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl AuditSink for MemoryAuditSink {
    fn emit(&self, record: AuditRecord) {
        self.records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(record);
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
        let pk_bytes = decode_hex(&self.verifying_key_hex)?;
        let sig_bytes = decode_hex(&self.signature_hex)?;
        MlDsa87Signer::verify_with_context(&pk_bytes, line.as_bytes(), LB_AUDIT_CONTEXT, &sig_bytes)
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, DomainError> {
    if !s.len().is_multiple_of(2) {
        return Err(DomainError::SlsaUnverified(
            "odd-length hex string".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let hi = from_hex_nibble(pair[0])?;
        let lo = from_hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8, DomainError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DomainError::SlsaUnverified("invalid hex digit".to_string())),
    }
}

/// Thread-safe audit sink signing every AU-12 record with FIPS 204 `ML-DSA-87`
/// and appending each receipt to an RFC 9162 SHA-384 Merkle flight recorder.
pub struct SignedMemoryAuditSink {
    signer: Arc<MlDsa87Signer>,
    records: Arc<Mutex<Vec<SignedAuditRecord>>>,
    merkle: Arc<Mutex<MerkleFlightRecorder>>,
}

impl SignedMemoryAuditSink {
    #[must_use]
    pub fn new(signer: Arc<MlDsa87Signer>) -> Self {
        Self {
            signer,
            records: Arc::new(Mutex::new(Vec::new())),
            merkle: Arc::new(Mutex::new(MerkleFlightRecorder::new())),
        }
    }

    #[must_use]
    pub fn snapshot_signed(&self) -> Vec<SignedAuditRecord> {
        self.records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn merkle_root_hex(&self) -> String {
        self.merkle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .root_hex()
    }

    pub fn inclusion_proof(&self, index: usize) -> Result<MerkleInclusionProof, DomainError> {
        self.merkle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
        let signature_hex = encode_hex(&sig);
        let verifying_key_hex = self.signer.verifying_key_hex();
        let leaf = format!("{payload_sha384}|{verifying_key_hex}|{signature_hex}");

        let (merkle_index, merkle_root_hex) = self
            .merkle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .append(leaf.as_bytes());

        let signed = SignedAuditRecord {
            record,
            algorithm: "ML-DSA-87".to_string(),
            payload_sha384,
            verifying_key_hex,
            signature_hex,
            merkle_index,
            merkle_root_hex,
        };
        self.records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(signed);
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
