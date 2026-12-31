#![forbid(unsafe_code)]
//! Zone Z2: Pure IO-free Semantic Kernel for `libdagger`.
//!
//! Owns the CKODEX 6D State Vector, Anti-Invariant dominance logic,
//! Dagger 1.0 `<provider>://` secret validation, CNSA 2.0 crypto policy
//! enforcement, pure FIPS 180-4 SHA-384, GraphQL query building, RFC 8615 JWKS
//! & offline `trusted_root.json` validation, Leased Scope invariants (I1–I12),
//! and Hexagonal Ports.

pub mod leased_scope;
pub mod lifecycle;
pub mod time_guard;
pub use leased_scope::*;
pub use lifecycle::*;
pub use time_guard::*;

use std::fmt;

pub const SECRET_MAX_BYTES: usize = 128_000;

pub const ALLOWED_SECRET_SCHEMES: [&str; 11] = [
    "env://",
    "file://",
    "cmd://",
    "vault://",
    "op://",
    "doppler://",
    "aws+sm://",
    "aws+ps://",
    "gcp://",
    "libsecret://",
    "llmconfig://",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Empty,
    Present,
    Unknown,
    Redacted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Valence {
    Positive,
    Negative,
    Neutral,
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coherence {
    Coherent,
    Partial,
    Decoherent,
    Reconciling,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceStatus {
    Unverified,
    Verified,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    Draft,
    VerifiedHermetic,
    ParityProved,
    SignedCandidate,
    CanaryEnclave,
    ProductionGa,
    Quarantined,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntiRelationKind {
    Attacks,
    Invalidates,
    Contradicts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntiRelation {
    pub kind: AntiRelationKind,
    pub subject_id: String,
    pub target_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateVector {
    pub presence: Presence,
    pub valence: Valence,
    pub coherence: Coherence,
    pub evidence_status: EvidenceStatus,
    pub lifecycle: LifecycleState,
    pub epoch: u64,
    pub anti_relations: Vec<AntiRelation>,
}

impl StateVector {
    /// Hard invariants dominate aggregate scoring: any anti-relation or non-coherent
    /// / revoked evidence state renders the entity non-conformant.
    pub fn is_conformant(&self) -> bool {
        self.anti_relations.is_empty()
            && self.presence == Presence::Present
            && self.valence == Valence::Positive
            && self.coherence == Coherence::Coherent
            && self.evidence_status == EvidenceStatus::Verified
            && !matches!(
                self.lifecycle,
                LifecycleState::Quarantined | LifecycleState::Revoked
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainError {
    InvalidArgument(String),
    InvalidSecretUri(String),
    SecretTooLarge(usize),
    CryptoPolicyViolation(String),
    FipsPostFailed,
    SlsaUnverified(String),
    OidcForbidden(String),
    SpiffeUnavailable(String),
    Cancelled,
    Io(String),
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::InvalidSecretUri(u) => write!(f, "invalid Dagger 1.0 secret URI: {u}"),
            Self::SecretTooLarge(n) => {
                write!(f, "secret size {n} exceeds {SECRET_MAX_BYTES} bytes")
            }
            Self::CryptoPolicyViolation(msg) => write!(f, "CNSA 2.0 policy violation: {msg}"),
            Self::FipsPostFailed => write!(f, "FIPS 140-3 POST self-test failed"),
            Self::SlsaUnverified(msg) => write!(f, "SLSA Level 3 verification failed: {msg}"),
            Self::OidcForbidden(msg) => write!(f, "OIDC policy rejected token/issuer: {msg}"),
            Self::SpiffeUnavailable(msg) => write!(f, "SPIFFE Workload API unavailable: {msg}"),
            Self::Cancelled => write!(f, "operation cancelled"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for DomainError {}

/// Validates Dagger 1.0 `<provider>://` secret URI and plaintext size <= 128,000 bytes.
pub fn validate_secret_spec(uri: &str, plaintext_len: usize) -> Result<(), DomainError> {
    if plaintext_len > SECRET_MAX_BYTES {
        return Err(DomainError::SecretTooLarge(plaintext_len));
    }
    let valid = ALLOWED_SECRET_SCHEMES
        .iter()
        .any(|scheme| uri.starts_with(scheme) && uri.len() > scheme.len());
    if !valid {
        return Err(DomainError::InvalidSecretUri(uri.to_string()));
    }
    Ok(())
}

/// Derives a Dagger 1.0 Secret cache key matching `core/schema/secret.go`:
/// when a non-empty explicit `cacheKey` is supplied it is used directly without
/// hashing plaintext; otherwise returns the SHA-384 hex digest of `plaintext`.
#[must_use]
pub fn derive_secret_cache_key(explicit_cache_key: Option<&str>, plaintext: &[u8]) -> String {
    match explicit_cache_key {
        Some(key) if !key.is_empty() => key.to_string(),
        _ => sha384_hex(plaintext),
    }
}

/// Formats a Unix epoch timestamp (seconds since `1970-01-01T00:00:00Z`) as RFC-3339 UTC
/// (`YYYY-MM-DDTHH:MM:SSZ`) using checked integer arithmetic (Howard Hinnant `civil_from_days`).
#[must_use]
pub fn format_rfc3339_utc(epoch_s: u64) -> String {
    let days = epoch_s / 86_400;
    let secs_of_day = epoch_s % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let days_i64 = i64::try_from(days).unwrap_or(i64::MAX);
    let z = days_i64.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y.saturating_add(i64::from(month <= 2));

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Validates a prefixed immutable SHA-256 digest (`sha256:<64-lowercase-hex>`).
#[must_use]
pub fn is_valid_sha256_digest(digest: &str) -> bool {
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` when `digest` is synthetic or invalid: empty, bad prefix, wrong length,
/// non-hex characters, all-zero, or a single repeated hex digit.
#[must_use]
pub fn is_synthetic_digest(digest: &str) -> bool {
    let trimmed = digest.trim();
    if trimmed.is_empty() {
        return true;
    }
    let hex_part = if let Some(h) = trimmed.strip_prefix("sha256:") {
        if h.len() != 64 {
            return true;
        }
        h
    } else if let Some(h) = trimmed.strip_prefix("sha384:") {
        if h.len() != 96 {
            return true;
        }
        h
    } else if trimmed.contains(':') {
        return true;
    } else if trimmed.len() == 64 || trimmed.len() == 96 {
        trimmed
    } else {
        return true;
    };
    if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let low = hex_part.to_ascii_lowercase();
    let Some(&first) = low.as_bytes().first() else {
        return true;
    };
    low.bytes().all(|b| b == first)
}

/// Validates an immutable OCI image/artifact digest reference of the form
/// `<repo>@sha256:<64-lowercase-hex>`, returning `(repo, digest_hex)`.
pub fn validate_immutable_digest_ref(digest_ref: &str) -> Result<(&str, &str), DomainError> {
    let Some((repo, hex_part)) = digest_ref.rsplit_once("@sha256:") else {
        return Err(DomainError::SlsaUnverified(
            "immutable @sha256: digest reference required".to_string(),
        ));
    };
    if repo.is_empty()
        || hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(DomainError::SlsaUnverified(format!(
            "immutable @sha256:<64-hex> digest required, got '{digest_ref}'"
        )));
    }
    Ok((repo, hex_part))
}

/// Validates TLS, KEX, and Signature posture against CKODEX Sovereign CNSA 2.0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoNegotiationSpec {
    pub tls_version: String,
    pub tls_cipher: String,
    pub kex_group: String,
    pub signature_algorithm: String,
    pub is_transitional_x509_or_oidc: bool,
    pub has_valid_derogation: bool,
}

impl CryptoNegotiationSpec {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.tls_version != "TLSv1.3" {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "only TLSv1.3 allowed, got {}",
                self.tls_version
            )));
        }
        if self.tls_cipher != "TLS_AES_256_GCM_SHA384" {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "only TLS_AES_256_GCM_SHA384 allowed, got {}",
                self.tls_cipher
            )));
        }
        if !matches!(self.kex_group.as_str(), "MLKEM1024" | "SecP384r1MLKEM1024") {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "forbidden KEX group {}",
                self.kex_group
            )));
        }
        match self.signature_algorithm.as_str() {
            "ML-DSA-87" => Ok(()),
            "ECDSA-P384-SHA384" | "ES384" | "RSA-PSS-SHA384" | "RSA-PSS-SHA512" | "RS384"
            | "PS384" => {
                if self.is_transitional_x509_or_oidc && self.has_valid_derogation {
                    Ok(())
                } else {
                    Err(DomainError::CryptoPolicyViolation(format!(
                        "transitional {} requires x509/oidc context and valid derogation",
                        self.signature_algorithm
                    )))
                }
            }
            other => Err(DomainError::CryptoPolicyViolation(format!(
                "forbidden signature algorithm {other}"
            ))),
        }
    }
}

/// Pure FIPS 180-4 SHA-384 digest (CNSA 2.0 approved hash primitive).
pub fn sha384(data: &[u8]) -> [u8; 48] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22,
        0x7137449123ef65cd,
        0xb5c0fbcfec4d3b2f,
        0xe9b5dba58189dbbc,
        0x3956c25bf348b538,
        0x59f111f1b605d019,
        0x923f82a4af194f9b,
        0xab1c5ed5da6d8118,
        0xd807aa98a3030242,
        0x12835b0145706fbe,
        0x243185be4ee4b28c,
        0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f,
        0x80deb1fe3b1696b1,
        0x9bdc06a725c71235,
        0xc19bf174cf692694,
        0xe49b69c19ef14ad2,
        0xefbe4786384f25e3,
        0x0fc19dc68b8cd5b5,
        0x240ca1cc77ac9c65,
        0x2de92c6f592b0275,
        0x4a7484aa6ea6e483,
        0x5cb0a9dcbd41fbd4,
        0x76f988da831153b5,
        0x983e5152ee66dfab,
        0xa831c66d2db43210,
        0xb00327c898fb213f,
        0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2,
        0xd5a79147930aa725,
        0x06ca6351e003826f,
        0x142929670a0e6e70,
        0x27b70a8546d22ffc,
        0x2e1b21385c26c926,
        0x4d2c6dfc5ac42aed,
        0x53380d139d95b3df,
        0x650a73548baf63de,
        0x766a0abb3c77b2a8,
        0x81c2c92e47edaee6,
        0x92722c851482353b,
        0xa2bfe8a14cf10364,
        0xa81a664bbc423001,
        0xc24b8b70d0f89791,
        0xc76c51a30654be30,
        0xd192e819d6ef5218,
        0xd69906245565a910,
        0xf40e35855771202a,
        0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8,
        0x1e376c085141ab53,
        0x2748774cdf8eeb99,
        0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63,
        0x4ed8aa4ae3418acb,
        0x5b9cca4f7763e373,
        0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc,
        0x78a5636f43172f60,
        0x84c87814a1f0ab72,
        0x8cc702081a6439ec,
        0x90befffa23631e28,
        0xa4506cebde82bde9,
        0xbef9a3f7b2c67915,
        0xc67178f2e372532b,
        0xca273eceea26619c,
        0xd186b8c721c0c207,
        0xeada7dd6cde0eb1e,
        0xf57d4f7fee6ed178,
        0x06f067aa72176fba,
        0x0a637dc5a2c898a6,
        0x113f9804bef90dae,
        0x1b710b35131c471b,
        0x28db77f523047d84,
        0x32caab7b40c72493,
        0x3c9ebe0a15c9bebc,
        0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6,
        0x597f299cfc657e2a,
        0x5fcb6fab3ad6faec,
        0x6c44198c4a475817,
    ];

    let mut state: [u64; 8] = [
        0xcbbb9d5dc1059ed8,
        0x629a292a367cd507,
        0x9159015a3070dd17,
        0x152fecd8f70e5939,
        0x67332667ffc00b31,
        0x8eb44a8768581511,
        0xdb0c2e0d64f98fa7,
        0x47b5481dbefa4fa4,
    ];

    let bit_len: u128 = (data.len() as u128) * 8;
    let mut padded = Vec::with_capacity((data.len() + 17).div_ceil(128) * 128);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 128) != 112 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<128>().0 {
        let mut w = [0u64; 80];
        for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            w[i] = u64::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 48];
    for (i, word) in state[..6].iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure FIPS 180-4 SHA-384 digest bytes (CNSA 2.0 approved hash primitive).
pub fn sha384_bytes(data: &[u8]) -> [u8; 48] {
    sha384(data)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_to_48_bytes(hex_str: &str) -> Result<[u8; 48], DomainError> {
    if hex_str.len() != 96 {
        return Err(DomainError::InvalidArgument(format!(
            "expected 96 hex chars for SHA-384 digest, got {}",
            hex_str.len()
        )));
    }
    let mut out = [0u8; 48];
    for (idx, chunk) in hex_str.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = match chunk[0] {
            b'0'..=b'9' => chunk[0] - b'0',
            b'a'..=b'f' => chunk[0] - b'a' + 10,
            b'A'..=b'F' => chunk[0] - b'A' + 10,
            _ => {
                return Err(DomainError::InvalidArgument(
                    "invalid hex digit in SHA-384 digest".to_string(),
                ));
            }
        };
        let lo = match chunk[1] {
            b'0'..=b'9' => chunk[1] - b'0',
            b'a'..=b'f' => chunk[1] - b'a' + 10,
            b'A'..=b'F' => chunk[1] - b'A' + 10,
            _ => {
                return Err(DomainError::InvalidArgument(
                    "invalid hex digit in SHA-384 digest".to_string(),
                ));
            }
        };
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

pub fn sha384_hex(data: &[u8]) -> String {
    bytes_to_hex(&sha384(data))
}

/// Trust tier separating shared Dagger CacheVolumes across privilege boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheTrustTier {
    ProtectedRw,
    IsolatedPrRo,
    UntrustedSandbox,
}

impl CacheTrustTier {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ProtectedRw => "protected-rw",
            Self::IsolatedPrRo => "isolated-pr-ro",
            Self::UntrustedSandbox => "untrusted-sandbox",
        }
    }
}

/// Cryptographically partitioned Dagger `CacheVolume` scope binding tenant, trust tier,
/// and policy epoch via SHA-384 to prevent cross-tenant / cross-tier cache poisoning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachePartition {
    pub tenant_id: String,
    pub trust_tier: CacheTrustTier,
    pub policy_epoch: String,
}

impl CachePartition {
    pub fn new(
        tenant_id: impl Into<String>,
        trust_tier: CacheTrustTier,
        policy_epoch: impl Into<String>,
    ) -> Result<Self, DomainError> {
        let tenant = tenant_id.into().trim().to_string();
        let epoch = policy_epoch.into().trim().to_string();
        if tenant.is_empty() || epoch.is_empty() {
            return Err(DomainError::InvalidArgument(
                "CachePartition tenant_id and policy_epoch must be non-empty".to_string(),
            ));
        }
        Ok(Self {
            tenant_id: tenant,
            trust_tier,
            policy_epoch: epoch,
        })
    }

    /// Derives a deterministic SHA-384 scoped volume key:
    /// `ckx-<12-hex-tenant>-<tier>-<lowercase-component>-<12-hex-epoch>`.
    pub fn scoped_volume_key(&self, component: &str) -> Result<String, DomainError> {
        let comp = component.trim();
        if comp.is_empty()
            || !comp
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(DomainError::InvalidArgument(format!(
                "unsafe cache component '{component}': must match [A-Za-z0-9_-]+"
            )));
        }
        let tenant_hex = sha384_hex(self.tenant_id.as_bytes());
        let epoch_hex = sha384_hex(self.policy_epoch.as_bytes());
        Ok(format!(
            "ckx-{}-{}-{}-{}",
            &tenant_hex[..12],
            self.trust_tier.as_str(),
            comp.to_ascii_lowercase(),
            &epoch_hex[..12],
        ))
    }
}

/// Persisted build/execution cache entry subject to semantic reuse authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedStateEntry {
    pub key: String,
    pub capsule_sha384: String,
    pub input_commitments_sha384: String,
    pub runtime_sha384: String,
    pub policy_epoch: String,
    pub trust_epoch: String,
    pub trust_tier: CacheTrustTier,
    pub state_vector: StateVector,
    pub created_at_unix_s: u64,
    pub expires_at_unix_s: u64,
    pub invalidated: bool,
    pub invalidation_reason: Option<String>,
}

/// Execution-time request asserting target digests, epochs, and trust tier before reusing cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateReuseRequest {
    pub target_capsule_sha384: String,
    pub input_commitments_sha384: String,
    pub runtime_sha384: String,
    pub current_policy_epoch: String,
    pub current_trust_epoch: String,
    pub target_tier: CacheTrustTier,
    pub now_unix_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateReuseDecision {
    pub allow_reuse: bool,
    pub denial_reasons: Vec<String>,
    pub resulting_state: StateVector,
}

/// Enforces `CacheHit != ReuseAuthorized`: reuse succeeds only when epochs, digests,
/// conformance state, lifetime, and trust tier all match without invalidation.
#[must_use]
pub fn evaluate_state_reuse(
    entry: &CachedStateEntry,
    req: &StateReuseRequest,
) -> StateReuseDecision {
    let mut denials = Vec::new();
    if entry.invalidated {
        let reason = entry
            .invalidation_reason
            .as_deref()
            .unwrap_or("explicitly invalidated");
        denials.push(format!("cache entry invalidated: {reason}"));
    }
    if entry.expires_at_unix_s <= entry.created_at_unix_s {
        denials.push("cache entry has invalid expiry window".to_string());
    }
    if req.now_unix_s >= entry.expires_at_unix_s {
        denials.push("cache entry TTL expired".to_string());
    }
    if !entry.state_vector.is_conformant() {
        denials.push("cached state vector is non-conformant".to_string());
    }
    if entry.capsule_sha384 != req.target_capsule_sha384 {
        denials.push("capsule SHA-384 mismatch".to_string());
    }
    if entry.input_commitments_sha384 != req.input_commitments_sha384 {
        denials.push("input commitments SHA-384 mismatch".to_string());
    }
    if entry.runtime_sha384 != req.runtime_sha384 {
        denials.push("runtime projection SHA-384 mismatch".to_string());
    }
    if entry.policy_epoch != req.current_policy_epoch {
        denials.push(format!(
            "stale policy epoch '{}' != '{}'",
            entry.policy_epoch, req.current_policy_epoch
        ));
    }
    if entry.trust_epoch != req.current_trust_epoch {
        denials.push(format!(
            "stale trust epoch '{}' != '{}'",
            entry.trust_epoch, req.current_trust_epoch
        ));
    }
    if entry.trust_tier != req.target_tier {
        denials.push(format!(
            "trust tier mismatch: cached '{}' cannot be reused in '{}'",
            entry.trust_tier.as_str(),
            req.target_tier.as_str()
        ));
    }

    if denials.is_empty() {
        StateReuseDecision {
            allow_reuse: true,
            denial_reasons: Vec::new(),
            resulting_state: entry.state_vector.clone(),
        }
    } else {
        let mut s = entry.state_vector.clone();
        s.valence = Valence::Negative;
        s.coherence = Coherence::Decoherent;
        StateReuseDecision {
            allow_reuse: false,
            denial_reasons: denials,
            resulting_state: s,
        }
    }
}

/// Access mode for the Two-Tier Sovereign CAS mesh (`protected-rw` vs `isolated-pr-ro`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasAccessMode {
    ReadOnly,
    ReadWrite,
}

impl CasAccessMode {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::ReadWrite => "read-write",
        }
    }
}

/// Authorization request for reading or writing a CAS/OCI 1.1 object across trust tiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasAccessRequest {
    pub caller_spiffe_id: String,
    pub caller_tier: CacheTrustTier,
    pub mode: CasAccessMode,
    pub object_key: String,
    pub target_capsule_sha384: String,
    pub input_commitments_sha384: String,
    pub runtime_sha384: String,
    pub current_policy_epoch: String,
    pub current_trust_epoch: String,
    pub now_unix_s: u64,
}

/// Deterministic decision returned by `evaluate_cas_access`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasAccessDecision {
    pub allowed: bool,
    pub poisoning_attempt: bool,
    pub denial_reasons: Vec<String>,
    pub resulting_state: StateVector,
}

fn is_protected_cas_spiffe(spiffe_id: &str) -> bool {
    spiffe_id == "spiffe://ckodex.internal/engines/protected-rw"
        || spiffe_id.starts_with("spiffe://ckodex.internal/ci/protected/")
}

fn quarantine_cas_decision(
    caller_spiffe_id: &str,
    object_key: &str,
    reason: String,
    epoch: u64,
) -> CasAccessDecision {
    CasAccessDecision {
        allowed: false,
        poisoning_attempt: true,
        denial_reasons: vec![reason.clone()],
        resulting_state: StateVector {
            presence: Presence::Present,
            valence: Valence::Negative,
            coherence: Coherence::Decoherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: LifecycleState::Quarantined,
            epoch,
            anti_relations: vec![AntiRelation {
                kind: AntiRelationKind::Attacks,
                subject_id: caller_spiffe_id.to_string(),
                target_id: object_key.to_string(),
                reason,
            }],
        },
    }
}

/// Evaluates Two-Tier Sovereign CAS access:
/// - `ReadWrite`: ONLY `protected-rw` engines/pipelines may write; any other caller triggers
///   mandatory `CAS_POISONING_ATTEMPT` quarantine.
/// - `ReadOnly`: `protected-rw` entries MAY be read by `protected-rw` AND downward by
///   `isolated-pr-ro` (warm read-only hits) when digests, policy/trust epochs, TTL, and
///   conformance state all verify. Upward reads from lower-tier entries by `protected-rw`
///   trigger mandatory `CAS_POISONING_ATTEMPT` quarantine.
#[must_use]
pub fn evaluate_cas_access(
    entry: Option<&CachedStateEntry>,
    req: &CasAccessRequest,
) -> CasAccessDecision {
    if !req
        .caller_spiffe_id
        .starts_with("spiffe://ckodex.internal/")
        || req.object_key.trim().is_empty()
    {
        return CasAccessDecision {
            allowed: false,
            poisoning_attempt: false,
            denial_reasons: vec![
                "caller SPIFFE ID must be under spiffe://ckodex.internal/ and object_key non-empty"
                    .to_string(),
            ],
            resulting_state: StateVector {
                presence: Presence::Unknown,
                valence: Valence::Negative,
                coherence: Coherence::Decoherent,
                evidence_status: EvidenceStatus::Unverified,
                lifecycle: LifecycleState::Draft,
                epoch: req.now_unix_s,
                anti_relations: Vec::new(),
            },
        };
    }

    if req.caller_tier == CacheTrustTier::ProtectedRw
        && !is_protected_cas_spiffe(&req.caller_spiffe_id)
    {
        return quarantine_cas_decision(
            &req.caller_spiffe_id,
            &req.object_key,
            "CAS_POISONING_ATTEMPT: non-protected SPIFFE claimed protected-rw tier".to_string(),
            req.now_unix_s,
        );
    }

    match req.mode {
        CasAccessMode::ReadWrite => {
            if req.caller_tier != CacheTrustTier::ProtectedRw {
                return quarantine_cas_decision(
                    &req.caller_spiffe_id,
                    &req.object_key,
                    "CAS_POISONING_ATTEMPT: read-only or untrusted caller attempted CAS write"
                        .to_string(),
                    req.now_unix_s,
                );
            }
            CasAccessDecision {
                allowed: true,
                poisoning_attempt: false,
                denial_reasons: Vec::new(),
                resulting_state: StateVector {
                    presence: Presence::Present,
                    valence: Valence::Positive,
                    coherence: Coherence::Coherent,
                    evidence_status: EvidenceStatus::Verified,
                    lifecycle: LifecycleState::VerifiedHermetic,
                    epoch: req.now_unix_s,
                    anti_relations: Vec::new(),
                },
            }
        }
        CasAccessMode::ReadOnly => {
            let Some(e) = entry else {
                if req.object_key == "/v2/" {
                    return CasAccessDecision {
                        allowed: true,
                        poisoning_attempt: false,
                        denial_reasons: Vec::new(),
                        resulting_state: StateVector {
                            presence: Presence::Present,
                            valence: Valence::Positive,
                            coherence: Coherence::Coherent,
                            evidence_status: EvidenceStatus::Verified,
                            lifecycle: LifecycleState::VerifiedHermetic,
                            epoch: req.now_unix_s,
                            anti_relations: Vec::new(),
                        },
                    };
                }
                return CasAccessDecision {
                    allowed: false,
                    poisoning_attempt: false,
                    denial_reasons: vec!["CAS entry metadata missing; fail-closed".to_string()],
                    resulting_state: StateVector {
                        presence: Presence::Empty,
                        valence: Valence::Negative,
                        coherence: Coherence::Decoherent,
                        evidence_status: EvidenceStatus::Unverified,
                        lifecycle: LifecycleState::Draft,
                        epoch: req.now_unix_s,
                        anti_relations: Vec::new(),
                    },
                };
            };

            if req.caller_tier == CacheTrustTier::ProtectedRw
                && e.trust_tier != CacheTrustTier::ProtectedRw
            {
                return quarantine_cas_decision(
                    &req.caller_spiffe_id,
                    &req.object_key,
                    "CAS_POISONING_ATTEMPT: protected-rw cannot read lower-tier CAS entry"
                        .to_string(),
                    req.now_unix_s,
                );
            }

            let tier_allowed = matches!(
                (e.trust_tier, req.caller_tier),
                (CacheTrustTier::ProtectedRw, CacheTrustTier::ProtectedRw)
                    | (CacheTrustTier::ProtectedRw, CacheTrustTier::IsolatedPrRo)
                    | (CacheTrustTier::IsolatedPrRo, CacheTrustTier::IsolatedPrRo)
            );

            let mut denials = Vec::new();
            if !tier_allowed {
                denials.push(format!(
                    "CAS read tier denied: entry '{}' cannot be read by '{}'",
                    e.trust_tier.as_str(),
                    req.caller_tier.as_str()
                ));
            }
            if e.invalidated {
                let reason = e
                    .invalidation_reason
                    .as_deref()
                    .unwrap_or("explicitly invalidated");
                denials.push(format!("cache entry invalidated: {reason}"));
            }
            if e.expires_at_unix_s <= e.created_at_unix_s {
                denials.push("cache entry has invalid expiry window".to_string());
            }
            if req.now_unix_s >= e.expires_at_unix_s {
                denials.push("cache entry TTL expired".to_string());
            }
            if !e.state_vector.is_conformant() {
                denials.push("cached state vector is non-conformant".to_string());
            }
            if e.capsule_sha384 != req.target_capsule_sha384 {
                denials.push("capsule SHA-384 mismatch".to_string());
            }
            if e.input_commitments_sha384 != req.input_commitments_sha384 {
                denials.push("input commitments SHA-384 mismatch".to_string());
            }
            if e.runtime_sha384 != req.runtime_sha384 {
                denials.push("runtime projection SHA-384 mismatch".to_string());
            }
            if e.policy_epoch != req.current_policy_epoch {
                denials.push(format!(
                    "stale policy epoch '{}' != '{}'",
                    e.policy_epoch, req.current_policy_epoch
                ));
            }
            if e.trust_epoch != req.current_trust_epoch {
                denials.push(format!(
                    "stale trust epoch '{}' != '{}'",
                    e.trust_epoch, req.current_trust_epoch
                ));
            }

            if denials.is_empty() {
                CasAccessDecision {
                    allowed: true,
                    poisoning_attempt: false,
                    denial_reasons: Vec::new(),
                    resulting_state: StateVector {
                        presence: Presence::Present,
                        valence: Valence::Positive,
                        coherence: Coherence::Coherent,
                        evidence_status: EvidenceStatus::Verified,
                        lifecycle: LifecycleState::VerifiedHermetic,
                        epoch: req.now_unix_s,
                        anti_relations: Vec::new(),
                    },
                }
            } else {
                CasAccessDecision {
                    allowed: false,
                    poisoning_attempt: false,
                    denial_reasons: denials,
                    resulting_state: StateVector {
                        presence: Presence::Present,
                        valence: Valence::Negative,
                        coherence: Coherence::Decoherent,
                        evidence_status: EvidenceStatus::Verified,
                        lifecycle: LifecycleState::Draft,
                        epoch: req.now_unix_s,
                        anti_relations: Vec::new(),
                    },
                }
            }
        }
    }
}

/// RFC 9162 domain-separated leaf hash (`SHA-384(0x00 || data)`).
#[must_use]
pub fn merkle_leaf_hash(data: &[u8]) -> [u8; 48] {
    let mut buf = Vec::with_capacity(1 + data.len());
    buf.push(0x00);
    buf.extend_from_slice(data);
    sha384(&buf)
}

/// RFC 9162 domain-separated interior node hash (`SHA-384(0x01 || left || right)`).
#[must_use]
pub fn merkle_node_hash(left: &[u8; 48], right: &[u8; 48]) -> [u8; 48] {
    let mut buf = [0u8; 1 + 48 + 48];
    buf[0] = 0x01;
    buf[1..49].copy_from_slice(left);
    buf[49..97].copy_from_slice(right);
    sha384(&buf)
}

fn rfc9162_split(n: usize) -> usize {
    debug_assert!(n > 1);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

fn rfc9162_mth(leaves: &[[u8; 48]]) -> [u8; 48] {
    match leaves.len() {
        0 => sha384(b""),
        1 => leaves[0],
        n => {
            let k = rfc9162_split(n);
            let left = rfc9162_mth(&leaves[..k]);
            let right = rfc9162_mth(&leaves[k..]);
            merkle_node_hash(&left, &right)
        }
    }
}

fn rfc9162_path(m: usize, leaves: &[[u8; 48]], out: &mut Vec<[u8; 48]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = rfc9162_split(n);
    if m < k {
        rfc9162_path(m, &leaves[..k], out);
        out.push(rfc9162_mth(&leaves[k..]));
    } else {
        rfc9162_path(m - k, &leaves[k..], out);
        out.push(rfc9162_mth(&leaves[..k]));
    }
}

fn rfc9162_verify_reconstruct(
    leaf_hash: [u8; 48],
    index: usize,
    tree_size: usize,
    path: &[[u8; 48]],
) -> Option<[u8; 48]> {
    if tree_size == 1 {
        return if index == 0 && path.is_empty() {
            Some(leaf_hash)
        } else {
            None
        };
    }
    let (&sibling, rest) = path.split_last()?;
    let k = rfc9162_split(tree_size);
    if index < k {
        let left = rfc9162_verify_reconstruct(leaf_hash, index, k, rest)?;
        Some(merkle_node_hash(&left, &sibling))
    } else {
        let right = rfc9162_verify_reconstruct(leaf_hash, index - k, tree_size - k, rest)?;
        Some(merkle_node_hash(&sibling, &right))
    }
}

/// Logarithmic RFC 9162 Merkle inclusion proof over SHA-384.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleInclusionProof {
    pub leaf_index: usize,
    pub tree_size: usize,
    pub leaf_hash_hex: String,
    pub audit_path_hex: Vec<String>,
    pub root_hex: String,
}

/// Default upper bound on retained in-memory leaves per Merkle epoch.
pub const DEFAULT_MAX_MERKLE_LEAVES: usize = 65_536;

/// Append-only RFC 9162 Merkle Flight Recorder using FIPS 180-4 SHA-384.
///
/// Bounded in memory by `max_leaves`: when full, automatically rolls into a
/// new epoch whose leaf `0` commits to `epoch-checkpoint|<epoch>|<total>|<prev_root>`,
/// preserving unbroken cryptographic lineage with O(1) memory footprint.
#[derive(Debug, Clone)]
pub struct MerkleFlightRecorder {
    leaf_hashes: Vec<[u8; 48]>,
    max_leaves: usize,
    epoch: u64,
    total_appended: u64,
    prev_epoch_root_hex: Option<String>,
}

impl Default for MerkleFlightRecorder {
    fn default() -> Self {
        Self::with_max_leaves(DEFAULT_MAX_MERKLE_LEAVES)
    }
}

impl MerkleFlightRecorder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_max_leaves(max_leaves: usize) -> Self {
        Self {
            leaf_hashes: Vec::new(),
            max_leaves: max_leaves.max(2),
            epoch: 0,
            total_appended: 0,
            prev_epoch_root_hex: None,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.leaf_hashes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leaf_hashes.is_empty()
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub fn total_appended(&self) -> u64 {
        self.total_appended
    }

    #[must_use]
    pub fn prev_epoch_root_hex(&self) -> Option<&str> {
        self.prev_epoch_root_hex.as_deref()
    }

    /// Appends a raw leaf payload and returns `(leaf_index, new_root_hex)`.
    pub fn append(&mut self, leaf: &[u8]) -> (usize, String) {
        if self.leaf_hashes.len() >= self.max_leaves {
            let prev_root = self.root_hex();
            self.epoch = self.epoch.saturating_add(1);
            let checkpoint = format!(
                "epoch-checkpoint|{}|{}|{}",
                self.epoch, self.total_appended, prev_root
            );
            self.prev_epoch_root_hex = Some(prev_root);
            self.leaf_hashes.clear();
            self.leaf_hashes
                .push(merkle_leaf_hash(checkpoint.as_bytes()));
        }
        let idx = self.leaf_hashes.len();
        self.leaf_hashes.push(merkle_leaf_hash(leaf));
        self.total_appended = self.total_appended.saturating_add(1);
        (idx, self.root_hex())
    }

    #[must_use]
    pub fn root_hex(&self) -> String {
        bytes_to_hex(&rfc9162_mth(&self.leaf_hashes))
    }

    pub fn inclusion_proof(&self, index: usize) -> Result<MerkleInclusionProof, DomainError> {
        if index >= self.leaf_hashes.len() {
            return Err(DomainError::InvalidArgument(format!(
                "leaf index {index} out of bounds (tree size {})",
                self.leaf_hashes.len()
            )));
        }
        let mut path = Vec::new();
        rfc9162_path(index, &self.leaf_hashes, &mut path);
        Ok(MerkleInclusionProof {
            leaf_index: index,
            tree_size: self.leaf_hashes.len(),
            leaf_hash_hex: bytes_to_hex(&self.leaf_hashes[index]),
            audit_path_hex: path.iter().map(|h| bytes_to_hex(h)).collect(),
            root_hex: self.root_hex(),
        })
    }
}

/// Verifies an RFC 9162 SHA-384 inclusion proof for raw `leaf_bytes`.
pub fn verify_merkle_inclusion_proof(
    leaf_bytes: &[u8],
    proof: &MerkleInclusionProof,
) -> Result<(), DomainError> {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return Err(DomainError::SlsaUnverified(
            "invalid Merkle proof index/tree_size".to_string(),
        ));
    }
    let expected_leaf = merkle_leaf_hash(leaf_bytes);
    let expected_leaf_hex = bytes_to_hex(&expected_leaf);
    if expected_leaf_hex != proof.leaf_hash_hex {
        return Err(DomainError::SlsaUnverified(
            "Merkle leaf digest mismatch".to_string(),
        ));
    }
    let mut path = Vec::with_capacity(proof.audit_path_hex.len());
    for h in &proof.audit_path_hex {
        path.push(hex_to_48_bytes(h)?);
    }
    let expected_root = hex_to_48_bytes(&proof.root_hex)?;
    let reconstructed =
        rfc9162_verify_reconstruct(expected_leaf, proof.leaf_index, proof.tree_size, &path)
            .ok_or_else(|| {
                DomainError::SlsaUnverified("malformed RFC 9162 Merkle audit path".to_string())
            })?;
    if reconstructed != expected_root {
        return Err(DomainError::SlsaUnverified(
            "RFC 9162 Merkle root mismatch".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct QueryNode {
    field: String,
    args: Vec<(String, String)>,
}

/// Deterministic GraphQL query builder matching `dagger_query_builder_*` C ABI.
#[derive(Debug, Clone, Default)]
pub struct QueryBuilder {
    nodes: Vec<QueryNode>,
}

impl QueryBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn select(&mut self, field_name: &str) -> Result<(), DomainError> {
        if field_name.is_empty()
            || !field_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(DomainError::InvalidArgument(format!(
                "invalid GraphQL field name: {field_name}"
            )));
        }
        self.nodes.push(QueryNode {
            field: field_name.to_string(),
            args: Vec::new(),
        });
        Ok(())
    }

    pub fn arg_str(&mut self, arg_name: &str, arg_value: &str) -> Result<(), DomainError> {
        let last = self.nodes.last_mut().ok_or_else(|| {
            DomainError::InvalidArgument("cannot add argument before selecting a field".to_string())
        })?;
        if arg_name.is_empty()
            || !arg_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(DomainError::InvalidArgument(format!(
                "invalid GraphQL argument name: {arg_name}"
            )));
        }
        if arg_value
            .bytes()
            .any(|b| b == b'\0' || (b < 0x20 && b != b'\t'))
        {
            return Err(DomainError::InvalidArgument(
                "GraphQL argument contains forbidden control character".to_string(),
            ));
        }
        last.args
            .push((arg_name.to_string(), arg_value.to_string()));
        Ok(())
    }

    pub fn build(&self) -> Result<String, DomainError> {
        if self.nodes.is_empty() {
            return Err(DomainError::InvalidArgument(
                "query builder has no selected fields".to_string(),
            ));
        }
        let mut out = String::from("{");
        for (idx, node) in self.nodes.iter().enumerate() {
            if idx > 0 {
                out.push('{');
            }
            out.push_str(&node.field);
            if !node.args.is_empty() {
                out.push('(');
                for (aidx, (k, v)) in node.args.iter().enumerate() {
                    if aidx > 0 {
                        out.push(',');
                    }
                    out.push_str(k);
                    out.push_str(":\"");
                    for ch in v.chars() {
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
                }
                out.push(')');
            }
        }
        for _ in 0..self.nodes.len() {
            out.push('}');
        }
        Ok(out)
    }
}

/// Validates RFC 8615 JWKS payloads strictly against CNSA 2.0 (zero 256-bit ECC).
/// Returns the count of valid `kid` entries observed.
pub fn validate_jwks_json(raw: &str) -> Result<usize, DomainError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') || !trimmed.contains("\"keys\"") {
        return Err(DomainError::OidcForbidden(
            "JWKS payload missing keys array".to_string(),
        ));
    }
    for forbidden in [
        "\"ES256\"",
        "\"P-256\"",
        "\"secp256r1\"",
        "\"prime256v1\"",
        "\"Ed25519\"",
        "\"EdDSA\"",
        "\"X25519\"",
    ] {
        if raw.contains(forbidden) {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "JWKS contains forbidden 256-bit ECC key/alg {forbidden}"
            )));
        }
    }
    let has_allowed = raw.contains("\"ES384\"")
        || raw.contains("\"P-384\"")
        || raw.contains("\"RS384\"")
        || raw.contains("\"PS384\"");
    if !has_allowed {
        return Err(DomainError::OidcForbidden(
            "JWKS has no CNSA 2.0 transitional P-384 / RSA-384+ signing key".to_string(),
        ));
    }
    let kid_count = raw.matches("\"kid\"").count();
    if kid_count == 0 {
        return Err(DomainError::OidcForbidden(
            "JWKS key entries must declare kid".to_string(),
        ));
    }
    Ok(kid_count)
}

/// Validates offline Private Sigstore `trusted_root.json` payload.
pub fn validate_trusted_root_json(raw: &str) -> Result<(), DomainError> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if !compact.contains("\"offlineOnly\":true") || !compact.contains("\"tufRequired\":false") {
        return Err(DomainError::SlsaUnverified(
            "trusted_root.json must enforce offlineOnly=true and tufRequired=false".to_string(),
        ));
    }
    for forbidden in ["P256", "P-256", "ED25519", "Ed25519", "ES256"] {
        if raw.contains(forbidden) {
            return Err(DomainError::CryptoPolicyViolation(format!(
                "trusted_root.json contains forbidden 256-bit ECC {forbidden}"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FipsPostAttestation {
    pub module_name: String,
    pub cmvp_certificate: String,
    pub fips_version: u32,
    pub post_verified: bool,
}

pub trait CryptoFipsPort {
    fn verify_fips_post(&self) -> Result<FipsPostAttestation, DomainError>;
    fn validate_transport_spec(&self, spec: &CryptoNegotiationSpec) -> Result<(), DomainError>;
}

pub trait WorkloadIdentityPort {
    fn current_spiffe_id(&self) -> Result<String, DomainError>;
    fn validate_oidc_issuer(
        &self,
        issuer: &str,
        allow_private_net: bool,
    ) -> Result<(), DomainError>;
}

pub trait ArtifactTrustPort {
    fn verify_offline_slsa_l3(
        &self,
        digest_ref: &str,
        bundle_bytes: &[u8],
        trusted_root_json: &[u8],
    ) -> Result<(), DomainError>;
}

/// Returns numeric trust rank for pool attenuation (`Untrusted < IsolatedPrRo < ProtectedRw`).
#[must_use]
pub fn pool_trust_rank(tier: CacheTrustTier) -> u8 {
    match tier {
        CacheTrustTier::UntrustedSandbox => 0,
        CacheTrustTier::IsolatedPrRo => 1,
        CacheTrustTier::ProtectedRw => 2,
    }
}

/// Time-bounded, attenuated capability lease for executing Dagger modules or workflows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityLease {
    pub lease_id: String,
    pub issuer_spiffe_id: String,
    pub subject_spiffe_id: String,
    pub allowed_pool: CacheTrustTier,
    pub allowed_secret_schemes: Vec<String>,
    pub allow_network: bool,
    pub allowed_mounts: Vec<String>,
    pub issued_at_unix_s: u64,
    pub expires_at_unix_s: u64,
    pub parent_lease_sha384: Option<String>,
}

impl CapabilityLease {
    /// Deterministic SHA-384 commitment over canonical sorted lease fields.
    #[must_use]
    pub fn canonical_digest_sha384(&self) -> String {
        let mut schemes = self.allowed_secret_schemes.clone();
        schemes.sort();
        schemes.dedup();
        let mut mounts = self.allowed_mounts.clone();
        mounts.sort();
        mounts.dedup();
        let payload = format!(
            "lease|id={}|issuer={}|subject={}|pool={}|schemes={}|net={}|mounts={}|iat={}|exp={}|parent={}",
            self.lease_id,
            self.issuer_spiffe_id,
            self.subject_spiffe_id,
            self.allowed_pool.as_str(),
            schemes.join(","),
            self.allow_network,
            mounts.join(","),
            self.issued_at_unix_s,
            self.expires_at_unix_s,
            self.parent_lease_sha384.as_deref().unwrap_or("ROOT")
        );
        sha384_hex(payload.as_bytes())
    }
}

/// Declared capability requirements for an immutable signed Dagger module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleCapabilityManifest {
    pub module_ref: String,
    pub module_name: String,
    pub version: String,
    pub required_pool: CacheTrustTier,
    pub required_secret_schemes: Vec<String>,
    pub requires_network: bool,
    pub required_mounts: Vec<String>,
    pub sbom_formats: Vec<String>,
}

fn is_clean_absolute_mount(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && !path.contains('\0')
        && !path.split('/').any(|seg| seg == "..")
}

fn mount_allowed_by(required: &str, allowed_list: &[String]) -> bool {
    allowed_list.iter().any(|allowed| {
        required == allowed || (allowed.ends_with('/') && required.starts_with(allowed.as_str()))
    })
}

/// Validates structural, SPIFFE, TTL, scheme, and mount hygiene for a [`CapabilityLease`].
pub fn validate_capability_lease(
    lease: &CapabilityLease,
    now_unix_s: u64,
) -> Result<(), DomainError> {
    if lease.lease_id.trim().is_empty() {
        return Err(DomainError::InvalidArgument(
            "capability lease_id must not be empty".to_string(),
        ));
    }
    if !lease
        .issuer_spiffe_id
        .starts_with("spiffe://ckodex.internal/")
    {
        return Err(DomainError::OidcForbidden(
            "capability lease issuer_spiffe_id must belong to spiffe://ckodex.internal/"
                .to_string(),
        ));
    }
    if !lease
        .subject_spiffe_id
        .starts_with("spiffe://ckodex.internal/")
    {
        return Err(DomainError::OidcForbidden(
            "capability lease subject_spiffe_id must belong to spiffe://ckodex.internal/"
                .to_string(),
        ));
    }
    if lease.expires_at_unix_s <= lease.issued_at_unix_s {
        return Err(DomainError::InvalidArgument(
            "capability lease expires_at_unix_s must exceed issued_at_unix_s".to_string(),
        ));
    }
    if now_unix_s >= lease.expires_at_unix_s {
        return Err(DomainError::OidcForbidden(
            "capability lease is expired".to_string(),
        ));
    }
    if lease.allowed_pool == CacheTrustTier::ProtectedRw
        && lease
            .subject_spiffe_id
            .starts_with("spiffe://ckodex.internal/ci/pr/")
    {
        return Err(DomainError::OidcForbidden(
            "PR SPIFFE identity cannot hold protected-rw capability lease".to_string(),
        ));
    }
    for scheme in &lease.allowed_secret_schemes {
        if !ALLOWED_SECRET_SCHEMES.contains(&scheme.as_str()) {
            return Err(DomainError::InvalidSecretUri(format!(
                "unsupported secret scheme '{scheme}' in capability lease"
            )));
        }
    }
    for mount in &lease.allowed_mounts {
        if !is_clean_absolute_mount(mount) {
            return Err(DomainError::InvalidArgument(format!(
                "invalid mount path '{mount}' in capability lease"
            )));
        }
    }
    Ok(())
}

/// Derives an attenuated child [`CapabilityLease`] strictly bounded by `parent`.
pub fn attenuate_capability_lease(
    parent: &CapabilityLease,
    requested: &CapabilityLease,
    now_unix_s: u64,
) -> Result<CapabilityLease, DomainError> {
    validate_capability_lease(parent, now_unix_s)?;
    validate_capability_lease(requested, now_unix_s)?;

    if requested.expires_at_unix_s > parent.expires_at_unix_s {
        return Err(DomainError::OidcForbidden(
            "child capability lease cannot extend parent expiry".to_string(),
        ));
    }
    if pool_trust_rank(requested.allowed_pool) > pool_trust_rank(parent.allowed_pool) {
        return Err(DomainError::OidcForbidden(
            "child capability lease cannot escalate pool trust tier".to_string(),
        ));
    }
    for scheme in &requested.allowed_secret_schemes {
        if !parent.allowed_secret_schemes.iter().any(|p| p == scheme) {
            return Err(DomainError::OidcForbidden(format!(
                "child capability lease cannot add secret scheme '{scheme}'"
            )));
        }
    }
    if requested.allow_network && !parent.allow_network {
        return Err(DomainError::OidcForbidden(
            "child capability lease cannot escalate allow_network".to_string(),
        ));
    }
    for mount in &requested.allowed_mounts {
        if !mount_allowed_by(mount, &parent.allowed_mounts) {
            return Err(DomainError::OidcForbidden(format!(
                "child capability lease cannot add mount '{mount}'"
            )));
        }
    }

    let mut out = requested.clone();
    out.parent_lease_sha384 = Some(parent.canonical_digest_sha384());
    Ok(out)
}

/// Authorizes a signed Dagger module manifest against a validated [`CapabilityLease`].
pub fn authorize_module_capabilities(
    manifest: &ModuleCapabilityManifest,
    lease: &CapabilityLease,
    now_unix_s: u64,
) -> Result<(), DomainError> {
    validate_capability_lease(lease, now_unix_s)?;
    validate_immutable_digest_ref(&manifest.module_ref)?;
    if !manifest.sbom_formats.iter().any(|f| f == "cyclonedx-1.7") {
        return Err(DomainError::SlsaUnverified(
            "module manifest missing mandatory cyclonedx-1.7 SBOM".to_string(),
        ));
    }
    if pool_trust_rank(manifest.required_pool) > pool_trust_rank(lease.allowed_pool) {
        return Err(DomainError::OidcForbidden(
            "module requires higher pool trust tier than granted by lease".to_string(),
        ));
    }
    for scheme in &manifest.required_secret_schemes {
        if !ALLOWED_SECRET_SCHEMES.contains(&scheme.as_str()) {
            return Err(DomainError::InvalidSecretUri(format!(
                "module declares unsupported secret scheme '{scheme}'"
            )));
        }
        if !lease.allowed_secret_schemes.iter().any(|a| a == scheme) {
            return Err(DomainError::OidcForbidden(format!(
                "module requires secret scheme '{scheme}' not granted by lease"
            )));
        }
    }
    if manifest.requires_network && !lease.allow_network {
        return Err(DomainError::OidcForbidden(
            "module requires network access not granted by lease".to_string(),
        ));
    }
    for mount in &manifest.required_mounts {
        if !is_clean_absolute_mount(mount) {
            return Err(DomainError::InvalidArgument(format!(
                "module declares invalid mount path '{mount}'"
            )));
        }
        if !mount_allowed_by(mount, &lease.allowed_mounts) {
            return Err(DomainError::OidcForbidden(format!(
                "module requires mount '{mount}' not granted by lease"
            )));
        }
    }
    Ok(())
}

/// Resource and temporal bounds for a governed AI agent sandbox session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentBudget {
    pub max_steps: u32,
    pub max_wall_secs: u64,
    pub max_checkpoints: usize,
    pub max_branches: usize,
    pub max_output_bytes: usize,
    pub max_cpu_millicores: u32,
    pub max_memory_mib: u32,
}

impl Default for AgentBudget {
    fn default() -> Self {
        Self {
            max_steps: 64,
            max_wall_secs: 1800,
            max_checkpoints: 128,
            max_branches: 16,
            max_output_bytes: 1_048_576,
            max_cpu_millicores: 2000,
            max_memory_mib: 2048,
        }
    }
}

impl AgentBudget {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(1..=10_000).contains(&self.max_steps) {
            return Err(DomainError::InvalidArgument(
                "AgentBudget max_steps must be in 1..=10000".to_string(),
            ));
        }
        if !(1..=86_400).contains(&self.max_wall_secs) {
            return Err(DomainError::InvalidArgument(
                "AgentBudget max_wall_secs must be in 1..=86400".to_string(),
            ));
        }
        if !(1..=4_096).contains(&self.max_checkpoints) {
            return Err(DomainError::InvalidArgument(
                "AgentBudget max_checkpoints must be in 1..=4096".to_string(),
            ));
        }
        if !(1..=256).contains(&self.max_branches) {
            return Err(DomainError::InvalidArgument(
                "AgentBudget max_branches must be in 1..=256".to_string(),
            ));
        }
        if !(1..=67_108_864).contains(&self.max_output_bytes) {
            return Err(DomainError::InvalidArgument(
                "AgentBudget max_output_bytes must be in 1..=67108864".to_string(),
            ));
        }
        if !(100..=32_000).contains(&self.max_cpu_millicores) {
            return Err(DomainError::InvalidArgument(
                "AgentBudget max_cpu_millicores must be in 100..=32000".to_string(),
            ));
        }
        if !(64..=65_536).contains(&self.max_memory_mib) {
            return Err(DomainError::InvalidArgument(
                "AgentBudget max_memory_mib must be in 64..=65536".to_string(),
            ));
        }
        Ok(())
    }
}

/// Fail-closed policy governing an AI agent sandbox session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSandboxPolicy {
    pub allowed_base_images: Vec<String>,
    pub allow_network: bool,
    pub forbid_dagger_in_dagger: bool,
    pub forbid_insecure_root_capabilities: bool,
    pub allowed_command_prefixes: Vec<String>,
    pub denied_command_patterns: Vec<String>,
    pub writable_workspace_prefix: String,
    pub budget: AgentBudget,
}

impl AgentSandboxPolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.allowed_base_images.is_empty() {
            return Err(DomainError::InvalidArgument(
                "AgentSandboxPolicy allowed_base_images must be non-empty".to_string(),
            ));
        }
        for img in &self.allowed_base_images {
            validate_immutable_digest_ref(img)?;
        }
        if !self.forbid_dagger_in_dagger {
            return Err(DomainError::InvalidArgument(
                "AgentSandboxPolicy must set forbid_dagger_in_dagger=true".to_string(),
            ));
        }
        if !self.forbid_insecure_root_capabilities {
            return Err(DomainError::InvalidArgument(
                "AgentSandboxPolicy must set forbid_insecure_root_capabilities=true".to_string(),
            ));
        }
        if self.allowed_command_prefixes.is_empty()
            || self
                .allowed_command_prefixes
                .iter()
                .any(|p| p.trim().is_empty())
        {
            return Err(DomainError::InvalidArgument(
                "AgentSandboxPolicy allowed_command_prefixes must be non-empty".to_string(),
            ));
        }
        if !is_clean_absolute_mount(&self.writable_workspace_prefix) {
            return Err(DomainError::InvalidArgument(
                "AgentSandboxPolicy writable_workspace_prefix must be a clean absolute path"
                    .to_string(),
            ));
        }
        self.budget.validate()
    }
}

/// Content-addressed checkpoint node in an append-only agent sandbox DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCheckpoint {
    pub checkpoint_id: String,
    pub parent_checkpoint_id: Option<String>,
    pub branch_name: String,
    pub step_index: u32,
    pub command: Vec<String>,
    pub working_dir: String,
    pub container_id_digest_sha384: String,
    pub stdout_sha384: String,
    pub stderr_sha384: String,
    pub exit_code: i32,
    pub created_at_unix_s: u64,
    pub checkpoint_sha384: String,
}

impl AgentCheckpoint {
    fn compute_digest(
        parent_sha: Option<&str>,
        meta: (&str, u32, &[String], &str),
        digests: (&str, &str, &str),
        outcome: (i32, u64),
    ) -> String {
        let (branch_name, step_index, command, working_dir) = meta;
        let (container_id_digest_sha384, stdout_sha384, stderr_sha384) = digests;
        let (exit_code, created_at_unix_s) = outcome;
        let payload = format!(
            "ckpt|parent={}|branch={}|step={}|cmd={}|cwd={}|cid={}|out={}|err={}|rc={}|ts={}",
            parent_sha.unwrap_or("GENESIS"),
            branch_name,
            step_index,
            command.join("\x1f"),
            working_dir,
            container_id_digest_sha384,
            stdout_sha384,
            stderr_sha384,
            exit_code,
            created_at_unix_s
        );
        sha384_hex(payload.as_bytes())
    }
}

/// Deterministic decision returned by `evaluate_sandbox_step`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStepDecision {
    pub allowed: bool,
    pub quarantine: bool,
    pub denial_reasons: Vec<String>,
    pub resulting_state: StateVector,
}

/// Input bundle describing a completed step to commit as a chained checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSandboxStepInput {
    pub argv: Vec<String>,
    pub working_dir: String,
    pub container_id_digest_sha384: String,
    pub stdout_sha384: String,
    pub stderr_sha384: String,
    pub output_bytes: usize,
    pub exit_code: i32,
    pub now_unix_s: u64,
}

fn is_agent_sandbox_spiffe(spiffe_id: &str) -> bool {
    spiffe_id.starts_with("spiffe://ckodex.internal/agents/")
        || spiffe_id.starts_with("spiffe://ckodex.internal/ci/pr/")
}

fn is_valid_branch_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

fn sandbox_quarantine_decision(
    subject_id: &str,
    target_id: &str,
    reason: String,
    epoch: u64,
) -> AgentStepDecision {
    AgentStepDecision {
        allowed: false,
        quarantine: true,
        denial_reasons: vec![reason.clone()],
        resulting_state: StateVector {
            presence: Presence::Present,
            valence: Valence::Negative,
            coherence: Coherence::Decoherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: LifecycleState::Quarantined,
            epoch,
            anti_relations: vec![AntiRelation {
                kind: AntiRelationKind::Attacks,
                subject_id: subject_id.to_string(),
                target_id: target_id.to_string(),
                reason,
            }],
        },
    }
}

fn sandbox_deny_decision(reason: String, epoch: u64) -> AgentStepDecision {
    AgentStepDecision {
        allowed: false,
        quarantine: false,
        denial_reasons: vec![reason],
        resulting_state: StateVector {
            presence: Presence::Present,
            valence: Valence::Negative,
            coherence: Coherence::Decoherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: LifecycleState::Draft,
            epoch,
            anti_relations: Vec::new(),
        },
    }
}

fn working_dir_within(working_dir: &str, prefix: &str) -> bool {
    if !is_clean_absolute_mount(working_dir) {
        return false;
    }
    let norm_prefix = prefix.trim_end_matches('/');
    if norm_prefix.is_empty() {
        return true;
    }
    working_dir == norm_prefix
        || working_dir
            .strip_prefix(norm_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Evaluates whether an AI agent sandbox step is permitted under lease, policy, and budgets.
/// `step_counts = (total_steps, checkpoint_count, started_at_unix_s, now_unix_s)`.
#[must_use]
pub fn evaluate_sandbox_step(
    agent_spiffe_id: &str,
    lease: &CapabilityLease,
    policy: &AgentSandboxPolicy,
    argv: &[String],
    working_dir: &str,
    step_counts: (u32, usize, u64, u64),
) -> AgentStepDecision {
    let (total_steps, checkpoint_count, started_at_unix_s, now_unix_s) = step_counts;

    if !is_agent_sandbox_spiffe(agent_spiffe_id) {
        return sandbox_quarantine_decision(
            agent_spiffe_id,
            working_dir,
            "AGENT_SANDBOX_IDENTITY_DENIED: caller SPIFFE ID not in agents/ or ci/pr/".to_string(),
            now_unix_s,
        );
    }

    if lease.allowed_pool == CacheTrustTier::ProtectedRw {
        return sandbox_quarantine_decision(
            agent_spiffe_id,
            "protected-rw",
            "AGENT_SANDBOX_PRIVILEGE_ESCALATION: protected-rw lease forbidden for agent sandbox"
                .to_string(),
            now_unix_s,
        );
    }

    if policy.allow_network && !lease.allow_network {
        return sandbox_quarantine_decision(
            agent_spiffe_id,
            "network",
            "AGENT_SANDBOX_PRIVILEGE_ESCALATION: network requested without lease allow_network"
                .to_string(),
            now_unix_s,
        );
    }

    if let Err(err) = policy.validate() {
        return sandbox_deny_decision(format!("invalid sandbox policy: {err}"), now_unix_s);
    }

    if let Err(err) = validate_capability_lease(lease, now_unix_s) {
        return sandbox_deny_decision(format!("invalid or expired lease: {err}"), now_unix_s);
    }

    if total_steps >= policy.budget.max_steps {
        return sandbox_deny_decision(
            format!(
                "sandbox step budget exhausted ({} >= {})",
                total_steps, policy.budget.max_steps
            ),
            now_unix_s,
        );
    }

    if now_unix_s.saturating_sub(started_at_unix_s) >= policy.budget.max_wall_secs {
        return sandbox_deny_decision(
            format!(
                "sandbox wall-clock budget exhausted ({}s >= {}s)",
                now_unix_s.saturating_sub(started_at_unix_s),
                policy.budget.max_wall_secs
            ),
            now_unix_s,
        );
    }

    if checkpoint_count >= policy.budget.max_checkpoints {
        return sandbox_deny_decision(
            format!(
                "sandbox checkpoint budget exhausted ({} >= {})",
                checkpoint_count, policy.budget.max_checkpoints
            ),
            now_unix_s,
        );
    }

    if !working_dir_within(working_dir, &policy.writable_workspace_prefix) {
        return sandbox_quarantine_decision(
            agent_spiffe_id,
            working_dir,
            format!(
                "AGENT_SANDBOX_BREAKOUT_ATTEMPT: working_dir '{working_dir}' escapes '{}'",
                policy.writable_workspace_prefix
            ),
            now_unix_s,
        );
    }

    if argv.is_empty() || argv[0].trim().is_empty() {
        return sandbox_deny_decision("command argv must be non-empty".to_string(), now_unix_s);
    }

    for token in argv {
        if token.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return sandbox_quarantine_decision(
                agent_spiffe_id,
                token,
                "AGENT_SANDBOX_BREAKOUT_ATTEMPT: control character or NUL in argv".to_string(),
                now_unix_s,
            );
        }
    }

    let joined = argv.join(" ");
    for pat in &policy.denied_command_patterns {
        let p = pat.trim();
        if p.is_empty() {
            continue;
        }
        let matched = argv.iter().any(|tok| {
            let base = tok.rsplit('/').next().unwrap_or(tok.as_str());
            base == p || tok.contains(p)
        }) || joined.contains(p);
        if matched {
            return sandbox_quarantine_decision(
                agent_spiffe_id,
                p,
                format!("AGENT_SANDBOX_BREAKOUT_ATTEMPT: denied pattern '{p}' matched"),
                now_unix_s,
            );
        }
    }

    let cmd0 = argv[0].as_str();
    let prefix_allowed = policy.allowed_command_prefixes.iter().any(|allowed| {
        let a = allowed.trim();
        !a.is_empty()
            && (cmd0 == a
                || (!a.contains('/')
                    && matches!(
                        cmd0.strip_suffix(a),
                        Some("/usr/bin/" | "/bin/" | "/usr/local/bin/")
                    )))
    });
    if !prefix_allowed {
        return sandbox_deny_decision(
            format!("command '{cmd0}' is not in allowed_command_prefixes"),
            now_unix_s,
        );
    }

    AgentStepDecision {
        allowed: true,
        quarantine: false,
        denial_reasons: Vec::new(),
        resulting_state: StateVector {
            presence: Presence::Present,
            valence: Valence::Positive,
            coherence: Coherence::Coherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: LifecycleState::VerifiedHermetic,
            epoch: now_unix_s,
            anti_relations: Vec::new(),
        },
    }
}

/// Content-addressed AI agent sandbox session with speculative branching and rewind DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSandboxSession {
    pub session_id: String,
    pub agent_spiffe_id: String,
    pub base_image_ref: String,
    pub lease: CapabilityLease,
    pub policy: AgentSandboxPolicy,
    pub started_at_unix_s: u64,
    pub active_branch: String,
    pub branches: std::collections::BTreeMap<String, String>,
    pub checkpoints: std::collections::BTreeMap<String, AgentCheckpoint>,
    pub total_steps: u32,
    pub state_vector: StateVector,
}

impl AgentSandboxSession {
    pub fn create(
        session_id: impl Into<String>,
        agent_spiffe_id: impl Into<String>,
        base_image_ref: impl Into<String>,
        lease: CapabilityLease,
        policy: AgentSandboxPolicy,
        now_unix_s: u64,
    ) -> Result<Self, DomainError> {
        let session_id = session_id.into();
        let agent_spiffe_id = agent_spiffe_id.into();
        let base_image_ref = base_image_ref.into();

        if session_id.trim().is_empty() {
            return Err(DomainError::InvalidArgument(
                "session_id must be non-empty".to_string(),
            ));
        }
        if !is_agent_sandbox_spiffe(&agent_spiffe_id) {
            return Err(DomainError::InvalidArgument(format!(
                "agent_spiffe_id '{agent_spiffe_id}' must start with spiffe://ckodex.internal/agents/ or ci/pr/"
            )));
        }
        validate_capability_lease(&lease, now_unix_s)?;
        if lease.allowed_pool == CacheTrustTier::ProtectedRw {
            return Err(DomainError::InvalidArgument(
                "AGENT_SANDBOX_PRIVILEGE_ESCALATION: protected-rw lease forbidden for agent sandbox"
                    .to_string(),
            ));
        }
        policy.validate()?;
        if !policy.allowed_base_images.contains(&base_image_ref) {
            return Err(DomainError::InvalidArgument(format!(
                "base image '{base_image_ref}' is not in policy.allowed_base_images"
            )));
        }
        if policy.allow_network && !lease.allow_network {
            return Err(DomainError::InvalidArgument(
                "policy.allow_network exceeds lease.allow_network".to_string(),
            ));
        }

        let genesis_cid = sha384_hex(format!("genesis|{session_id}|{base_image_ref}").as_bytes());
        let empty_out = sha384_hex(b"");
        let genesis_sha = AgentCheckpoint::compute_digest(
            None,
            ("main", 0, &[], &policy.writable_workspace_prefix),
            (&genesis_cid, &empty_out, &empty_out),
            (0, now_unix_s),
        );
        let genesis_id = format!("ckpt-0-{}", &genesis_sha[..12]);
        let genesis = AgentCheckpoint {
            checkpoint_id: genesis_id.clone(),
            parent_checkpoint_id: None,
            branch_name: "main".to_string(),
            step_index: 0,
            command: Vec::new(),
            working_dir: policy.writable_workspace_prefix.clone(),
            container_id_digest_sha384: genesis_cid,
            stdout_sha384: sha384_hex(b""),
            stderr_sha384: sha384_hex(b""),
            exit_code: 0,
            created_at_unix_s: now_unix_s,
            checkpoint_sha384: genesis_sha,
        };

        let mut branches = std::collections::BTreeMap::new();
        branches.insert("main".to_string(), genesis_id.clone());
        let mut checkpoints = std::collections::BTreeMap::new();
        checkpoints.insert(genesis_id, genesis);

        Ok(Self {
            session_id,
            agent_spiffe_id,
            base_image_ref,
            lease,
            policy,
            started_at_unix_s: now_unix_s,
            active_branch: "main".to_string(),
            branches,
            checkpoints,
            total_steps: 0,
            state_vector: StateVector {
                presence: Presence::Present,
                valence: Valence::Positive,
                coherence: Coherence::Coherent,
                evidence_status: EvidenceStatus::Verified,
                lifecycle: LifecycleState::VerifiedHermetic,
                epoch: now_unix_s,
                anti_relations: Vec::new(),
            },
        })
    }

    #[must_use]
    pub fn head_checkpoint_id(&self) -> Option<&str> {
        self.branches.get(&self.active_branch).map(String::as_str)
    }

    #[must_use]
    pub fn authorize_step(
        &self,
        argv: &[String],
        working_dir: &str,
        now_unix_s: u64,
    ) -> AgentStepDecision {
        if self.state_vector.lifecycle == LifecycleState::Quarantined {
            return sandbox_quarantine_decision(
                &self.agent_spiffe_id,
                &self.session_id,
                "session is QUARANTINED; no further execution permitted".to_string(),
                now_unix_s,
            );
        }
        evaluate_sandbox_step(
            &self.agent_spiffe_id,
            &self.lease,
            &self.policy,
            argv,
            working_dir,
            (
                self.total_steps,
                self.checkpoints.len(),
                self.started_at_unix_s,
                now_unix_s,
            ),
        )
    }

    pub fn record_step_checkpoint(
        &mut self,
        step: &AgentSandboxStepInput,
    ) -> Result<AgentCheckpoint, DomainError> {
        if step.output_bytes > self.policy.budget.max_output_bytes {
            return Err(DomainError::InvalidArgument(format!(
                "step output {} exceeds max_output_bytes {}",
                step.output_bytes, self.policy.budget.max_output_bytes
            )));
        }
        let decision = self.authorize_step(&step.argv, &step.working_dir, step.now_unix_s);
        if decision.quarantine {
            let reason = decision
                .denial_reasons
                .first()
                .map_or("sandbox quarantine", String::as_str);
            self.quarantine(reason);
            return Err(DomainError::InvalidArgument(reason.to_string()));
        }
        if !decision.allowed {
            return Err(DomainError::InvalidArgument(
                decision.denial_reasons.join("; "),
            ));
        }

        let parent_id = self
            .branches
            .get(&self.active_branch)
            .cloned()
            .ok_or_else(|| {
                DomainError::InvalidArgument("active branch missing HEAD".to_string())
            })?;
        let parent_sha = self
            .checkpoints
            .get(&parent_id)
            .map(|c| c.checkpoint_sha384.as_str())
            .ok_or_else(|| DomainError::InvalidArgument("parent checkpoint missing".to_string()))?;
        let next_step = self.total_steps.saturating_add(1);
        let ckpt_sha = AgentCheckpoint::compute_digest(
            Some(parent_sha),
            (
                &self.active_branch,
                next_step,
                &step.argv,
                &step.working_dir,
            ),
            (
                &step.container_id_digest_sha384,
                &step.stdout_sha384,
                &step.stderr_sha384,
            ),
            (step.exit_code, step.now_unix_s),
        );
        let ckpt_id = format!("ckpt-{next_step}-{}", &ckpt_sha[..12]);
        let ckpt = AgentCheckpoint {
            checkpoint_id: ckpt_id.clone(),
            parent_checkpoint_id: Some(parent_id),
            branch_name: self.active_branch.clone(),
            step_index: next_step,
            command: step.argv.clone(),
            working_dir: step.working_dir.clone(),
            container_id_digest_sha384: step.container_id_digest_sha384.clone(),
            stdout_sha384: step.stdout_sha384.clone(),
            stderr_sha384: step.stderr_sha384.clone(),
            exit_code: step.exit_code,
            created_at_unix_s: step.now_unix_s,
            checkpoint_sha384: ckpt_sha,
        };
        self.checkpoints.insert(ckpt_id.clone(), ckpt.clone());
        self.branches.insert(self.active_branch.clone(), ckpt_id);
        self.total_steps = next_step;
        self.state_vector.epoch = step.now_unix_s;
        Ok(ckpt)
    }

    pub fn fork_branch(
        &mut self,
        new_branch: &str,
        from_checkpoint_id: Option<&str>,
    ) -> Result<String, DomainError> {
        if self.state_vector.lifecycle == LifecycleState::Quarantined {
            return Err(DomainError::InvalidArgument(
                "cannot fork branch on QUARANTINED session".to_string(),
            ));
        }
        if !is_valid_branch_name(new_branch) {
            return Err(DomainError::InvalidArgument(format!(
                "invalid branch name '{new_branch}'"
            )));
        }
        if self.branches.contains_key(new_branch) {
            return Err(DomainError::InvalidArgument(format!(
                "branch '{new_branch}' already exists"
            )));
        }
        if self.branches.len() >= self.policy.budget.max_branches {
            return Err(DomainError::InvalidArgument(format!(
                "sandbox branch budget exhausted ({} >= {})",
                self.branches.len(),
                self.policy.budget.max_branches
            )));
        }
        let target = match from_checkpoint_id {
            Some(id) => id.to_string(),
            None => self
                .head_checkpoint_id()
                .ok_or_else(|| DomainError::InvalidArgument("missing active HEAD".to_string()))?
                .to_string(),
        };
        if !self.checkpoints.contains_key(&target) {
            return Err(DomainError::InvalidArgument(format!(
                "unknown checkpoint '{target}'"
            )));
        }
        self.branches.insert(new_branch.to_string(), target.clone());
        self.active_branch = new_branch.to_string();
        Ok(target)
    }

    pub fn rewind(&mut self, target_checkpoint_id: &str) -> Result<AgentCheckpoint, DomainError> {
        if self.state_vector.lifecycle == LifecycleState::Quarantined {
            return Err(DomainError::InvalidArgument(
                "cannot rewind QUARANTINED session".to_string(),
            ));
        }
        let ckpt = self
            .checkpoints
            .get(target_checkpoint_id)
            .cloned()
            .ok_or_else(|| {
                DomainError::InvalidArgument(format!("unknown checkpoint '{target_checkpoint_id}'"))
            })?;
        self.branches
            .insert(self.active_branch.clone(), target_checkpoint_id.to_string());
        Ok(ckpt)
    }

    pub fn quarantine(&mut self, reason: &str) {
        self.state_vector.valence = Valence::Negative;
        self.state_vector.coherence = Coherence::Decoherent;
        self.state_vector.lifecycle = LifecycleState::Quarantined;
        self.state_vector.anti_relations.push(AntiRelation {
            kind: AntiRelationKind::Attacks,
            subject_id: self.agent_spiffe_id.clone(),
            target_id: self.session_id.clone(),
            reason: reason.to_string(),
        });
    }

    pub fn verify_dag_integrity(&self) -> Result<(), DomainError> {
        for (id, ckpt) in &self.checkpoints {
            if id != &ckpt.checkpoint_id {
                return Err(DomainError::InvalidArgument(format!(
                    "checkpoint key mismatch '{id}' != '{}'",
                    ckpt.checkpoint_id
                )));
            }
            let parent_sha = match &ckpt.parent_checkpoint_id {
                Some(pid) => {
                    let parent = self.checkpoints.get(pid).ok_or_else(|| {
                        DomainError::InvalidArgument(format!(
                            "missing parent checkpoint '{pid}' referenced by '{id}'"
                        ))
                    })?;
                    Some(parent.checkpoint_sha384.as_str())
                }
                None => None,
            };
            let recomputed = AgentCheckpoint::compute_digest(
                parent_sha,
                (
                    &ckpt.branch_name,
                    ckpt.step_index,
                    &ckpt.command,
                    &ckpt.working_dir,
                ),
                (
                    &ckpt.container_id_digest_sha384,
                    &ckpt.stdout_sha384,
                    &ckpt.stderr_sha384,
                ),
                (ckpt.exit_code, ckpt.created_at_unix_s),
            );
            if recomputed != ckpt.checkpoint_sha384 {
                return Err(DomainError::InvalidArgument(format!(
                    "checkpoint DAG tamper detected at '{id}'"
                )));
            }
        }
        Ok(())
    }
}

/// Single recorded span inside a Dagger / CKODEX execution trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceSpanRecord {
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub operation: String,
    pub vertex_digest_sha384: String,
    pub input_digest_sha384: String,
    pub policy_epoch: String,
    pub trust_epoch: String,
    pub trust_tier: CacheTrustTier,
    pub cached: bool,
    pub start_ms: u64,
    pub end_ms: u64,
    pub status_ok: bool,
    pub error_summary: Option<String>,
    pub merkle_leaf_index: Option<usize>,
}

/// Complete trace snapshot for one governed execution run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceRunSnapshot {
    pub run_id: String,
    pub trace_id: String,
    pub workspace: String,
    pub policy_epoch: String,
    pub trust_epoch: String,
    pub spans: Vec<TraceSpanRecord>,
    pub evidence_merkle_root_sha384: Option<String>,
}

/// Deterministic root-cause classification for a span cache hit or miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheMissCause {
    CacheHit,
    PolicyEpochChanged,
    TrustEpochChanged,
    TrustTierChanged,
    InputDigestChanged,
    VertexDigestChanged,
    NewSpan,
    RemovedSpan,
    UncachedExecution,
}

impl CacheMissCause {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CacheHit => "CACHE_HIT",
            Self::PolicyEpochChanged => "POLICY_EPOCH_CHANGED",
            Self::TrustEpochChanged => "TRUST_EPOCH_CHANGED",
            Self::TrustTierChanged => "TRUST_TIER_CHANGED",
            Self::InputDigestChanged => "INPUT_DIGEST_CHANGED",
            Self::VertexDigestChanged => "VERTEX_DIGEST_CHANGED",
            Self::NewSpan => "NEW_SPAN",
            Self::RemovedSpan => "REMOVED_SPAN",
            Self::UncachedExecution => "UNCACHED_EXECUTION",
        }
    }
}

/// Per-span diff comparing a baseline run against a candidate run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanCacheDiffEntry {
    pub operation: String,
    pub baseline_span_id: Option<String>,
    pub candidate_span_id: Option<String>,
    pub cause: CacheMissCause,
    pub baseline_duration_ms: u64,
    pub candidate_duration_ms: u64,
    pub delta_duration_ms: i64,
    pub explanation: String,
    pub is_root_cause: bool,
}

/// Critical-path summary for a single execution trace (zero floats; bps in `0..=10_000`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriticalPathSummary {
    pub total_wall_ms: u64,
    pub critical_path_ms: u64,
    pub critical_span_ids: Vec<String>,
    pub cache_hit_count: usize,
    pub cache_miss_count: usize,
    pub cache_hit_ratio_bps: u32,
    pub failed_span_count: usize,
    pub trace_digest_sha384: String,
}

/// Semantic trace & cache-diff report comparing two runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceCacheDiffReport {
    pub baseline_run_id: String,
    pub candidate_run_id: String,
    pub baseline_summary: CriticalPathSummary,
    pub candidate_summary: CriticalPathSummary,
    pub root_cause_misses: Vec<SpanCacheDiffEntry>,
    pub all_diffs: Vec<SpanCacheDiffEntry>,
    pub state_vector: StateVector,
}

fn check_dag_cycle(
    idx: usize,
    children: &[Vec<usize>],
    color: &mut [u8],
) -> Result<(), DomainError> {
    color[idx] = 1; // visiting
    for &ch in &children[idx] {
        match color[ch] {
            1 => {
                return Err(DomainError::InvalidArgument(
                    "trace span DAG contains a cycle".to_string(),
                ));
            }
            0 => check_dag_cycle(ch, children, color)?,
            _ => {}
        }
    }
    color[idx] = 2; // visited
    Ok(())
}

fn longest_path_from(
    idx: usize,
    spans: &[TraceSpanRecord],
    children: &[Vec<usize>],
    memo: &mut [Option<(u64, Vec<usize>)>],
) -> (u64, Vec<usize>) {
    if let Some(ref cached) = memo[idx] {
        return cached.clone();
    }
    let dur = spans[idx].end_ms.saturating_sub(spans[idx].start_ms);
    let mut best_child: Option<(u64, Vec<usize>)> = None;
    for &ch in &children[idx] {
        let cand = longest_path_from(ch, spans, children, memo);
        let replace = match &best_child {
            None => true,
            Some((best_ms, best_path)) => {
                cand.0 > *best_ms
                    || (cand.0 == *best_ms
                        && best_path
                            .first()
                            .zip(cand.1.first())
                            .is_some_and(|(b, c)| spans[*c].span_id < spans[*b].span_id))
            }
        };
        if replace {
            best_child = Some(cand);
        }
    }
    let result = match best_child {
        Some((child_ms, mut child_path)) => {
            let mut path = Vec::with_capacity(1 + child_path.len());
            path.push(idx);
            path.append(&mut child_path);
            (dur.saturating_add(child_ms), path)
        }
        None => (dur, vec![idx]),
    };
    memo[idx] = Some(result.clone());
    result
}

/// Validates a trace DAG and computes exact critical path, cache-hit basis points, and digest.
pub fn analyze_trace_critical_path(
    run: &TraceRunSnapshot,
) -> Result<CriticalPathSummary, DomainError> {
    if run.run_id.trim().is_empty() || run.trace_id.trim().is_empty() {
        return Err(DomainError::InvalidArgument(
            "TraceRunSnapshot run_id and trace_id must be non-empty".to_string(),
        ));
    }
    if run.spans.is_empty() {
        return Err(DomainError::InvalidArgument(
            "TraceRunSnapshot spans must be non-empty".to_string(),
        ));
    }

    let mut id_to_idx: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    let mut min_start = u64::MAX;
    let mut max_end = 0u64;
    let mut cache_hit_count = 0usize;
    let mut failed_span_count = 0usize;

    for (idx, sp) in run.spans.iter().enumerate() {
        if sp.span_id.trim().is_empty() || sp.operation.trim().is_empty() {
            return Err(DomainError::InvalidArgument(
                "trace span_id and operation must be non-empty".to_string(),
            ));
        }
        if sp.end_ms < sp.start_ms {
            return Err(DomainError::InvalidArgument(format!(
                "trace span '{}' has end_ms ({}) < start_ms ({})",
                sp.span_id, sp.end_ms, sp.start_ms
            )));
        }
        if sp.parent_span_id.as_deref() == Some(sp.span_id.as_str()) {
            return Err(DomainError::InvalidArgument(format!(
                "trace span '{}' cannot reference itself as parent",
                sp.span_id
            )));
        }
        if id_to_idx.insert(sp.span_id.as_str(), idx).is_some() {
            return Err(DomainError::InvalidArgument(format!(
                "duplicate trace span_id '{}'",
                sp.span_id
            )));
        }
        min_start = min_start.min(sp.start_ms);
        max_end = max_end.max(sp.end_ms);
        if sp.cached {
            cache_hit_count += 1;
        }
        if !sp.status_ok {
            failed_span_count += 1;
        }
    }

    let n = run.spans.len();
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut roots: Vec<usize> = Vec::new();
    for (idx, sp) in run.spans.iter().enumerate() {
        match sp
            .parent_span_id
            .as_deref()
            .and_then(|pid| id_to_idx.get(pid).copied())
        {
            Some(pidx) => children[pidx].push(idx),
            None => roots.push(idx),
        }
    }

    let mut color = vec![0u8; n];
    for idx in 0..n {
        if color[idx] == 0 {
            check_dag_cycle(idx, &children, &mut color)?;
        }
    }

    let mut memo: Vec<Option<(u64, Vec<usize>)>> = vec![None; n];
    let mut best_ms = 0u64;
    let mut best_path: Vec<usize> = Vec::new();
    for &r in &roots {
        let (ms, path) = longest_path_from(r, &run.spans, &children, &mut memo);
        let replace = best_path.is_empty()
            || ms > best_ms
            || (ms == best_ms
                && best_path
                    .first()
                    .zip(path.first())
                    .is_some_and(|(b, c)| run.spans[*c].span_id < run.spans[*b].span_id));
        if replace {
            best_ms = ms;
            best_path = path;
        }
    }

    let critical_span_ids: Vec<String> = best_path
        .into_iter()
        .map(|i| run.spans[i].span_id.clone())
        .collect();
    let cache_miss_count = n.saturating_sub(cache_hit_count);
    let cache_hit_ratio_bps = ((cache_hit_count as u128 * 10_000) / n as u128) as u32;

    let mut canonical_lines: Vec<String> = run
        .spans
        .iter()
        .map(|sp| {
            format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                sp.span_id,
                sp.parent_span_id.as_deref().unwrap_or("ROOT"),
                sp.operation,
                sp.vertex_digest_sha384,
                sp.input_digest_sha384,
                sp.policy_epoch,
                sp.trust_epoch,
                sp.trust_tier.as_str(),
                sp.cached,
                sp.start_ms,
                sp.end_ms,
                sp.status_ok
            )
        })
        .collect();
    canonical_lines.sort();
    let trace_digest_sha384 = sha384_hex(canonical_lines.join("\n").as_bytes());

    Ok(CriticalPathSummary {
        total_wall_ms: max_end.saturating_sub(min_start),
        critical_path_ms: best_ms,
        critical_span_ids,
        cache_hit_count,
        cache_miss_count,
        cache_hit_ratio_bps,
        failed_span_count,
        trace_digest_sha384,
    })
}

fn classify_cache_diff(base: &TraceSpanRecord, cand: &TraceSpanRecord) -> (CacheMissCause, String) {
    if cand.policy_epoch != base.policy_epoch {
        return (
            CacheMissCause::PolicyEpochChanged,
            format!(
                "policy_epoch rotated '{}' -> '{}' (CacheHit != ReuseAuthorized)",
                base.policy_epoch, cand.policy_epoch
            ),
        );
    }
    if cand.trust_epoch != base.trust_epoch {
        return (
            CacheMissCause::TrustEpochChanged,
            format!(
                "trust_epoch rotated '{}' -> '{}' (CacheHit != ReuseAuthorized)",
                base.trust_epoch, cand.trust_epoch
            ),
        );
    }
    if cand.trust_tier != base.trust_tier {
        return (
            CacheMissCause::TrustTierChanged,
            format!(
                "trust_tier changed '{}' -> '{}'",
                base.trust_tier.as_str(),
                cand.trust_tier.as_str()
            ),
        );
    }
    if cand.cached && cand.vertex_digest_sha384 == base.vertex_digest_sha384 {
        return (
            CacheMissCause::CacheHit,
            "verified cache hit with matching epochs, tier, and vertex digest".to_string(),
        );
    }
    if cand.input_digest_sha384 != base.input_digest_sha384 {
        return (
            CacheMissCause::InputDigestChanged,
            "input SHA-384 digest changed, triggering rebuild".to_string(),
        );
    }
    if cand.vertex_digest_sha384 != base.vertex_digest_sha384 {
        return (
            CacheMissCause::VertexDigestChanged,
            "vertex SHA-384 digest changed (upstream cascade or recipe change)".to_string(),
        );
    }
    (
        CacheMissCause::UncachedExecution,
        "span executed without cache hit despite matching digests".to_string(),
    )
}

/// Computes a semantic cache-diff report attributing root-cause misses vs downstream cascades.
pub fn diff_trace_runs(
    baseline: &TraceRunSnapshot,
    candidate: &TraceRunSnapshot,
) -> Result<TraceCacheDiffReport, DomainError> {
    let baseline_summary = analyze_trace_critical_path(baseline)?;
    let candidate_summary = analyze_trace_critical_path(candidate)?;

    let base_op_by_id: std::collections::BTreeMap<&str, &str> = baseline
        .spans
        .iter()
        .map(|s| (s.span_id.as_str(), s.operation.as_str()))
        .collect();
    let cand_op_by_id: std::collections::BTreeMap<&str, &str> = candidate
        .spans
        .iter()
        .map(|s| (s.span_id.as_str(), s.operation.as_str()))
        .collect();

    let mut base_by_key: std::collections::BTreeMap<(String, String), usize> =
        std::collections::BTreeMap::new();
    let mut base_by_op: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for (i, sp) in baseline.spans.iter().enumerate() {
        let parent_op = sp
            .parent_span_id
            .as_deref()
            .and_then(|pid| base_op_by_id.get(pid).copied())
            .unwrap_or("ROOT");
        base_by_key
            .entry((sp.operation.clone(), parent_op.to_string()))
            .or_insert(i);
        base_by_op.entry(sp.operation.clone()).or_insert(i);
    }

    let mut matched_base = vec![false; baseline.spans.len()];
    let mut cause_by_cand_id: std::collections::BTreeMap<&str, CacheMissCause> =
        std::collections::BTreeMap::new();
    let mut all_diffs: Vec<SpanCacheDiffEntry> = Vec::with_capacity(candidate.spans.len());

    for cand in &candidate.spans {
        let parent_op = cand
            .parent_span_id
            .as_deref()
            .and_then(|pid| cand_op_by_id.get(pid).copied())
            .unwrap_or("ROOT");
        let base_idx = base_by_key
            .get(&(cand.operation.clone(), parent_op.to_string()))
            .copied()
            .or_else(|| base_by_op.get(&cand.operation).copied())
            .filter(|&i| !matched_base[i]);

        let cand_dur = cand.end_ms.saturating_sub(cand.start_ms);
        let entry = match base_idx {
            Some(bi) => {
                matched_base[bi] = true;
                let base = &baseline.spans[bi];
                let base_dur = base.end_ms.saturating_sub(base.start_ms);
                let (cause, explanation) = classify_cache_diff(base, cand);
                let delta = i64::try_from(cand_dur)
                    .unwrap_or(i64::MAX)
                    .saturating_sub(i64::try_from(base_dur).unwrap_or(i64::MAX));
                cause_by_cand_id.insert(cand.span_id.as_str(), cause);
                SpanCacheDiffEntry {
                    operation: cand.operation.clone(),
                    baseline_span_id: Some(base.span_id.clone()),
                    candidate_span_id: Some(cand.span_id.clone()),
                    cause,
                    baseline_duration_ms: base_dur,
                    candidate_duration_ms: cand_dur,
                    delta_duration_ms: delta,
                    explanation,
                    is_root_cause: false,
                }
            }
            None => {
                cause_by_cand_id.insert(cand.span_id.as_str(), CacheMissCause::NewSpan);
                SpanCacheDiffEntry {
                    operation: cand.operation.clone(),
                    baseline_span_id: None,
                    candidate_span_id: Some(cand.span_id.clone()),
                    cause: CacheMissCause::NewSpan,
                    baseline_duration_ms: 0,
                    candidate_duration_ms: cand_dur,
                    delta_duration_ms: i64::try_from(cand_dur).unwrap_or(i64::MAX),
                    explanation: "span added in candidate run".to_string(),
                    is_root_cause: false,
                }
            }
        };
        all_diffs.push(entry);
    }

    // Attribute root-cause vs downstream cascade for candidate misses
    let mut root_cause_misses = Vec::new();
    for (idx, cand) in candidate.spans.iter().enumerate() {
        if all_diffs[idx].cause == CacheMissCause::CacheHit {
            continue;
        }
        let parent_missed = cand
            .parent_span_id
            .as_deref()
            .and_then(|pid| cause_by_cand_id.get(pid).copied())
            .is_some_and(|c| c != CacheMissCause::CacheHit);
        if !parent_missed {
            all_diffs[idx].is_root_cause = true;
            root_cause_misses.push(all_diffs[idx].clone());
        }
    }

    for (bi, base) in baseline.spans.iter().enumerate() {
        if !matched_base[bi] {
            let base_dur = base.end_ms.saturating_sub(base.start_ms);
            all_diffs.push(SpanCacheDiffEntry {
                operation: base.operation.clone(),
                baseline_span_id: Some(base.span_id.clone()),
                candidate_span_id: None,
                cause: CacheMissCause::RemovedSpan,
                baseline_duration_ms: base_dur,
                candidate_duration_ms: 0,
                delta_duration_ms: -i64::try_from(base_dur).unwrap_or(i64::MAX),
                explanation: "span removed in candidate run".to_string(),
                is_root_cause: false,
            });
        }
    }

    let (valence, coherence, lifecycle) = if candidate_summary.failed_span_count > 0 {
        (
            Valence::Negative,
            Coherence::Decoherent,
            LifecycleState::Draft,
        )
    } else if !root_cause_misses.is_empty() {
        (
            Valence::Mixed,
            Coherence::Partial,
            LifecycleState::VerifiedHermetic,
        )
    } else {
        (
            Valence::Positive,
            Coherence::Coherent,
            LifecycleState::VerifiedHermetic,
        )
    };

    Ok(TraceCacheDiffReport {
        baseline_run_id: baseline.run_id.clone(),
        candidate_run_id: candidate.run_id.clone(),
        baseline_summary,
        candidate_summary,
        root_cause_misses,
        all_diffs,
        state_vector: StateVector {
            presence: Presence::Present,
            valence,
            coherence,
            evidence_status: if candidate.evidence_merkle_root_sha384.is_some() {
                EvidenceStatus::Verified
            } else {
                EvidenceStatus::Unverified
            },
            lifecycle,
            epoch: 1,
            anti_relations: Vec::new(),
        },
    })
}

/// Path-level governance policy applied to a Dagger 1.0 `Changeset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangesetPathPolicy {
    pub protected_paths: Vec<String>,
    pub allowed_prefixes: Vec<String>,
    pub max_changed_files: usize,
    pub max_patch_bytes: usize,
    pub forbid_conflict_override: bool,
}

impl Default for ChangesetPathPolicy {
    fn default() -> Self {
        Self {
            protected_paths: Vec::new(),
            allowed_prefixes: Vec::new(),
            max_changed_files: 512,
            max_patch_bytes: 16 * 1024 * 1024,
            forbid_conflict_override: true,
        }
    }
}

/// Summary of added/modified/removed paths inside a Dagger 1.0 `Changeset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangesetSummary {
    pub changeset_id: String,
    pub added_paths: Vec<String>,
    pub modified_paths: Vec<String>,
    pub removed_paths: Vec<String>,
    pub patch_bytes: usize,
    pub patch_sha384: String,
    pub conflict_mode: String,
}

/// Deterministic admission evaluation for a `Changeset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangesetEvaluation {
    pub admitted: bool,
    pub frozen_zone_violation: bool,
    pub violations: Vec<String>,
    pub changeset_digest_sha384: String,
    pub state_vector: StateVector,
}

fn is_safe_relative_changeset_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains('\0')
        && !path.split('/').any(|seg| seg == "..")
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let norm = prefix.trim_end_matches('/');
    path == norm
        || path
            .strip_prefix(norm)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Evaluates a Dagger 1.0 `Changeset` against frozen Zone `Z0` protection and path bounds.
#[must_use]
pub fn evaluate_changeset(
    cs: &ChangesetSummary,
    policy: &ChangesetPathPolicy,
) -> ChangesetEvaluation {
    let mut lines = Vec::new();
    let mut touched = Vec::new();
    for p in &cs.added_paths {
        lines.push(format!("A:{p}"));
        touched.push(p.as_str());
    }
    for p in &cs.modified_paths {
        lines.push(format!("M:{p}"));
        touched.push(p.as_str());
    }
    for p in &cs.removed_paths {
        lines.push(format!("R:{p}"));
        touched.push(p.as_str());
    }
    lines.sort();
    lines.push(format!("PATCH:{}", cs.patch_sha384));
    let changeset_digest_sha384 = sha384_hex(lines.join("\n").as_bytes());

    let mut violations = Vec::new();
    let mut anti_relations = Vec::new();
    let mut frozen_zone_violation = false;
    let mut quarantine = false;

    for p in &touched {
        if !is_safe_relative_changeset_path(p) {
            let reason = format!("CHANGESET_PATH_TRAVERSAL: unsafe path '{p}'");
            quarantine = true;
            anti_relations.push(AntiRelation {
                kind: AntiRelationKind::Attacks,
                subject_id: cs.changeset_id.clone(),
                target_id: (*p).to_string(),
                reason: reason.clone(),
            });
            violations.push(reason);
            continue;
        }
        if policy
            .protected_paths
            .iter()
            .any(|prot| path_matches_prefix(p, prot))
        {
            let reason = format!("FROZEN_ZONE_Z0_MUTATION: protected path '{p}' touched");
            frozen_zone_violation = true;
            quarantine = true;
            anti_relations.push(AntiRelation {
                kind: AntiRelationKind::Attacks,
                subject_id: cs.changeset_id.clone(),
                target_id: (*p).to_string(),
                reason: reason.clone(),
            });
            violations.push(reason);
        }
        if !policy.allowed_prefixes.is_empty()
            && !policy
                .allowed_prefixes
                .iter()
                .any(|pref| path_matches_prefix(p, pref))
        {
            violations.push(format!("path '{p}' outside allowed_prefixes"));
        }
    }

    if touched.len() > policy.max_changed_files {
        violations.push(format!(
            "changed file count {} exceeds max_changed_files {}",
            touched.len(),
            policy.max_changed_files
        ));
    }
    if cs.patch_bytes > policy.max_patch_bytes {
        violations.push(format!(
            "patch size {} exceeds max_patch_bytes {}",
            cs.patch_bytes, policy.max_patch_bytes
        ));
    }
    if policy.forbid_conflict_override
        && cs.conflict_mode != "FAIL"
        && cs.conflict_mode != "FAIL_EARLY"
    {
        violations.push(format!(
            "conflict_mode '{}' rejected (expected FAIL or FAIL_EARLY)",
            cs.conflict_mode
        ));
    }

    let admitted = violations.is_empty() && anti_relations.is_empty();
    let (valence, coherence, lifecycle) = if quarantine {
        (
            Valence::Negative,
            Coherence::Decoherent,
            LifecycleState::Quarantined,
        )
    } else if !admitted {
        (
            Valence::Negative,
            Coherence::Decoherent,
            LifecycleState::Draft,
        )
    } else {
        (
            Valence::Positive,
            Coherence::Coherent,
            LifecycleState::VerifiedHermetic,
        )
    };

    ChangesetEvaluation {
        admitted,
        frozen_zone_violation,
        violations,
        changeset_digest_sha384,
        state_vector: StateVector {
            presence: Presence::Present,
            valence,
            coherence,
            evidence_status: EvidenceStatus::Verified,
            lifecycle,
            epoch: 1,
            anti_relations,
        },
    }
}

/// Outcome of a single native Dagger `Check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaggerCheckOutcome {
    pub name: String,
    pub module: String,
    pub passed: bool,
    pub required: bool,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub receipt_sha384: String,
}

/// Aggregated result of a native `dagger check` matrix with hard-invariant dominance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckSuiteSummary {
    pub passed: bool,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_required_checks: Vec<String>,
    pub failed_optional_checks: Vec<String>,
    pub total_duration_ms: u64,
    pub suite_digest_sha384: String,
    pub state_vector: StateVector,
}

/// Evaluates a native `dagger check` suite where any required failure dominates aggregate status.
pub fn evaluate_check_suite(
    checks: &[DaggerCheckOutcome],
) -> Result<CheckSuiteSummary, DomainError> {
    if checks.is_empty() {
        return Err(DomainError::InvalidArgument(
            "check suite must be non-empty".to_string(),
        ));
    }

    let mut seen = std::collections::BTreeSet::new();
    let mut passed_checks = 0usize;
    let mut failed_required_checks = Vec::new();
    let mut failed_optional_checks = Vec::new();
    let mut total_duration_ms = 0u64;
    let mut digest_lines = Vec::with_capacity(checks.len());

    for c in checks {
        let key = format!("{}::{}", c.module, c.name);
        if !seen.insert(key.clone()) {
            return Err(DomainError::InvalidArgument(format!(
                "duplicate check '{key}' in check suite"
            )));
        }
        total_duration_ms = total_duration_ms.saturating_add(c.duration_ms);
        if c.passed {
            passed_checks += 1;
        } else if c.required {
            failed_required_checks.push(key.clone());
        } else {
            failed_optional_checks.push(key.clone());
        }
        digest_lines.push(format!(
            "{key}|passed={}|req={}|dur={}|rcpt={}",
            c.passed, c.required, c.duration_ms, c.receipt_sha384
        ));
    }
    digest_lines.sort();
    let suite_digest_sha384 = sha384_hex(digest_lines.join("\n").as_bytes());
    let passed = failed_required_checks.is_empty();
    let (valence, coherence, lifecycle) = if !passed {
        (
            Valence::Negative,
            Coherence::Decoherent,
            LifecycleState::Draft,
        )
    } else if !failed_optional_checks.is_empty() {
        (
            Valence::Mixed,
            Coherence::Partial,
            LifecycleState::VerifiedHermetic,
        )
    } else {
        (
            Valence::Positive,
            Coherence::Coherent,
            LifecycleState::VerifiedHermetic,
        )
    };

    Ok(CheckSuiteSummary {
        passed,
        total_checks: checks.len(),
        passed_checks,
        failed_required_checks,
        failed_optional_checks,
        total_duration_ms,
        suite_digest_sha384,
        state_vector: StateVector {
            presence: Presence::Present,
            valence,
            coherence,
            evidence_status: EvidenceStatus::Verified,
            lifecycle,
            epoch: 1,
            anti_relations: Vec::new(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_uri_and_size_validation() {
        assert!(validate_secret_spec("vault://secret/ci/app.token", 32).is_ok());
        assert!(validate_secret_spec("aws+sm://prod/key?field=val", 32).is_ok());
        assert!(matches!(
            validate_secret_spec("env:LEGACY", 10),
            Err(DomainError::InvalidSecretUri(_))
        ));
        assert!(matches!(
            validate_secret_spec("DEPLOY_TOKEN", 10),
            Err(DomainError::InvalidSecretUri(_))
        ));
        assert!(matches!(
            validate_secret_spec("file:///tmp/tok", SECRET_MAX_BYTES + 1),
            Err(DomainError::SecretTooLarge(_))
        ));
    }

    #[test]
    fn cnsa2_rejects_all_256bit_ecc_and_tls12() {
        let base = CryptoNegotiationSpec {
            tls_version: "TLSv1.3".to_string(),
            tls_cipher: "TLS_AES_256_GCM_SHA384".to_string(),
            kex_group: "MLKEM1024".to_string(),
            signature_algorithm: "ML-DSA-87".to_string(),
            is_transitional_x509_or_oidc: false,
            has_valid_derogation: false,
        };
        assert!(base.validate().is_ok());

        for bad_kex in [
            "X25519",
            "X25519MLKEM768",
            "SecP256r1",
            "SecP256r1MLKEM768",
            "MLKEM768",
            "SecP384r1",
        ] {
            let mut s = base.clone();
            s.kex_group = bad_kex.to_string();
            assert!(s.validate().is_err(), "expected {bad_kex} to be rejected");
        }

        for bad_sig in ["Ed25519", "ECDSA-P256", "ES256", "ML-DSA-65", "ML-DSA-44"] {
            let mut s = base.clone();
            s.signature_algorithm = bad_sig.to_string();
            assert!(s.validate().is_err(), "expected {bad_sig} to be rejected");
        }

        let mut tls12 = base.clone();
        tls12.tls_version = "TLSv1.2".to_string();
        assert!(tls12.validate().is_err());

        let mut aes128 = base.clone();
        aes128.tls_cipher = "TLS_AES_128_GCM_SHA256".to_string();
        assert!(aes128.validate().is_err());
    }

    #[test]
    fn anti_invariants_dominate_state_vector() {
        let sv = StateVector {
            presence: Presence::Present,
            valence: Valence::Positive,
            coherence: Coherence::Coherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: LifecycleState::ProductionGa,
            epoch: 42,
            anti_relations: vec![AntiRelation {
                kind: AntiRelationKind::Invalidates,
                subject_id: "artifact-1".to_string(),
                target_id: "revoked-key".to_string(),
                reason: "CRL revoked signing leaf".to_string(),
            }],
        };
        assert!(!sv.is_conformant());
    }

    #[test]
    fn sha384_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha384_hex(b""),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            sha384_hex(b"abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            sha384_hex(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
        );
    }

    #[test]
    fn query_builder_formats_and_escapes_cleanly() {
        let mut qb = QueryBuilder::new();
        qb.select("container").unwrap();
        qb.select("from").unwrap();
        qb.arg_str("address", "registry.internal.corp/rust@sha256:abcd")
            .unwrap();
        qb.select("stdout").unwrap();
        assert_eq!(
            qb.build().unwrap(),
            "{container{from(address:\"registry.internal.corp/rust@sha256:abcd\"){stdout}}}"
        );
    }

    #[test]
    fn jwks_validator_accepts_es384_and_rejects_256ecc() {
        let good = r#"{"keys":[{"kty":"EC","crv":"P-384","alg":"ES384","kid":"k1"}]}"#;
        assert_eq!(validate_jwks_json(good).unwrap(), 1);

        let bad_es256 = r#"{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","kid":"k1"}]}"#;
        assert!(matches!(
            validate_jwks_json(bad_es256),
            Err(DomainError::CryptoPolicyViolation(_))
        ));

        let bad_ed25519 = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"k1"}]}"#;
        assert!(matches!(
            validate_jwks_json(bad_ed25519),
            Err(DomainError::CryptoPolicyViolation(_))
        ));
    }

    #[test]
    fn trusted_root_validator_enforces_offline_and_rejects_p256() {
        let good = r#"{"offlineOnly": true, "tufRequired": false, "tlogs": [{"hashAlgorithm": "SHA2_384"}]}"#;
        assert!(validate_trusted_root_json(good).is_ok());

        let online = r#"{"offlineOnly": false, "tufRequired": true}"#;
        assert!(matches!(
            validate_trusted_root_json(online),
            Err(DomainError::SlsaUnverified(_))
        ));
    }

    #[test]
    fn secret_cache_key_respects_explicit_noninterference_or_sha384_plaintext() {
        assert_eq!(
            derive_secret_cache_key(Some("rotated-npm-cache"), b"secret-a"),
            "rotated-npm-cache"
        );
        assert_eq!(
            derive_secret_cache_key(Some("rotated-npm-cache"), b"secret-b"),
            "rotated-npm-cache"
        );
        assert_eq!(derive_secret_cache_key(None, b"abc"), sha384_hex(b"abc"));
        assert_eq!(
            derive_secret_cache_key(Some(""), b"abc"),
            sha384_hex(b"abc")
        );
    }

    #[test]
    fn immutable_digest_ref_requires_64_lowercase_hex_sha256() {
        let ok = "registry.internal.corp/dagger/engine@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
        let (repo, digest) = validate_immutable_digest_ref(ok).unwrap();
        assert_eq!(repo, "registry.internal.corp/dagger/engine");
        assert_eq!(digest.len(), 64);

        assert!(
            validate_immutable_digest_ref("registry.internal.corp/dagger/engine:v1.0.0").is_err()
        );
        assert!(
            validate_immutable_digest_ref("registry.internal.corp/dagger/engine@sha256:abcd")
                .is_err()
        );
        assert!(
            validate_immutable_digest_ref(
                "@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6"
            )
            .is_err()
        );
        assert!(
            validate_immutable_digest_ref(
                "repo@sha256:64E8673BAD6AE20EEA413F1AD5A19F4C048C2E99942AFBE87FA27591B227DEB6"
            )
            .is_err()
        );
    }

    #[test]
    fn cache_partition_isolates_tenant_tier_epoch_and_blocks_traversal() {
        let p_rw = CachePartition::new("tenant-a", CacheTrustTier::ProtectedRw, "epoch-1").unwrap();
        let p_pr =
            CachePartition::new("tenant-a", CacheTrustTier::IsolatedPrRo, "epoch-1").unwrap();
        let p_b = CachePartition::new("tenant-b", CacheTrustTier::ProtectedRw, "epoch-1").unwrap();
        let p_e2 = CachePartition::new("tenant-a", CacheTrustTier::ProtectedRw, "epoch-2").unwrap();

        let k_rw = p_rw.scoped_volume_key("CargoTarget").unwrap();
        let k_pr = p_pr.scoped_volume_key("CargoTarget").unwrap();
        let k_b = p_b.scoped_volume_key("CargoTarget").unwrap();
        let k_e2 = p_e2.scoped_volume_key("CargoTarget").unwrap();

        assert!(k_rw.starts_with("ckx-"));
        assert!(k_rw.contains("-protected-rw-cargotarget-"));
        assert_ne!(k_rw, k_pr);
        assert_ne!(k_rw, k_b);
        assert_ne!(k_rw, k_e2);

        assert!(p_rw.scoped_volume_key("../escape").is_err());
        assert!(p_rw.scoped_volume_key("").is_err());
        assert!(CachePartition::new("   ", CacheTrustTier::ProtectedRw, "epoch-1").is_err());
    }

    #[test]
    fn state_reuse_enforces_epochs_tier_and_conformance() {
        let ok_sv = StateVector {
            presence: Presence::Present,
            valence: Valence::Positive,
            coherence: Coherence::Coherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: LifecycleState::VerifiedHermetic,
            epoch: 5,
            anti_relations: Vec::new(),
        };
        let cap = sha384_hex(b"capsule-1");
        let inp = sha384_hex(b"inputs-1");
        let rtm = sha384_hex(b"runtime-1");

        let entry = CachedStateEntry {
            key: "k-1".to_string(),
            capsule_sha384: cap.clone(),
            input_commitments_sha384: inp.clone(),
            runtime_sha384: rtm.clone(),
            policy_epoch: "pol-v2".to_string(),
            trust_epoch: "trust-v2".to_string(),
            trust_tier: CacheTrustTier::IsolatedPrRo,
            state_vector: ok_sv.clone(),
            created_at_unix_s: 100,
            expires_at_unix_s: 200,
            invalidated: false,
            invalidation_reason: None,
        };
        let base_req = StateReuseRequest {
            target_capsule_sha384: cap,
            input_commitments_sha384: inp,
            runtime_sha384: rtm,
            current_policy_epoch: "pol-v2".to_string(),
            current_trust_epoch: "trust-v2".to_string(),
            target_tier: CacheTrustTier::IsolatedPrRo,
            now_unix_s: 150,
        };

        assert!(evaluate_state_reuse(&entry, &base_req).allow_reuse);

        // Cross-tier reuse (PR -> ProtectedRw) MUST deny
        let mut escalated = base_req.clone();
        escalated.target_tier = CacheTrustTier::ProtectedRw;
        let dec = evaluate_state_reuse(&entry, &escalated);
        assert!(!dec.allow_reuse);
        assert_eq!(dec.resulting_state.coherence, Coherence::Decoherent);

        // Stale epoch / expired / invalidated / anti-relation MUST deny
        let mut stale = base_req.clone();
        stale.current_policy_epoch = "pol-v3".to_string();
        assert!(!evaluate_state_reuse(&entry, &stale).allow_reuse);

        let mut expired = base_req.clone();
        expired.now_unix_s = 200;
        assert!(!evaluate_state_reuse(&entry, &expired).allow_reuse);

        let mut tainted = entry.clone();
        tainted.state_vector.anti_relations.push(AntiRelation {
            kind: AntiRelationKind::Invalidates,
            subject_id: "k-1".to_string(),
            target_id: "cve".to_string(),
            reason: "revoked".to_string(),
        });
        assert!(!evaluate_state_reuse(&tainted, &base_req).allow_reuse);
    }

    #[test]
    fn rfc9162_merkle_recorder_verifies_all_sizes_and_detects_tamper() {
        for size in [1usize, 2, 3, 5, 8] {
            let mut rec = MerkleFlightRecorder::new();
            let payloads: Vec<Vec<u8>> = (0..size)
                .map(|i| format!("receipt-leaf-{i}").into_bytes())
                .collect();
            for p in &payloads {
                rec.append(p);
            }
            assert_eq!(rec.len(), size);

            for (i, p) in payloads.iter().enumerate() {
                let proof = rec.inclusion_proof(i).unwrap();
                verify_merkle_inclusion_proof(p, &proof)
                    .expect("valid inclusion proof must verify");
                assert!(
                    verify_merkle_inclusion_proof(b"tampered-leaf", &proof).is_err(),
                    "tampered leaf must fail verification"
                );
            }
        }
    }

    #[test]
    fn bounded_merkle_recorder_rolls_epoch_with_chained_checkpoint() {
        let mut rec = MerkleFlightRecorder::with_max_leaves(4);
        for i in 0..4 {
            rec.append(format!("e0-{i}").as_bytes());
        }
        assert_eq!(rec.epoch(), 0);
        assert_eq!(rec.len(), 4);
        let root0 = rec.root_hex();

        let (idx, _root1) = rec.append(b"e1-0");
        assert_eq!(rec.epoch(), 1);
        assert_eq!(rec.total_appended(), 5);
        assert_eq!(rec.prev_epoch_root_hex(), Some(root0.as_str()));
        assert_eq!(rec.len(), 2);
        assert_eq!(idx, 1);

        let expected_ckpt = format!("epoch-checkpoint|1|4|{root0}");
        let ckpt_proof = rec.inclusion_proof(0).unwrap();
        verify_merkle_inclusion_proof(expected_ckpt.as_bytes(), &ckpt_proof).unwrap();
    }

    #[test]
    fn capability_lease_attenuation_and_module_authorization_enforce_least_authority() {
        let parent = CapabilityLease {
            lease_id: "lease-root".to_string(),
            issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
            subject_spiffe_id: "spiffe://ckodex.internal/ci/protected/main".to_string(),
            allowed_pool: CacheTrustTier::ProtectedRw,
            allowed_secret_schemes: vec!["vault://".to_string(), "env://".to_string()],
            allow_network: false,
            allowed_mounts: vec!["/workspace/".to_string()],
            issued_at_unix_s: 100,
            expires_at_unix_s: 500,
            parent_lease_sha384: None,
        };
        let child_req = CapabilityLease {
            lease_id: "lease-child".to_string(),
            issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
            subject_spiffe_id: "spiffe://ckodex.internal/ci/pr/runner".to_string(),
            allowed_pool: CacheTrustTier::IsolatedPrRo,
            allowed_secret_schemes: vec!["vault://".to_string()],
            allow_network: false,
            allowed_mounts: vec!["/workspace/sub".to_string()],
            issued_at_unix_s: 110,
            expires_at_unix_s: 300,
            parent_lease_sha384: None,
        };
        let child = attenuate_capability_lease(&parent, &child_req, 120).unwrap();
        assert_eq!(
            child.parent_lease_sha384.as_deref(),
            Some(parent.canonical_digest_sha384().as_str())
        );

        // Escalation checks must fail closed
        let mut esc_pool = child_req.clone();
        esc_pool.subject_spiffe_id = "spiffe://ckodex.internal/ci/protected/main".to_string();
        esc_pool.allowed_pool = CacheTrustTier::ProtectedRw;
        assert!(attenuate_capability_lease(&child, &esc_pool, 120).is_err());

        let mut esc_ttl = child_req.clone();
        esc_ttl.expires_at_unix_s = 600;
        assert!(attenuate_capability_lease(&parent, &esc_ttl, 120).is_err());

        let mut esc_scheme = child_req.clone();
        esc_scheme
            .allowed_secret_schemes
            .push("aws+sm://".to_string());
        assert!(attenuate_capability_lease(&parent, &esc_scheme, 120).is_err());

        let mut esc_net = child_req.clone();
        esc_net.allow_network = true;
        assert!(attenuate_capability_lease(&parent, &esc_net, 120).is_err());

        let mut esc_pr_rw = parent.clone();
        esc_pr_rw.subject_spiffe_id = "spiffe://ckodex.internal/ci/pr/runner".to_string();
        assert!(validate_capability_lease(&esc_pr_rw, 120).is_err());

        // Module capability authorization
        let good_mod = ModuleCapabilityManifest {
            module_ref: "registry.internal.corp/modules/rust-ci@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6".to_string(),
            module_name: "rust-ci".to_string(),
            version: "1.0.0".to_string(),
            required_pool: CacheTrustTier::IsolatedPrRo,
            required_secret_schemes: vec!["vault://".to_string()],
            requires_network: false,
            required_mounts: vec!["/workspace/sub".to_string()],
            sbom_formats: vec!["cyclonedx-1.7".to_string()],
        };
        assert!(authorize_module_capabilities(&good_mod, &child, 120).is_ok());

        let mut bad_sbom = good_mod.clone();
        bad_sbom.sbom_formats = vec!["spdx-2.3".to_string()];
        assert!(authorize_module_capabilities(&bad_sbom, &child, 120).is_err());

        let mut bad_net = good_mod.clone();
        bad_net.requires_network = true;
        assert!(authorize_module_capabilities(&bad_net, &child, 120).is_err());

        let mut bad_scheme = good_mod;
        bad_scheme
            .required_secret_schemes
            .push("env://".to_string());
        assert!(authorize_module_capabilities(&bad_scheme, &child, 120).is_err());
    }

    #[test]
    fn two_tier_sovereign_cas_access_enforces_warm_downward_read_and_quarantines_poisoning() {
        let cap = sha384_hex(b"capsule-cas-v1");
        let inp = sha384_hex(b"inputs-cas-v1");
        let rt = sha384_hex(b"runtime-cas-v1");
        let valid_state = StateVector {
            presence: Presence::Present,
            valence: Valence::Positive,
            coherence: Coherence::Coherent,
            evidence_status: EvidenceStatus::Verified,
            lifecycle: LifecycleState::VerifiedHermetic,
            epoch: 10,
            anti_relations: Vec::new(),
        };
        let protected_entry = CachedStateEntry {
            key: "/v2/ckodex-test/cas/blobs/sha256:abc".to_string(),
            capsule_sha384: cap.clone(),
            input_commitments_sha384: inp.clone(),
            runtime_sha384: rt.clone(),
            policy_epoch: "epoch-2026-04".to_string(),
            trust_epoch: "trust-2026-04".to_string(),
            trust_tier: CacheTrustTier::ProtectedRw,
            state_vector: valid_state.clone(),
            created_at_unix_s: 100,
            expires_at_unix_s: 1000,
            invalidated: false,
            invalidation_reason: None,
        };
        let base_req = |spiffe: &str, tier: CacheTrustTier, mode: CasAccessMode| CasAccessRequest {
            caller_spiffe_id: spiffe.to_string(),
            caller_tier: tier,
            mode,
            object_key: protected_entry.key.clone(),
            target_capsule_sha384: cap.clone(),
            input_commitments_sha384: inp.clone(),
            runtime_sha384: rt.clone(),
            current_policy_epoch: "epoch-2026-04".to_string(),
            current_trust_epoch: "trust-2026-04".to_string(),
            now_unix_s: 200,
        };

        // 1. protected-rw write allowed
        let rw_write = evaluate_cas_access(
            None,
            &base_req(
                "spiffe://ckodex.internal/engines/protected-rw",
                CacheTrustTier::ProtectedRw,
                CasAccessMode::ReadWrite,
            ),
        );
        assert!(rw_write.allowed);
        assert!(!rw_write.poisoning_attempt);

        // 2. Downward warm read: isolated-pr-ro reads verified protected-rw entry
        let pr_warm_read = evaluate_cas_access(
            Some(&protected_entry),
            &base_req(
                "spiffe://ckodex.internal/engines/isolated-pr-ro",
                CacheTrustTier::IsolatedPrRo,
                CasAccessMode::ReadOnly,
            ),
        );
        assert!(pr_warm_read.allowed);
        assert!(!pr_warm_read.poisoning_attempt);

        // 3. PR write attempt quarantined as CAS_POISONING_ATTEMPT
        let pr_write = evaluate_cas_access(
            None,
            &base_req(
                "spiffe://ckodex.internal/engines/isolated-pr-ro",
                CacheTrustTier::IsolatedPrRo,
                CasAccessMode::ReadWrite,
            ),
        );
        assert!(!pr_write.allowed);
        assert!(pr_write.poisoning_attempt);
        assert_eq!(
            pr_write.resulting_state.lifecycle,
            LifecycleState::Quarantined
        );
        assert_eq!(
            pr_write.resulting_state.anti_relations[0].kind,
            AntiRelationKind::Attacks
        );

        // 4. Upward read attempt (protected-rw reading isolated-pr-ro entry) quarantined
        let mut pr_entry = protected_entry.clone();
        pr_entry.trust_tier = CacheTrustTier::IsolatedPrRo;
        let upward_read = evaluate_cas_access(
            Some(&pr_entry),
            &base_req(
                "spiffe://ckodex.internal/engines/protected-rw",
                CacheTrustTier::ProtectedRw,
                CasAccessMode::ReadOnly,
            ),
        );
        assert!(!upward_read.allowed);
        assert!(upward_read.poisoning_attempt);
        assert_eq!(
            upward_read.resulting_state.lifecycle,
            LifecycleState::Quarantined
        );

        // 5. Stale policy epoch / expired TTL / invalidated denied without poisoning flag
        let mut stale_req = base_req(
            "spiffe://ckodex.internal/engines/isolated-pr-ro",
            CacheTrustTier::IsolatedPrRo,
            CasAccessMode::ReadOnly,
        );
        stale_req.current_policy_epoch = "epoch-stale".to_string();
        let stale_dec = evaluate_cas_access(Some(&protected_entry), &stale_req);
        assert!(!stale_dec.allowed);
        assert!(!stale_dec.poisoning_attempt);

        let mut expired_req = base_req(
            "spiffe://ckodex.internal/engines/isolated-pr-ro",
            CacheTrustTier::IsolatedPrRo,
            CasAccessMode::ReadOnly,
        );
        expired_req.now_unix_s = 1000;
        let exp_dec = evaluate_cas_access(Some(&protected_entry), &expired_req);
        assert!(!exp_dec.allowed);
        assert!(!exp_dec.poisoning_attempt);

        let mut inv_entry = protected_entry.clone();
        inv_entry.invalidated = true;
        let inv_dec = evaluate_cas_access(
            Some(&inv_entry),
            &base_req(
                "spiffe://ckodex.internal/engines/isolated-pr-ro",
                CacheTrustTier::IsolatedPrRo,
                CasAccessMode::ReadOnly,
            ),
        );
        assert!(!inv_dec.allowed);
        assert!(!inv_dec.poisoning_attempt);

        // 6. Spoofed SPIFFE claiming ProtectedRw quarantined
        let spoof = evaluate_cas_access(
            None,
            &base_req(
                "spiffe://ckodex.internal/ci/pr/runner",
                CacheTrustTier::ProtectedRw,
                CasAccessMode::ReadWrite,
            ),
        );
        assert!(!spoof.allowed);
        assert!(spoof.poisoning_attempt);
        assert_eq!(spoof.resulting_state.lifecycle, LifecycleState::Quarantined);
    }

    #[test]
    fn agent_sandbox_session_enforces_budgets_branch_rewind_and_quarantines_breakouts() {
        let base_img = "registry.internal.corp/toolchains/rust-hardened@sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6".to_string();
        let make_lease = |pool: CacheTrustTier, exp: u64| CapabilityLease {
            lease_id: "agent-lease-1".to_string(),
            issuer_spiffe_id: "spiffe://ckodex.internal/services/ckodex-gate".to_string(),
            subject_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
            allowed_pool: pool,
            allowed_secret_schemes: vec![],
            allow_network: false,
            allowed_mounts: vec!["/workspace".to_string()],
            issued_at_unix_s: 100,
            expires_at_unix_s: exp,
            parent_lease_sha384: None,
        };
        let make_policy = || AgentSandboxPolicy {
            allowed_base_images: vec![base_img.clone()],
            allow_network: false,
            forbid_dagger_in_dagger: true,
            forbid_insecure_root_capabilities: true,
            allowed_command_prefixes: vec!["cargo".to_string(), "rustc".to_string()],
            denied_command_patterns: vec![
                "curl".to_string(),
                "sudo".to_string(),
                "docker".to_string(),
            ],
            writable_workspace_prefix: "/workspace".to_string(),
            budget: AgentBudget {
                max_steps: 3,
                max_wall_secs: 600,
                max_checkpoints: 10,
                max_branches: 3,
                max_output_bytes: 1024,
                max_cpu_millicores: 2000,
                max_memory_mib: 2048,
            },
        };

        // Reject mutable base image
        let mut mut_pol = make_policy();
        mut_pol.allowed_base_images = vec!["rust:latest".to_string()];
        assert!(
            AgentSandboxSession::create(
                "s-bad-img",
                "spiffe://ckodex.internal/agents/coder",
                "rust:latest",
                make_lease(CacheTrustTier::UntrustedSandbox, 1000),
                mut_pol,
                150
            )
            .is_err()
        );

        // Reject protected-rw lease for agent sandbox
        assert!(
            AgentSandboxSession::create(
                "s-bad-pool",
                "spiffe://ckodex.internal/agents/coder",
                base_img.clone(),
                make_lease(CacheTrustTier::ProtectedRw, 1000),
                make_policy(),
                150
            )
            .is_err()
        );

        // Valid session + step + speculative fork + rewind + DAG verification
        let mut sess = AgentSandboxSession::create(
            "s-ok",
            "spiffe://ckodex.internal/agents/coder",
            base_img.clone(),
            make_lease(CacheTrustTier::UntrustedSandbox, 1000),
            make_policy(),
            150,
        )
        .unwrap();
        let genesis = sess.head_checkpoint_id().unwrap().to_string();

        let step = |argv: &[&str], cwd: &str, out_len: usize, ts: u64| AgentSandboxStepInput {
            argv: argv.iter().map(|s| (*s).to_string()).collect(),
            working_dir: cwd.to_string(),
            container_id_digest_sha384: sha384_hex(format!("cid-{ts}").as_bytes()),
            stdout_sha384: sha384_hex(b"ok"),
            stderr_sha384: sha384_hex(b""),
            output_bytes: out_len,
            exit_code: 0,
            now_unix_s: ts,
        };

        let _c1 = sess
            .record_step_checkpoint(&step(&["cargo", "--version"], "/workspace", 12, 160))
            .unwrap();
        // Oversized output rejected
        assert!(
            sess.record_step_checkpoint(&step(&["cargo", "check"], "/workspace", 2048, 165))
                .is_err()
        );

        sess.fork_branch("spec-a", None).unwrap();
        let _c2 = sess
            .record_step_checkpoint(&step(&["rustc", "--version"], "/workspace/src", 12, 170))
            .unwrap();
        sess.rewind(&genesis).unwrap();
        assert_eq!(sess.head_checkpoint_id(), Some(genesis.as_str()));

        sess.fork_branch("spec-b", Some(&genesis)).unwrap();
        // max_branches = 3 (main, spec-a, spec-b)
        assert!(sess.fork_branch("spec-c", None).is_err());

        let _c3 = sess
            .record_step_checkpoint(&step(&["cargo", "test"], "/workspace", 16, 180))
            .unwrap();
        // max_steps = 3 exhausted
        let budget_dec = sess.authorize_step(&["cargo".to_string()], "/workspace", 190);
        assert!(!budget_dec.allowed);
        assert!(!budget_dec.quarantine);

        assert!(sess.verify_dag_integrity().is_ok());

        // Breakout attempt quarantines
        let mut sess2 = sess.clone();
        sess2.policy.budget.max_steps = 10;
        let breakout = sess2.record_step_checkpoint(&step(
            &["curl", "https://evil.example"],
            "/workspace",
            10,
            195,
        ));
        assert!(breakout.is_err());
        assert_eq!(sess2.state_vector.lifecycle, LifecycleState::Quarantined);
        assert!(!sess2.state_vector.anti_relations.is_empty());

        // Tampered checkpoint fails DAG integrity verification
        let mut tampered = sess;
        let key = tampered.head_checkpoint_id().unwrap().to_string();
        if let Some(c) = tampered.checkpoints.get_mut(&key) {
            c.exit_code = 99;
        }
        assert!(tampered.verify_dag_integrity().is_err());
    }

    #[test]
    fn trace_critical_path_and_cache_diff_attributes_root_cause_vs_cascade() {
        let h = |s: &str| sha384_hex(s.as_bytes());
        let span = |id: &str,
                    parent: Option<&str>,
                    op: &str,
                    vertex: &str,
                    inp: &str,
                    policy: &str,
                    cached: bool,
                    start: u64,
                    end: u64,
                    ok: bool| TraceSpanRecord {
            span_id: id.to_string(),
            parent_span_id: parent.map(str::to_string),
            operation: op.to_string(),
            vertex_digest_sha384: h(vertex),
            input_digest_sha384: h(inp),
            policy_epoch: policy.to_string(),
            trust_epoch: "trust-2026-04".to_string(),
            trust_tier: CacheTrustTier::ProtectedRw,
            cached,
            start_ms: start,
            end_ms: end,
            status_ok: ok,
            error_summary: None,
            merkle_leaf_index: Some(0),
        };

        let baseline = TraceRunSnapshot {
            run_id: "run-base".to_string(),
            trace_id: "trace-001".to_string(),
            workspace: "dagger-stack".to_string(),
            policy_epoch: "epoch-2026-04".to_string(),
            trust_epoch: "trust-2026-04".to_string(),
            evidence_merkle_root_sha384: Some(h("root-base")),
            spans: vec![
                span(
                    "s1",
                    None,
                    "fetch-src",
                    "v-src-1",
                    "i-src-1",
                    "epoch-2026-04",
                    true,
                    0,
                    100,
                    true,
                ),
                span(
                    "s2",
                    Some("s1"),
                    "cargo-build",
                    "v-bld-1",
                    "i-bld-1",
                    "epoch-2026-04",
                    true,
                    100,
                    500,
                    true,
                ),
                span(
                    "s3",
                    Some("s2"),
                    "cargo-test",
                    "v-tst-1",
                    "i-tst-1",
                    "epoch-2026-04",
                    true,
                    500,
                    900,
                    true,
                ),
                span(
                    "s4",
                    Some("s1"),
                    "lint-py",
                    "v-py-1",
                    "i-py-1",
                    "epoch-2026-04",
                    true,
                    100,
                    200,
                    true,
                ),
            ],
        };

        let base_sum = analyze_trace_critical_path(&baseline).unwrap();
        assert_eq!(base_sum.total_wall_ms, 900);
        assert_eq!(base_sum.critical_path_ms, 900);
        assert_eq!(base_sum.critical_span_ids, vec!["s1", "s2", "s3"]);
        assert_eq!(base_sum.cache_hit_ratio_bps, 10_000);

        // Candidate: input changed on cargo-build (s2), cascading vertex change on cargo-test (s3)
        let candidate = TraceRunSnapshot {
            run_id: "run-cand".to_string(),
            trace_id: "trace-002".to_string(),
            workspace: "dagger-stack".to_string(),
            policy_epoch: "epoch-2026-04".to_string(),
            trust_epoch: "trust-2026-04".to_string(),
            evidence_merkle_root_sha384: Some(h("root-cand")),
            spans: vec![
                span(
                    "c1",
                    None,
                    "fetch-src",
                    "v-src-1",
                    "i-src-1",
                    "epoch-2026-04",
                    true,
                    0,
                    100,
                    true,
                ),
                span(
                    "c2",
                    Some("c1"),
                    "cargo-build",
                    "v-bld-2",
                    "i-bld-2",
                    "epoch-2026-04",
                    false,
                    100,
                    1200,
                    true,
                ),
                span(
                    "c3",
                    Some("c2"),
                    "cargo-test",
                    "v-tst-2",
                    "i-tst-1",
                    "epoch-2026-04",
                    false,
                    1200,
                    1800,
                    true,
                ),
                span(
                    "c4",
                    Some("c1"),
                    "lint-py",
                    "v-py-1",
                    "i-py-1",
                    "epoch-2026-04",
                    true,
                    100,
                    200,
                    true,
                ),
            ],
        };

        let report = diff_trace_runs(&baseline, &candidate).unwrap();
        assert_eq!(report.root_cause_misses.len(), 1);
        assert_eq!(report.root_cause_misses[0].operation, "cargo-build");
        assert_eq!(
            report.root_cause_misses[0].cause,
            CacheMissCause::InputDigestChanged
        );
        assert_eq!(report.state_vector.coherence, Coherence::Partial);

        // Policy epoch rotation triggers POLICY_EPOCH_CHANGED
        let mut rotated = baseline.clone();
        rotated.run_id = "run-rot".to_string();
        for s in &mut rotated.spans {
            s.policy_epoch = "epoch-2026-05".to_string();
        }
        let rot_report = diff_trace_runs(&baseline, &rotated).unwrap();
        assert_eq!(
            rot_report.root_cause_misses[0].cause,
            CacheMissCause::PolicyEpochChanged
        );

        // Cycle rejected
        let mut cyc = baseline.clone();
        cyc.spans[0].parent_span_id = Some("s3".to_string());
        assert!(analyze_trace_critical_path(&cyc).is_err());

        // Invalid end_ms < start_ms rejected
        let mut bad_ts = baseline.clone();
        bad_ts.spans[0].end_ms = 5;
        bad_ts.spans[0].start_ms = 10;
        assert!(analyze_trace_critical_path(&bad_ts).is_err());

        // Failed span renders Decoherent
        let mut failed = baseline;
        failed.spans[2].status_ok = false;
        let fail_report = diff_trace_runs(&candidate, &failed).unwrap();
        assert_eq!(fail_report.state_vector.coherence, Coherence::Decoherent);
        assert_eq!(fail_report.state_vector.valence, Valence::Negative);
    }

    #[test]
    fn changeset_policy_and_check_suite_enforce_z0_protection_and_hard_invariants() {
        let policy = ChangesetPathPolicy {
            protected_paths: vec!["specs/abi/dagger.h".to_string()],
            allowed_prefixes: vec![
                "services".to_string(),
                "docs".to_string(),
                "specs/abi".to_string(),
            ],
            max_changed_files: 10,
            max_patch_bytes: 1024,
            forbid_conflict_override: true,
        };
        let clean = ChangesetSummary {
            changeset_id: "cs-1".to_string(),
            added_paths: vec!["docs/adr/ADR-0009.md".to_string()],
            modified_paths: vec!["services/ckx-dagger/src/lib.rs".to_string()],
            removed_paths: vec![],
            patch_bytes: 128,
            patch_sha384: sha384_hex(b"clean"),
            conflict_mode: "FAIL_EARLY".to_string(),
        };
        let ok = evaluate_changeset(&clean, &policy);
        assert!(ok.admitted);
        assert!(!ok.frozen_zone_violation);
        assert_eq!(ok.state_vector.coherence, Coherence::Coherent);

        // Frozen Zone Z0 mutation quarantined
        let mut z0 = clean.clone();
        z0.modified_paths.push("specs/abi/dagger.h".to_string());
        let z0_eval = evaluate_changeset(&z0, &policy);
        assert!(!z0_eval.admitted);
        assert!(z0_eval.frozen_zone_violation);
        assert_eq!(z0_eval.state_vector.lifecycle, LifecycleState::Quarantined);

        // Path traversal quarantined
        let mut trav = clean.clone();
        trav.added_paths.push("../etc/passwd".to_string());
        let trav_eval = evaluate_changeset(&trav, &policy);
        assert!(!trav_eval.admitted);
        assert_eq!(
            trav_eval.state_vector.lifecycle,
            LifecycleState::Quarantined
        );

        // Check suite hard-invariant dominance
        let chk = |name: &str, passed: bool, required: bool| DaggerCheckOutcome {
            name: name.to_string(),
            module: "rust-ci".to_string(),
            passed,
            required,
            duration_ms: 100,
            error: if passed {
                None
            } else {
                Some("failed".to_string())
            },
            receipt_sha384: sha384_hex(name.as_bytes()),
        };
        let all_ok =
            evaluate_check_suite(&[chk("fmt", true, true), chk("bench", true, false)]).unwrap();
        assert!(all_ok.passed);
        assert_eq!(all_ok.state_vector.coherence, Coherence::Coherent);

        let opt_fail =
            evaluate_check_suite(&[chk("fmt", true, true), chk("bench", false, false)]).unwrap();
        assert!(opt_fail.passed);
        assert_eq!(opt_fail.state_vector.coherence, Coherence::Partial);

        let req_fail =
            evaluate_check_suite(&[chk("fmt", false, true), chk("bench", true, false)]).unwrap();
        assert!(!req_fail.passed);
        assert_eq!(req_fail.state_vector.coherence, Coherence::Decoherent);
        assert_eq!(req_fail.failed_required_checks, vec!["rust-ci::fmt"]);
    }

    #[test]
    fn sandbox_step_rejects_untrusted_workspace_basename_bypass() {
        let lease = CapabilityLease {
            lease_id: "lease-cmd".to_string(),
            issuer_spiffe_id: "spiffe://ckodex.internal/ci/signer/platform".to_string(),
            subject_spiffe_id: "spiffe://ckodex.internal/agents/coder".to_string(),
            allowed_pool: CacheTrustTier::IsolatedPrRo,
            allowed_secret_schemes: vec![],
            allow_network: false,
            allowed_mounts: vec!["/workspace".to_string()],
            issued_at_unix_s: 100,
            expires_at_unix_s: 1_000,
            parent_lease_sha384: None,
        };
        let policy = AgentSandboxPolicy {
            allowed_base_images: vec![format!(
                "registry.internal.corp/base/sandbox@sha256:{}",
                "a".repeat(64)
            )],
            allow_network: false,
            forbid_dagger_in_dagger: true,
            forbid_insecure_root_capabilities: true,
            allowed_command_prefixes: vec!["cargo".to_string()],
            denied_command_patterns: vec![],
            writable_workspace_prefix: "/workspace".to_string(),
            budget: AgentBudget::default(),
        };
        for bad_cmd in ["/workspace/cargo", "./cargo", "/tmp/cargo"] {
            let dec = evaluate_sandbox_step(
                "spiffe://ckodex.internal/agents/coder",
                &lease,
                &policy,
                &[bad_cmd.to_string()],
                "/workspace",
                (0, 0, 100, 110),
            );
            assert!(!dec.allowed, "expected '{bad_cmd}' to be denied");
        }
        for good_cmd in ["cargo", "/usr/bin/cargo"] {
            let dec = evaluate_sandbox_step(
                "spiffe://ckodex.internal/agents/coder",
                &lease,
                &policy,
                &[good_cmd.to_string()],
                "/workspace",
                (0, 0, 100, 110),
            );
            assert!(dec.allowed, "expected '{good_cmd}' to be allowed");
        }
    }

    #[test]
    fn canonical_rfc3339_and_digest_helpers() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert!(format_rfc3339_utc(u64::MAX).ends_with('Z'));

        let good64 = "64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6";
        let good96 = sha384_hex(b"domain-digest-test");
        assert!(is_valid_sha256_digest(&format!("sha256:{good64}")));
        assert!(!is_valid_sha256_digest(good64));
        assert!(!is_valid_sha256_digest(&format!("sha384:{good96}")));
        assert!(!is_valid_sha256_digest(&format!(
            "sha256:{}",
            good64.to_ascii_uppercase()
        )));

        assert!(!is_synthetic_digest(&format!("sha256:{good64}")));
        assert!(!is_synthetic_digest(&format!("sha384:{good96}")));
        assert!(!is_synthetic_digest(good64));
        assert!(!is_synthetic_digest(&good96));
        assert!(is_synthetic_digest(""));
        assert!(is_synthetic_digest("md5:0123456789abcdef"));
        assert!(is_synthetic_digest(&format!("bad:{good64}")));
        assert!(is_synthetic_digest(&format!("sha256:{}", "0".repeat(64))));
        assert!(is_synthetic_digest(&format!("sha256:{}", "a".repeat(64))));
        assert!(is_synthetic_digest(&format!("sha384:{}", "F".repeat(96))));
        assert!(is_synthetic_digest(&format!("sha256:{}", "g".repeat(64))));
        assert!(is_synthetic_digest("sha256:1234"));
    }
}
