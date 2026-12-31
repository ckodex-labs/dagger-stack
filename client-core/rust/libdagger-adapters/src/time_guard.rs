#![forbid(unsafe_code)]
//! CNSA 2.0 Sovereign Strict cryptographic adapter for `libdagger_domain::time_guard`.
//!
//! Uses FIPS 204 `ML-DSA-87` (domain-separated contexts `<= 255` B, SHA-384 pinned
//! `trusted-root.json`) and AWS-LC FIPS 4.3.0 (NIST CMVP #5596 static, OE applicability under audit) `aws_lc_rs::hmac` (`HMAC-SHA384`,
//! constant-time verification).

use aws_lc_rs::hmac::{HMAC_SHA384, Key, sign as hmac_sign, verify as hmac_verify};
use libdagger_domain::{
    ClockGuard, DomainError, ReplayCache, SnapshotError, TIME_GUARD_DOMAIN, TimeRejectReason,
    TimeSecurityError, UtcTimestamp, canonical_timestamp_bytes, check_clock_skew, sha384_hex,
};
use zeroize::Zeroizing;

use crate::receipt::{MLDSA87_SIG_LEN, MlDsa87Signer, validate_trusted_root_structured};

/// Domain separation context for `ML-DSA-87` signed timestamps.
pub const TIMESTAMP_MLDSA87_CONTEXT: &[u8] = b"ckodex.libdagger.timestamp.v1";

/// Domain separation context for `HMAC-SHA384` authenticated `RCv1` replay snapshots.
pub const SNAPSHOT_HMAC_CONTEXT: &[u8] = b"ckodex.libdagger.replay-snapshot.v1";

/// Fixed byte length of an `HMAC-SHA384` tag.
pub const HMAC_SHA384_TAG_LEN: usize = 48;

fn mac_input(context: &[u8], payload: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(context.len() + 1 + payload.len()));
    buf.extend_from_slice(context);
    buf.push(0x00);
    buf.extend_from_slice(payload);
    buf
}

/// Computes an `HMAC-SHA384` tag using FIPS 140-3 `aws-lc-rs`.
#[must_use]
pub fn sign_hmac_sha384(key: &[u8], msg: &[u8]) -> [u8; HMAC_SHA384_TAG_LEN] {
    let k = Key::new(HMAC_SHA384, key);
    let tag = hmac_sign(&k, msg);
    let mut out = [0u8; HMAC_SHA384_TAG_LEN];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Constant-time `HMAC-SHA384` verification. Empty keys and wrong-length tags fail closed.
#[must_use]
pub fn verify_hmac_sha384(key: &[u8], msg: &[u8], tag: &[u8]) -> bool {
    if key.is_empty() || tag.len() != HMAC_SHA384_TAG_LEN {
        return false;
    }
    let k = Key::new(HMAC_SHA384, key);
    hmac_verify(&k, msg, tag).is_ok()
}

/// Serializes `ReplayCache` into canonical `RCv1` bytes suffixed with a 48-byte `HMAC-SHA384` tag.
pub fn to_authenticated_snapshot(
    cache: &ReplayCache,
    mac_key: &[u8],
) -> Result<Vec<u8>, SnapshotError> {
    if mac_key.is_empty() {
        return Err(SnapshotError::AuthenticationFailed);
    }
    let mut raw = cache.to_bytes()?;
    let input = mac_input(SNAPSHOT_HMAC_CONTEXT, &raw);
    let tag = sign_hmac_sha384(mac_key, &input);
    raw.extend_from_slice(&tag);
    Ok(raw)
}

/// Verifies the trailing 48-byte `HMAC-SHA384` tag in constant time BEFORE decoding `RCv1`.
pub fn from_authenticated_snapshot(
    bytes: &[u8],
    mac_key: &[u8],
) -> Result<ReplayCache, SnapshotError> {
    if mac_key.is_empty() || bytes.len() < HMAC_SHA384_TAG_LEN {
        return Err(SnapshotError::AuthenticationFailed);
    }
    let split = bytes.len() - HMAC_SHA384_TAG_LEN;
    let (payload, tag) = bytes.split_at(split);
    let input = mac_input(SNAPSHOT_HMAC_CONTEXT, payload);
    if !verify_hmac_sha384(mac_key, &input, tag) {
        return Err(SnapshotError::AuthenticationFailed);
    }
    ReplayCache::from_bytes(payload)
}

/// CNSA 2.0 signed-timestamp envelope (`ML-DSA-87`, optional co-authenticated `HMAC-SHA384`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTimestampEnvelope {
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    pub issued_at: UtcTimestamp,
    pub nonce: [u8; 16],
    pub verifying_key_hex: String,
    pub mldsa87_sig: Vec<u8>,
    pub hmac_sha384_tag: Option<Vec<u8>>,
}

/// Signs canonical UTC timestamp bytes with `ML-DSA-87` and an optional `HMAC-SHA384` co-tag.
pub fn sign_timestamp_envelope(
    signer: &MlDsa87Signer,
    mac_key: Option<&[u8]>,
    issuer: &[u8],
    subject: &[u8],
    issued_at: UtcTimestamp,
    nonce: [u8; 16],
) -> Result<SignedTimestampEnvelope, DomainError> {
    let msg = canonical_timestamp_bytes(TIME_GUARD_DOMAIN, issuer, subject, issued_at, &nonce)
        .map_err(|_| DomainError::InvalidArgument("invalid timestamp envelope fields".into()))?;
    let sig = signer.sign_with_context(&msg, TIMESTAMP_MLDSA87_CONTEXT)?;
    let hmac_sha384_tag = mac_key.map(|k| sign_hmac_sha384(k, &msg).to_vec());
    Ok(SignedTimestampEnvelope {
        issuer: issuer.to_vec(),
        subject: subject.to_vec(),
        issued_at,
        nonce,
        verifying_key_hex: signer.verifying_key_hex(),
        mldsa87_sig: sig,
        hmac_sha384_tag,
    })
}

/// CNSA 2.0 timestamp verifier combining pinned `ML-DSA-87`, optional `HMAC-SHA384`
/// (both required via non-short-circuit `&` when configured), skew window, monotonic
/// `ClockGuard`, and bounded `ReplayCache`.
pub struct Cnsa2TimestampVerifier<'a> {
    pub trusted_root_bytes: &'a [u8],
    pub mac_key: Option<&'a [u8]>,
    pub clock: &'a ClockGuard,
    pub replay: &'a ReplayCache,
}

impl Cnsa2TimestampVerifier<'_> {
    /// Internal verification exposing structured `TimeRejectReason` strictly for private audit logs.
    pub fn verify_inner(
        &self,
        env: &SignedTimestampEnvelope,
        now: UtcTimestamp,
    ) -> Result<(), TimeRejectReason> {
        let root_str = std::str::from_utf8(self.trusted_root_bytes)
            .map_err(|_| TimeRejectReason::Malformed)?;
        let signers = validate_trusted_root_structured(root_str)
            .map_err(|_| TimeRejectReason::BadSignature)?;
        let pk = hex::decode(&env.verifying_key_hex).map_err(|_| TimeRejectReason::Malformed)?;
        let pk_sha384 = sha384_hex(&pk);
        let pinned = signers.iter().any(|s| {
            s.algorithm == "ML-DSA-87" && s.verifying_key_sha384.eq_ignore_ascii_case(&pk_sha384)
        });
        let msg = canonical_timestamp_bytes(
            TIME_GUARD_DOMAIN,
            &env.issuer,
            &env.subject,
            env.issued_at,
            &env.nonce,
        )?;
        let sig_ok = pinned
            && env.mldsa87_sig.len() == MLDSA87_SIG_LEN
            && MlDsa87Signer::verify_with_context(
                &pk,
                &msg,
                TIMESTAMP_MLDSA87_CONTEXT,
                &env.mldsa87_sig,
            )
            .is_ok();
        let mac_ok = match self.mac_key {
            Some(k) => env
                .hmac_sha384_tag
                .as_deref()
                .is_some_and(|tag| verify_hmac_sha384(k, &msg, tag)),
            None => true,
        };
        if !(sig_ok & mac_ok) {
            return Err(TimeRejectReason::BadSignature);
        }
        check_clock_skew(env.issued_at, now)?;
        self.replay
            .check_and_insert(env.nonce, env.issued_at.as_second(), now.as_second())?;
        self.clock.check_and_advance(now)
    }

    /// Public entry point: every failure collapses to `TimeSecurityError::Rejected`.
    pub fn verify(
        &self,
        env: &SignedTimestampEnvelope,
        now: UtcTimestamp,
        audit_sink: Option<&dyn Fn(TimeRejectReason)>,
    ) -> Result<(), TimeSecurityError> {
        self.verify_inner(env, now).map_err(|reason| {
            if let Some(sink) = audit_sink {
                sink(reason);
            }
            TimeSecurityError::Rejected
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libdagger_domain::MAX_CLOCK_SKEW_SECS;
    use serde_json::json;

    const NOW: i64 = 1_800_000_000;
    const MAC_KEY: &[u8] = b"ckodex-cnsa2-hmac-sha384-test-key-48-bytes-long!";

    fn ts(s: i64) -> UtcTimestamp {
        UtcTimestamp::from_second(s).unwrap()
    }

    fn trusted_root_for(signer: &MlDsa87Signer) -> Vec<u8> {
        let pk_raw = hex::decode(signer.verifying_key_hex()).unwrap();
        let doc = json!({
            "offlineOnly": true,
            "tufRequired": false,
            "tlogs": [{ "baseUrl": "https://rekor.internal.corp", "hashAlgorithm": "SHA2_384" }],
            "trustedSigners": [{
                "id": "spiffe://ckodex.internal/ci/signer/time-guard",
                "algorithm": "ML-DSA-87",
                "verifyingKeySha384": sha384_hex(&pk_raw)
            }]
        });
        serde_json::to_vec(&doc).unwrap()
    }

    #[test]
    fn mldsa87_and_hmac_sha384_timestamp_verifier_enforces_all_checks() {
        let signer = MlDsa87Signer::from_seed([0x77; 32]);
        let root = trusted_root_for(&signer);
        let clock = ClockGuard::new(ts(NOW));
        let replay = ReplayCache::new();
        let verifier = Cnsa2TimestampVerifier {
            trusted_root_bytes: &root,
            mac_key: Some(MAC_KEY),
            clock: &clock,
            replay: &replay,
        };

        let env = sign_timestamp_envelope(
            &signer,
            Some(MAC_KEY),
            b"spiffe://ckodex.internal/ci/signer/time-guard",
            b"lease-001",
            ts(NOW),
            [1; 16],
        )
        .unwrap();
        assert_eq!(verifier.verify_inner(&env, ts(NOW)), Ok(()));
        // Replayed nonce rejected
        assert_eq!(
            verifier.verify_inner(&env, ts(NOW)),
            Err(TimeRejectReason::Replay)
        );

        // Tampered timestamp / issuer / stripped PQ sig / stripped MAC / rogue signer fail closed
        let mut bad_ts = env.clone();
        bad_ts.nonce = [2; 16];
        bad_ts.issued_at = ts(NOW + 1);
        assert_eq!(
            verifier.verify_inner(&bad_ts, ts(NOW)),
            Err(TimeRejectReason::BadSignature)
        );
        let mut no_pq = env.clone();
        no_pq.nonce = [3; 16];
        no_pq.mldsa87_sig.clear();
        assert_eq!(
            verifier.verify_inner(&no_pq, ts(NOW)),
            Err(TimeRejectReason::BadSignature)
        );
        let mut no_mac = env.clone();
        no_mac.nonce = [4; 16];
        no_mac.hmac_sha384_tag = None;
        assert_eq!(
            verifier.verify_inner(&no_mac, ts(NOW)),
            Err(TimeRejectReason::BadSignature)
        );
        let rogue = MlDsa87Signer::from_seed([0x99; 32]);
        let rogue_env = sign_timestamp_envelope(
            &rogue,
            Some(MAC_KEY),
            b"spiffe://ckodex.internal/ci/signer/time-guard",
            b"lease-001",
            ts(NOW),
            [5; 16],
        )
        .unwrap();
        assert_eq!(
            verifier.verify_inner(&rogue_env, ts(NOW)),
            Err(TimeRejectReason::BadSignature)
        );

        // Skew and rollback collapse to identical opaque caller error
        let skewed_env = sign_timestamp_envelope(
            &signer,
            Some(MAC_KEY),
            b"spiffe://ckodex.internal/ci/signer/time-guard",
            b"lease-001",
            ts(NOW - MAX_CLOCK_SKEW_SECS - 1),
            [6; 16],
        )
        .unwrap();
        let e1 = verifier.verify(&no_pq, ts(NOW), None).unwrap_err();
        let e2 = verifier.verify(&skewed_env, ts(NOW), None).unwrap_err();
        let e3 = verifier.verify(&env, ts(NOW - 5), None).unwrap_err();
        assert_eq!(e1, TimeSecurityError::Rejected);
        assert_eq!(e1, e2);
        assert_eq!(e2, e3);
    }

    #[test]
    fn authenticated_replay_snapshot_verifies_and_rejects_tamper() {
        let cache = ReplayCache::with_max_entries(8);
        cache.check_and_insert([1; 16], NOW, NOW).unwrap();
        cache.check_and_insert([2; 16], NOW, NOW).unwrap();

        let blob = to_authenticated_snapshot(&cache, MAC_KEY).unwrap();
        let restored = from_authenticated_snapshot(&blob, MAC_KEY).unwrap();
        assert_eq!(restored.len(), 2);

        let mut bad_payload = blob.clone();
        bad_payload[0] ^= 0x01;
        assert_eq!(
            from_authenticated_snapshot(&bad_payload, MAC_KEY).err(),
            Some(SnapshotError::AuthenticationFailed)
        );
        let mut bad_tag = blob.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert_eq!(
            from_authenticated_snapshot(&bad_tag, MAC_KEY).err(),
            Some(SnapshotError::AuthenticationFailed)
        );
        assert_eq!(
            from_authenticated_snapshot(&blob, b"wrong-key").err(),
            Some(SnapshotError::AuthenticationFailed)
        );
    }

    #[test]
    fn replay_does_not_advance_clock_guard_high_water_mark() {
        let signer = MlDsa87Signer::from_seed([0x51; 32]);
        let root = trusted_root_for(&signer);
        let clock = ClockGuard::new(ts(NOW));
        let replay = ReplayCache::with_max_entries(8);
        let verifier = Cnsa2TimestampVerifier {
            trusted_root_bytes: &root,
            mac_key: Some(MAC_KEY),
            clock: &clock,
            replay: &replay,
        };
        let env = sign_timestamp_envelope(
            &signer,
            Some(MAC_KEY),
            b"spiffe://ckodex.internal/ci/signer/time-guard",
            b"lease-replay",
            ts(NOW),
            [0xAA; 16],
        )
        .unwrap();
        assert_eq!(verifier.verify_inner(&env, ts(NOW)), Ok(()));
        // Replay at NOW + 100s fails and MUST NOT advance high-water to NOW + 100s
        assert_eq!(
            verifier.verify_inner(&env, ts(NOW + 100)),
            Err(TimeRejectReason::Replay)
        );
        // Fresh envelope at NOW + 50s succeeds because high-water remained at NOW
        let fresh = sign_timestamp_envelope(
            &signer,
            Some(MAC_KEY),
            b"spiffe://ckodex.internal/ci/signer/time-guard",
            b"lease-fresh",
            ts(NOW + 50),
            [0xBB; 16],
        )
        .unwrap();
        assert_eq!(verifier.verify_inner(&fresh, ts(NOW + 50)), Ok(()));
    }
}
