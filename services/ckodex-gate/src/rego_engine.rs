#![forbid(unsafe_code)]
//! Embedded Microsoft `regorus` Rego Policy Evaluator (Zone `Z3`).
//!
//! Embeds the exact Zone `Z0` frozen policy modules (`fips_crypto.rego`,
//! `zone_boundaries.rego`, `supply_chain.rego`, `leased_scope.rego`) in-process using
//! `regorus 0.15.0` (no external `opa` subprocess required; WASM-compatible).
//!
//! Note: if `dagger-stack` later consolidates onto `ckodex-rego`, follow
//! `ckodex-libcontainer`'s single-wrapper pattern (`ckodex-rego-engine::compile_bundle`)
//! so direct `regorus` imports stay isolated behind one crate wrapper.

use std::cell::RefCell;

use libdagger_domain::DomainError;
use regorus::Engine;

const FIPS_CRYPTO_REGO: &str = include_str!("../../../specs/policy/fips_crypto.rego");
const ZONE_BOUNDARIES_REGO: &str = include_str!("../../../specs/policy/zone_boundaries.rego");
const SUPPLY_CHAIN_REGO: &str = include_str!("../../../specs/policy/supply_chain.rego");
const LEASED_SCOPE_REGO: &str = include_str!("../../../specs/policy/leased_scope.rego");

fn build_configured_engine() -> Result<Engine, DomainError> {
    let mut engine = Engine::new();
    engine
        .add_policy(
            "specs/policy/fips_crypto.rego".to_string(),
            FIPS_CRYPTO_REGO.to_string(),
        )
        .map_err(|e| DomainError::Io(format!("regorus load fips_crypto.rego: {e}")))?;
    engine
        .add_policy(
            "specs/policy/zone_boundaries.rego".to_string(),
            ZONE_BOUNDARIES_REGO.to_string(),
        )
        .map_err(|e| DomainError::Io(format!("regorus load zone_boundaries.rego: {e}")))?;
    engine
        .add_policy(
            "specs/policy/supply_chain.rego".to_string(),
            SUPPLY_CHAIN_REGO.to_string(),
        )
        .map_err(|e| DomainError::Io(format!("regorus load supply_chain.rego: {e}")))?;
    engine
        .add_policy(
            "specs/policy/leased_scope.rego".to_string(),
            LEASED_SCOPE_REGO.to_string(),
        )
        .map_err(|e| DomainError::Io(format!("regorus load leased_scope.rego: {e}")))?;
    Ok(engine)
}

thread_local! {
    static LOCAL_ENGINE: RefCell<Option<Engine>> = const { RefCell::new(None) };
}

/// Embedded Microsoft `regorus` evaluator executing Zone `Z0` Rego rules in-process.
#[derive(Debug, Default, Clone, Copy)]
pub struct EmbeddedPolicyEngine;

impl EmbeddedPolicyEngine {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    pub fn evaluate_rule(
        &self,
        rule_path: &str,
        input_json: &str,
    ) -> Result<Vec<String>, DomainError> {
        LOCAL_ENGINE.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                *slot = Some(build_configured_engine()?);
            }
            let Some(engine) = slot.as_mut() else {
                return Err(DomainError::Io(
                    "regorus engine failed to initialize".to_string(),
                ));
            };
            engine.set_input_json(input_json).map_err(|e| {
                DomainError::InvalidArgument(format!("invalid Rego input JSON: {e}"))
            })?;
            let val = engine
                .eval_rule(rule_path.to_string())
                .map_err(|e| DomainError::Io(format!("regorus eval '{rule_path}' failed: {e}")))?;
            let set = val.as_set().map_err(|e| {
                DomainError::Io(format!(
                    "regorus rule '{rule_path}' did not yield a set: {e}"
                ))
            })?;
            let mut denies = Vec::with_capacity(set.len());
            for item in set.iter() {
                let msg = item
                    .as_string()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|_| item.to_string());
                denies.push(msg);
            }
            denies.sort();
            Ok(denies)
        })
    }

    pub fn evaluate_fips_crypto(&self, input_json: &str) -> Result<Vec<String>, DomainError> {
        self.evaluate_rule("data.ckodex.monorepo.crypto.deny", input_json)
    }

    pub fn evaluate_zone_boundaries(&self, input_json: &str) -> Result<Vec<String>, DomainError> {
        self.evaluate_rule("data.ckodex.monorepo.zones.deny", input_json)
    }

    pub fn evaluate_supply_chain(&self, input_json: &str) -> Result<Vec<String>, DomainError> {
        self.evaluate_rule("data.ckodex.monorepo.supply_chain.deny", input_json)
    }

    pub fn evaluate_leased_scope(&self, input_json: &str) -> Result<Vec<String>, DomainError> {
        self.evaluate_rule("data.ckodex.monorepo.leased_scope.deny", input_json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_CRYPTO_JSON: &str = r#"{
        "zone": "Z2-client-core",
        "tls_version": "TLSv1.3",
        "tls_ciphers": ["TLS_AES_256_GCM_SHA384"],
        "kex_groups": ["MLKEM1024", "SecP384r1MLKEM1024"],
        "signature_entries": [
            {"algorithm": "ML-DSA-87", "usage": "receipt_signing"},
            {
                "algorithm": "ES384",
                "usage": "x509_or_oidc_transitional",
                "derogation": {
                    "authority": "CKODEX Security Architecture Board",
                    "expiry": "2027-12-31T00:00:00Z",
                    "compensating_controls": ["ML-DSA-87 receipt dual-signing"]
                }
            }
        ],
        "hash_algorithms": ["SHA-384", "SHA-512", "HKDF-SHA384"],
        "dependencies": ["aws-lc-rs", "rustls"],
        "fips_post_verified": true,
        "fips_version": 30000
    }"#;

    #[test]
    fn regorus_matches_opa_on_cnsa2_crypto_zone_boundaries_and_cyclonedx_1_7() {
        let eng = EmbeddedPolicyEngine::new();

        // 1. CNSA 2.0 crypto
        assert!(
            eng.evaluate_fips_crypto(VALID_CRYPTO_JSON)
                .unwrap()
                .is_empty()
        );
        let tls12 = VALID_CRYPTO_JSON.replace("\"TLSv1.3\"", "\"TLSv1.2\"");
        assert!(
            eng.evaluate_fips_crypto(&tls12)
                .unwrap()
                .iter()
                .any(|m| m.contains("FORBIDDEN_TLS_VERSION"))
        );
        let x25519 = VALID_CRYPTO_JSON.replace("SecP384r1MLKEM1024", "X25519MLKEM768");
        assert!(
            eng.evaluate_fips_crypto(&x25519)
                .unwrap()
                .iter()
                .any(|m| m.contains("FORBIDDEN_KEX_GROUP"))
        );
        let sha256 = VALID_CRYPTO_JSON.replace("\"SHA-384\"", "\"SHA-256\"");
        assert!(
            eng.evaluate_fips_crypto(&sha256)
                .unwrap()
                .iter()
                .any(|m| m.contains("FORBIDDEN_HASH"))
        );

        // 2. Zone boundaries + SPIFFE escalation
        let good_zone = r#"{
            "build_graph": {"edges": [{"source_zone": "Z3-sdks-services", "target_zone": "Z2-client-core"}]},
            "signing_claims": [{"zone": "Z3-sdks-services", "spiffe_id": "spiffe://ckodex.internal/ci/signer/apps"}]
        }"#;
        assert!(eng.evaluate_zone_boundaries(good_zone).unwrap().is_empty());

        let bad_zone = r#"{
            "build_graph": {"edges": [{"source_zone": "Z2-client-core", "target_zone": "Z3-sdks-services"}]},
            "signing_claims": [{"zone": "Z3-sdks-services", "spiffe_id": "spiffe://ckodex.internal/ci/signer/runtime"}]
        }"#;
        let z_denies = eng.evaluate_zone_boundaries(bad_zone).unwrap();
        assert!(z_denies.iter().any(|m| m.contains("ZONE_VIOLATION")));
        assert!(
            z_denies
                .iter()
                .any(|m| m.contains("SPIFFE_ESCALATION_DENIED"))
        );

        // 3. Supply chain CycloneDX 1.7 + anti-invariant dominance
        let good_sc = r#"{
            "build": {"offline": true},
            "sbom": {
                "formats": ["spdx-2.3", "cyclonedx-1.7"],
                "components": [{"purl": "pkg:cargo/libdagger-domain@0.1.0", "licenses": [{"id": "Apache-2.0"}]}]
            },
            "dagger_lock": {"references": [{"name": "rust-hardened", "digest": "sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6"}]},
            "anti_violations": []
        }"#;
        assert!(eng.evaluate_supply_chain(good_sc).unwrap().is_empty());

        let zero_digest_sc = good_sc.replace(
            "sha256:64e8673bad6ae20eea413f1ad5a19f4c048c2e99942afbe87fa27591b227deb6",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(
            eng.evaluate_supply_chain(&zero_digest_sc)
                .unwrap()
                .iter()
                .any(|m| m.contains("UNPINNED_ARTIFACT"))
        );

        let outdated_cdx = good_sc.replace("cyclonedx-1.7", "cyclonedx-1.5");
        let sc_denies = eng.evaluate_supply_chain(&outdated_cdx).unwrap();
        assert_eq!(
            sc_denies,
            vec!["MISSING_SBOM_FORMAT: cyclonedx-1.7 is mandatory"]
        );

        // 4. Leased Scope I1-I12 policy
        let good_scope = r#"{
            "derive": {
                "parent_pool_rank": 3,
                "child_pool_rank": 2,
                "parent_allow_network": false,
                "child_allow_network": false,
                "parent_deadline_remaining_ms": 10000,
                "child_deadline_ms": 5000,
                "parent_budget_steps_remaining": 10,
                "child_budget_steps": 4,
                "parent_budget_wall_ms_remaining": 10000,
                "child_budget_wall_ms": 5000,
                "parent_phase": "serving",
                "parent_cancelled": false
            }
        }"#;
        assert!(eng.evaluate_leased_scope(good_scope).unwrap().is_empty());

        let missing_cancelled =
            good_scope.replace(",\n                \"parent_cancelled\": false", "");
        assert!(
            eng.evaluate_leased_scope(&missing_cancelled)
                .unwrap()
                .iter()
                .any(|m| m.contains("parent_cancelled"))
        );

        let bad_scope = r#"{
            "derive": {
                "parent_pool_rank": 1,
                "child_pool_rank": 3,
                "parent_allow_network": false,
                "child_allow_network": true,
                "parent_deadline_remaining_ms": 5000,
                "child_deadline_ms": 9000,
                "parent_budget_steps_remaining": 4,
                "child_budget_steps": 8,
                "parent_budget_wall_ms_remaining": 5000,
                "child_budget_wall_ms": 6000,
                "parent_phase": "draining"
            },
            "boot": {
                "scope_urn": "urn:ckx:scope:gate-test",
                "last_shutdown_effective_cause": "quarantine"
            }
        }"#;
        let ls_denies = eng.evaluate_leased_scope(bad_scope).unwrap();
        assert!(ls_denies.iter().any(|m| m.contains("I1 violation")));
        assert!(ls_denies.iter().any(|m| m.contains("I4 violation")));
        assert!(ls_denies.iter().any(|m| m.contains("I9 violation")));
    }
}
