package ckodex.monorepo.policy_test

import rego.v1

import data.ckodex.monorepo.crypto
import data.ckodex.monorepo.leased_scope
import data.ckodex.monorepo.supply_chain
import data.ckodex.monorepo.zones

valid_crypto_input := {
	"zone": "Z2-client-core",
	"tls_version": "TLSv1.3",
	"tls_ciphers": ["TLS_AES_256_GCM_SHA384"],
	"kex_groups": ["MLKEM1024", "SecP384r1MLKEM1024"],
	"signature_entries": [
		{
			"algorithm": "ML-DSA-87",
			"usage": "receipt_signing",
		},
		{
			"algorithm": "ES384",
			"usage": "x509_or_oidc_transitional",
			"derogation": {
				"authority": "CKODEX Security Architecture Board",
				"expiry": "2027-12-31T00:00:00Z",
				"compensating_controls": ["ML-DSA-87 receipt dual-signing", "TLS 1.3 MLKEM1024"],
			},
		},
	],
	"hash_algorithms": ["SHA-384", "SHA-512", "HKDF-SHA384"],
	"dependencies": ["aws-lc-rs", "rustls"],
	"fips_post_verified": true,
	"fips_version": 30000,
}

test_valid_cnsa2_crypto_passes if {
	count(crypto.deny) == 0 with input as valid_crypto_input
}

test_reject_tls12 if {
	bad := object.union(valid_crypto_input, {"tls_version": "TLSv1.2"})
	count(crypto.deny) > 0 with input as bad
}

test_reject_128bit_and_chacha_ciphers if {
	bad1 := object.union(valid_crypto_input, {"tls_ciphers": ["TLS_AES_128_GCM_SHA256"]})
	count(crypto.deny) > 0 with input as bad1

	bad2 := object.union(valid_crypto_input, {"tls_ciphers": ["TLS_CHACHA20_POLY1305_SHA256"]})
	count(crypto.deny) > 0 with input as bad2
}

test_reject_forbidden_kex_groups if {
	forbidden := ["X25519", "X25519MLKEM768", "SecP256r1", "SecP256r1MLKEM768", "MLKEM768", "SecP384r1"]
	every grp in forbidden {
		bad := object.union(valid_crypto_input, {"kex_groups": [grp]})
		count(crypto.deny) > 0 with input as bad
	}
}

test_reject_forbidden_signatures if {
	forbidden := ["Ed25519", "ECDSA-P256", "ES256", "ML-DSA-65", "ML-DSA-44", "SLH-DSA"]
	every alg in forbidden {
		bad := object.union(valid_crypto_input, {
			"signature_entries": [{"algorithm": alg, "usage": "receipt_signing"}],
		})
		count(crypto.deny) > 0 with input as bad
	}
}

test_reject_transitional_es384_without_derogation if {
	bad := object.union(valid_crypto_input, {
		"signature_entries": [{
			"algorithm": "ES384",
			"usage": "x509_or_oidc_transitional",
			"derogation": {"authority": "", "expiry": "", "compensating_controls": []},
		}],
	})
	count(crypto.deny) > 0 with input as bad

	omitted := object.union(valid_crypto_input, {
		"signature_entries": [{
			"algorithm": "ES384",
			"usage": "x509_or_oidc_transitional",
		}],
	})
	count(crypto.deny) > 0 with input as omitted
}

test_reject_sha256_hash if {
	bad := object.union(valid_crypto_input, {"hash_algorithms": ["SHA-256"]})
	count(crypto.deny) > 0 with input as bad
}

test_reject_forbidden_256ecc_dependencies if {
	bad_deps := ["ed25519-dalek", "curve25519-dalek", "x25519-dalek", "p256", "x-wing", "ring", "crypto/ed25519"]
	every dep in bad_deps {
		bad := object.union(valid_crypto_input, {"dependencies": [dep]})
		count(crypto.deny) > 0 with input as bad
	}
}

test_reject_missing_fips_post if {
	bad := object.union(valid_crypto_input, {"fips_post_verified": false})
	count(crypto.deny) > 0 with input as bad
}

test_valid_zones_pass if {
	good := {
		"build_graph": {
			"edges": [
				{"source_zone": "Z1-runtime", "target_zone": "Z0-specs"},
				{"source_zone": "Z2-client-core", "target_zone": "Z0-specs"},
				{"source_zone": "Z3-sdks-services", "target_zone": "Z2-client-core"},
				{"source_zone": "Z4-ci-deploy", "target_zone": "Z3-sdks-services"},
			],
		},
		"signing_claims": [
			{"zone": "Z1-runtime", "spiffe_id": "spiffe://ckodex.internal/ci/signer/runtime"},
			{"zone": "Z3-sdks-services", "spiffe_id": "spiffe://ckodex.internal/ci/signer/apps"},
		],
	}
	count(zones.deny) == 0 with input as good
}

test_reject_zone_violation_and_spiffe_escalation if {
	bad_edge := {
		"build_graph": {"edges": [{"source_zone": "Z2-client-core", "target_zone": "Z3-sdks-services"}]},
		"signing_claims": [],
	}
	count(zones.deny) > 0 with input as bad_edge

	bad_spiffe := {
		"build_graph": {"edges": []},
		"signing_claims": [{"zone": "Z3-sdks-services", "spiffe_id": "spiffe://ckodex.internal/ci/signer/runtime"}],
	}
	count(zones.deny) > 0 with input as bad_spiffe
}

valid_supply_chain := {
	"build": {"offline": true},
	"sbom": {
		"formats": ["spdx-2.3", "cyclonedx-1.7"],
		"components": [
			{"purl": "pkg:cargo/libdagger-domain@0.1.0", "licenses": [{"id": "Apache-2.0"}]},
		],
	},
	"dagger_lock": {
		"references": [
			{"name": "rust-hardened", "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
		],
	},
	"anti_violations": [],
}

test_valid_supply_chain_passes if {
	count(supply_chain.deny) == 0 with input as valid_supply_chain
}

test_reject_lgpl_unpinned_and_anti_invariants if {
	bad_lic := object.union(valid_supply_chain, {
		"sbom": {
			"formats": ["spdx-2.3", "cyclonedx-1.7"],
			"components": [{"purl": "pkg:generic/libcrun@1.31", "licenses": [{"id": "LGPL-2.1-or-later"}]}],
		},
	})
	count(supply_chain.deny) > 0 with input as bad_lic

	bad_pin := object.union(valid_supply_chain, {
		"dagger_lock": {"references": [{"name": "rust-hardened", "digest": "latest"}]},
	})
	count(supply_chain.deny) > 0 with input as bad_pin

	bad_anti := object.union(valid_supply_chain, {
		"anti_violations": ["EXECUTING+LEASE_REVOKED"],
	})
	count(supply_chain.deny) > 0 with input as bad_anti
}

test_reject_outdated_cyclonedx_1_5 if {
	outdated_cdx := object.union(valid_supply_chain, {
		"sbom": {
			"formats": ["spdx-2.3", "cyclonedx-1.5"],
			"components": [{"purl": "pkg:cargo/libdagger-domain@0.1.0", "licenses": [{"id": "Apache-2.0"}]}],
		},
	})
	some msg in supply_chain.deny with input as outdated_cdx
	msg == "MISSING_SBOM_FORMAT: cyclonedx-1.7 is mandatory"
}

valid_leased_scope_input := {
	"derive": {
		"parent_phase": "serving",
		"parent_cancelled": false,
		"parent_pool_rank": 1,
		"child_pool_rank": 0,
		"parent_allow_network": false,
		"child_allow_network": false,
		"parent_deadline_remaining_ms": 5000,
		"child_deadline_ms": 2000,
		"parent_budget_steps_remaining": 10,
		"child_budget_steps": 4,
		"parent_budget_wall_ms_remaining": 5000,
		"child_budget_wall_ms": 2000,
	},
	"heartbeat": {
		"missed_count": 1,
		"remote_revoked": false,
		"cancelled": false,
	},
	"cancel": {
		"quarantine_observed": false,
		"effective_cause": "deadline",
	},
	"evidence_lease": {
		"effects": ["emit_receipt"],
		"cancelled": true,
		"evidence_deadline_ms": 500,
		"receipt_emitted": true,
		"receipt_elapsed_ms": 40,
	},
	"boot": {
		"scope_urn": "urn:ckx:scope:ci-root",
		"last_shutdown_effective_cause": "shutdown",
		"target_phase": "ready",
		"all_deps_granted": true,
		"digests_verified": true,
		"readiness_receipt_emitted": true,
	},
	"shutdown": {
		"target_phase": "closed",
		"open_children": 0,
		"shutdown_deadline_ms": 1000,
		"settle_ms": 300,
		"cancel_ms": 200,
		"abort_ms": 200,
		"finalize_ms": 200,
		"release_ms": 100,
	},
}

test_valid_leased_scope_passes if {
	count(leased_scope.deny) == 0 with input as valid_leased_scope_input
}

test_leased_scope_rejects_i1_i4_derive_violations if {
	bad_pool := object.union(valid_leased_scope_input, {"derive": object.union(valid_leased_scope_input.derive, {"child_pool_rank": 2})})
	count(leased_scope.deny) > 0 with input as bad_pool

	bad_net := object.union(valid_leased_scope_input, {"derive": object.union(valid_leased_scope_input.derive, {"child_allow_network": true})})
	count(leased_scope.deny) > 0 with input as bad_net

	bad_dl := object.union(valid_leased_scope_input, {"derive": object.union(valid_leased_scope_input.derive, {"child_deadline_ms": 9999})})
	count(leased_scope.deny) > 0 with input as bad_dl

	bad_budget := object.union(valid_leased_scope_input, {"derive": object.union(valid_leased_scope_input.derive, {"child_budget_steps": 11})})
	count(leased_scope.deny) > 0 with input as bad_budget

	bad_phase := object.union(valid_leased_scope_input, {"derive": object.union(valid_leased_scope_input.derive, {"parent_phase": "draining"})})
	count(leased_scope.deny) > 0 with input as bad_phase
}

test_leased_scope_rejects_i5_i8_cancel_and_evidence_violations if {
	bad_hb := object.union(valid_leased_scope_input, {"heartbeat": {"missed_count": 4, "remote_revoked": false, "cancelled": false}})
	count(leased_scope.deny) > 0 with input as bad_hb

	bad_q := object.union(valid_leased_scope_input, {"cancel": {"quarantine_observed": true, "effective_cause": "deadline"}})
	count(leased_scope.deny) > 0 with input as bad_q

	bad_eff := object.union(valid_leased_scope_input, {"evidence_lease": object.union(valid_leased_scope_input.evidence_lease, {"effects": ["emit_receipt", "mutate_state"]})})
	count(leased_scope.deny) > 0 with input as bad_eff

	bad_rcpt := object.union(valid_leased_scope_input, {"evidence_lease": object.union(valid_leased_scope_input.evidence_lease, {"receipt_emitted": false})})
	count(leased_scope.deny) > 0 with input as bad_rcpt
}

test_leased_scope_rejects_i9_i12_boot_and_shutdown_violations if {
	bad_q_boot := object.union(valid_leased_scope_input, {"boot": object.union(valid_leased_scope_input.boot, {"last_shutdown_effective_cause": "quarantine"})})
	count(leased_scope.deny) > 0 with input as bad_q_boot

	bad_alg_reset := object.union(valid_leased_scope_input, {"boot": object.union(valid_leased_scope_input.boot, {
		"last_shutdown_effective_cause": "quarantine",
		"reset_evidence": {
			"algorithm": "ML-DSA-44",
			"approved_by_actor": "human:operator",
			"scope_urn": "urn:ckx:scope:ci-root",
			"reset_sha384": "abc",
			"signature_hex": "def",
		},
	})})
	count(leased_scope.deny) > 0 with input as bad_alg_reset

	good_q_boot := object.union(valid_leased_scope_input, {"boot": object.union(valid_leased_scope_input.boot, {
		"last_shutdown_effective_cause": "quarantine",
		"reset_evidence": {
			"algorithm": "ML-DSA-87",
			"approved_by_actor": "human:operator",
			"scope_urn": "urn:ckx:scope:ci-root",
			"reset_sha384": "abc",
			"signature_hex": "def",
		},
	})})
	count(leased_scope.deny) == 0 with input as good_q_boot

	bad_orphan := object.union(valid_leased_scope_input, {"shutdown": object.union(valid_leased_scope_input.shutdown, {"open_children": 1})})
	count(leased_scope.deny) > 0 with input as bad_orphan

	bad_sum := object.union(valid_leased_scope_input, {"shutdown": object.union(valid_leased_scope_input.shutdown, {"settle_ms": 900})})
	count(leased_scope.deny) > 0 with input as bad_sum
}

test_all_four_policies_default_deny_empty_input if {
	count(crypto.deny) > 0 with input as {}
	count(zones.deny) > 0 with input as {}
	count(supply_chain.deny) > 0 with input as {}
	count(leased_scope.deny) > 0 with input as {}
}
