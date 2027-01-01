package ckodex.monorepo.policy_test

import rego.v1

import data.ckodex.monorepo.crypto
import data.ckodex.monorepo.leased_scope
import data.ckodex.monorepo.supply_chain
import data.ckodex.monorepo.zones

valid_reset_sha384 := "a5b4c3d2e1f00123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123"

valid_mldsa87_sig_hex := concat("", [pair | some _ in numbers.range(1, 4627); pair := "ab"])

valid_non_zero_sha256 := "sha256:969c899ee735d989bd66a5c6f42a0e8130603e7d037cff131dba716a4342b2a6"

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

test_valid_cnsa2_with_eval_time_and_tz_offset_passes if {
	with_tz := object.union(valid_crypto_input, {
		"evaluation_time_rfc3339": "2026-12-27T00:00:00Z",
		"signature_entries": [{
			"algorithm": "ES384",
			"usage": "x509_or_oidc_transitional",
			"derogation": {
				"authority": "CKODEX Security Architecture Board",
				"expiry": "2027-12-31T01:00:00.500+01:00",
				"compensating_controls": ["ML-DSA-87 receipt dual-signing"],
			},
		}],
	})
	count(crypto.deny) == 0 with input as with_tz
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

# P01: Crypto array/type confusion, empty arrays, and malformed signature entries
test_p01_reject_crypto_partial_and_type_confusion if {
	cases := [
		object.remove(valid_crypto_input, ["tls_ciphers"]),
		object.union(valid_crypto_input, {"tls_ciphers": "TLS_AES_256_GCM_SHA384"}),
		object.union(valid_crypto_input, {"tls_ciphers": []}),
		object.union(valid_crypto_input, {"tls_ciphers": [123]}),
		object.remove(valid_crypto_input, ["kex_groups"]),
		object.union(valid_crypto_input, {"kex_groups": {"MLKEM1024": true}}),
		object.union(valid_crypto_input, {"kex_groups": []}),
		object.remove(valid_crypto_input, ["signature_entries"]),
		object.union(valid_crypto_input, {"signature_entries": "ML-DSA-87"}),
		object.union(valid_crypto_input, {"signature_entries": []}),
		object.union(valid_crypto_input, {"signature_entries": ["ML-DSA-87"]}),
		object.union(valid_crypto_input, {"signature_entries": [{"algorithm": "", "usage": "receipt_signing"}]}),
		object.union(valid_crypto_input, {"signature_entries": [{"algorithm": "ML-DSA-87", "usage": ""}]}),
		object.union(valid_crypto_input, {"signature_entries": [{"algorithm": "ML-DSA-87", "usage": "   "}]}),
		object.union(valid_crypto_input, {"signature_entries": [{"algorithm": "ML-DSA-87"}]}),
		object.remove(valid_crypto_input, ["hash_algorithms"]),
		object.union(valid_crypto_input, {"hash_algorithms": "SHA-384"}),
		object.union(valid_crypto_input, {"hash_algorithms": []}),
		object.remove(valid_crypto_input, ["dependencies"]),
		object.union(valid_crypto_input, {"dependencies": "aws-lc-rs"}),
		object.union(valid_crypto_input, {"dependencies": [42]}),
	]
	every bad in cases {
		count(crypto.deny) > 0 with input as bad
	}
}

# P02: Strict boolean fips_post_verified, integer fips_version > 0, and allowlisted zone
test_p02_reject_fips_flags_version_and_zone_bypasses if {
	cases := [
		object.union(valid_crypto_input, {"fips_post_verified": false}),
		object.union(valid_crypto_input, {"fips_post_verified": "true"}),
		object.union(valid_crypto_input, {"fips_post_verified": 1}),
		object.union(valid_crypto_input, {"fips_post_verified": []}),
		object.remove(valid_crypto_input, ["fips_post_verified"]),
		object.union(valid_crypto_input, {"fips_version": 0}),
		object.union(valid_crypto_input, {"fips_version": -5}),
		object.union(valid_crypto_input, {"fips_version": 30000.5}),
		object.union(valid_crypto_input, {"fips_version": "30000"}),
		object.union(valid_crypto_input, {"fips_version": true}),
		object.remove(valid_crypto_input, ["fips_version"]),
		object.union(valid_crypto_input, {"zone": "Z9-untrusted"}),
		object.union(valid_crypto_input, {"zone": 123}),
		object.remove(valid_crypto_input, ["zone"]),
	]
	every bad in cases {
		count(crypto.deny) > 0 with input as bad
	}
}

# P03: Derogation expiry, RFC 3339 format, and compensating_controls type checks
test_p03_reject_expired_malformed_or_non_array_derogations if {
	bad_derogations := [
		{"authority": "Board", "expiry": "2020-01-01T00:00:00Z", "compensating_controls": ["ctrl"]},
		{"authority": "Board", "expiry": "not-a-date", "compensating_controls": ["ctrl"]},
		{"authority": "Board", "expiry": "2027-02-29T00:00:00Z", "compensating_controls": ["ctrl"]},
		{"authority": "Board", "expiry": "2027-13-01T00:00:00Z", "compensating_controls": ["ctrl"]},
		{"authority": "Board", "expiry": "2027-12-31T00:00:00.Z", "compensating_controls": ["ctrl"]},
		{"authority": "Board", "expiry": "2027-12-31T00:00:00Zjunk", "compensating_controls": ["ctrl"]},
		{"authority": "Board", "expiry": "2027-12-31T00:00:00Z", "compensating_controls": "single-str"},
		{"authority": "Board", "expiry": "2027-12-31T00:00:00Z", "compensating_controls": [""]},
		{"authority": "Board", "expiry": "2027-12-31T00:00:00Z", "compensating_controls": ["   "]},
		{"authority": "Board", "expiry": "2027-12-31T00:00:00Z", "compensating_controls": [123]},
		{"authority": "   ", "expiry": "2027-12-31T00:00:00Z", "compensating_controls": ["ctrl"]},
		"not-an-object",
	]
	every d in bad_derogations {
		bad := object.union(valid_crypto_input, {
			"signature_entries": [{
				"algorithm": "ES384",
				"usage": "x509_or_oidc_transitional",
				"derogation": d,
			}],
		})
		count(crypto.deny) > 0 with input as bad
	}

	expired_vs_eval := object.union(valid_crypto_input, {
		"evaluation_time_rfc3339": "2028-01-01T00:00:00Z",
	})
	count(crypto.deny) > 0 with input as expired_vs_eval

	bad_eval_time := object.union(valid_crypto_input, {
		"evaluation_time_rfc3339": "not-rfc3339",
	})
	count(crypto.deny) > 0 with input as bad_eval_time

	backdated_eval := object.union(valid_crypto_input, {
		"evaluation_time_rfc3339": "2025-01-01T00:00:00Z",
	})
	count(crypto.deny) > 0 with input as backdated_eval
}

test_reject_sha256_hash if {
	bad := object.union(valid_crypto_input, {"hash_algorithms": ["SHA-256"]})
	count(crypto.deny) > 0 with input as bad
}

# P04: Exact, prefix, basename, and versioned forbidden dependency matching without false positives
test_reject_forbidden_256ecc_dependencies if {
	bad_deps := [
		"ed25519-dalek",
		"ed25519-dalek@2.1.1",
		"ed25519-dalek-2.1.1",
		"curve25519-dalek",
		"x25519-dalek/serde",
		"p256",
		"p256-0.13.2",
		"x-wing",
		"ring",
		"pkg:cargo/ring@0.17.8",
		"registry+https://crates.io#ring@0.17.8",
		"crypto/ed25519",
		"golang.org/x/crypto/ed25519",
		"crypto/elliptic.P256",
		"ecdh.X25519@go1.27",
	]
	every dep in bad_deps {
		bad := object.union(valid_crypto_input, {"dependencies": [dep]})
		count(crypto.deny) > 0 with input as bad
	}

	benign := object.union(valid_crypto_input, {
		"dependencies": ["aws-lc-rs", "aws-lc-fips-sys", "rustls", "tracing", "keyring", "ring-buffer", "string-interner"],
	})
	count(crypto.deny) == 0 with input as benign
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

# P12: Zone type confusion, missing arrays, and Z0-specs self-edge rejection
test_reject_zone_violation_and_spiffe_escalation if {
	bad_edge := {
		"build_graph": {"edges": [{"source_zone": "Z2-client-core", "target_zone": "Z3-sdks-services"}]},
		"signing_claims": [],
	}
	count(zones.deny) > 0 with input as bad_edge

	bad_z0_self := {
		"build_graph": {"edges": [{"source_zone": "Z0-specs", "target_zone": "Z0-specs"}]},
		"signing_claims": [],
	}
	count(zones.deny) > 0 with input as bad_z0_self

	bad_spiffe := {
		"build_graph": {"edges": []},
		"signing_claims": [{"zone": "Z3-sdks-services", "spiffe_id": "spiffe://ckodex.internal/ci/signer/runtime"}],
	}
	count(zones.deny) > 0 with input as bad_spiffe
}

test_p12_reject_zone_missing_and_type_confusion if {
	cases := [
		{"build_graph": {"edges": "not-array"}, "signing_claims": []},
		{"build_graph": {"edges": []}, "signing_claims": "not-array"},
		{"build_graph": {"edges": []}},
		{"signing_claims": []},
		{"build_graph": {"edges": ["bad"]}, "signing_claims": []},
		{"build_graph": {"edges": [{"source_zone": 1, "target_zone": "Z0-specs"}]}, "signing_claims": []},
		{"build_graph": {"edges": [{"source_zone": "Z1-runtime", "target_zone": null}]}, "signing_claims": []},
		{"build_graph": {"edges": []}, "signing_claims": ["bad"]},
		{"build_graph": {"edges": []}, "signing_claims": [{"zone": 1, "spiffe_id": "x"}]},
		{"build_graph": {"edges": []}, "signing_claims": [{"zone": "Z1-runtime", "spiffe_id": 1}]},
	]
	every bad in cases {
		count(zones.deny) > 0 with input as bad
	}
}

valid_supply_chain := {
	"build": {"offline": true},
	"sbom": {
		"formats": ["cyclonedx-1.7"],
		"components": [
			{"purl": "pkg:cargo/libdagger-domain@0.1.0", "licenses": [{"id": "Apache-2.0"}]},
		],
	},
	"dagger_lock": {
		"references": [
			{"name": "rust-hardened", "digest": valid_non_zero_sha256},
		],
	},
	"anti_violations": [],
}

test_valid_supply_chain_passes if {
	count(supply_chain.deny) == 0 with input as valid_supply_chain
}

# P10-P11: Offline strictness, array checks, non-zero sha256, AGPL-3.0-or-later, and expression checks
test_reject_lgpl_unpinned_and_anti_invariants if {
	bad_lic := object.union(valid_supply_chain, {
		"sbom": {
			"formats": ["cyclonedx-1.7"],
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

test_p10_p11_reject_supply_chain_bypasses if {
	zero_digest := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	cases := [
		object.union(valid_supply_chain, {"build": {"offline": "true"}}),
		object.union(valid_supply_chain, {"build": {"offline": false}}),
		object.remove(valid_supply_chain, ["build"]),
		object.union(valid_supply_chain, {"anti_violations": "none"}),
		object.remove(valid_supply_chain, ["anti_violations"]),
		object.union(valid_supply_chain, {"dagger_lock": {"references": "bad"}}),
		object.union(valid_supply_chain, {"dagger_lock": {"references": [{"name": "img", "digest": zero_digest}]}}),
		object.union(valid_supply_chain, {"dagger_lock": {"references": [{"name": "img", "digest": "sha256:1234"}]}}),
		object.union(valid_supply_chain, {"dagger_lock": {"references": [{"name": "img", "digest": "sha256:ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"}]}}),
		object.union(valid_supply_chain, {"dagger_lock": {"references": [{"name": "", "digest": valid_non_zero_sha256}]}}),
		object.union(valid_supply_chain, {"sbom": {"formats": "cyclonedx-1.7", "components": []}}),
		object.union(valid_supply_chain, {"sbom": {"formats": ["cyclonedx-1.7"], "components": "bad"}}),
		object.union(valid_supply_chain, {"sbom": {"formats": ["cyclonedx-1.7"], "components": [{"purl": "pkg:x/a", "licenses": [{"id": "AGPL-3.0-or-later"}]}]}}),
		object.union(valid_supply_chain, {"sbom": {"formats": ["cyclonedx-1.7"], "components": [{"purl": "pkg:x/b", "licenses": [{"expression": "MIT OR GPL-3.0-or-later"}]}]}}),
		object.union(valid_supply_chain, {"sbom": {"formats": ["cyclonedx-1.7"], "components": [{"purl": "pkg:x/c", "licenses": [{"expression": "(Apache-2.0 AND LGPL-2.1-only)"}]}]}}),
		object.union(valid_supply_chain, {"sbom": {"formats": ["cyclonedx-1.7"], "components": [{"purl": "pkg:x/d", "licenses": [{"id": "gpl-3.0-only"}]}]}}),
		object.union(valid_supply_chain, {"sbom": {"formats": ["cyclonedx-1.7"], "components": [{"purl": "pkg:x/e", "licenses": [{}]}]}}),
		object.union(valid_supply_chain, {"sbom": {"formats": ["cyclonedx-1.7"], "components": [{"purl": "pkg:x/f", "licenses": [{"expression": "MIT;GPLv3"}]}]}}),
		object.union(valid_supply_chain, {"sbom": {"formats": ["cyclonedx-1.7"], "components": [{"purl": "pkg:x/g", "licenses": [{"expression": "Apache-2.0|AGPLv3"}]}]}}),
	]
	every bad in cases {
		count(supply_chain.deny) > 0 with input as bad
	}
}

test_reject_outdated_cyclonedx_1_5 if {
	outdated_cdx := object.union(valid_supply_chain, {
		"sbom": {
			"formats": ["cyclonedx-1.5"],
			"components": [{"purl": "pkg:cargo/libdagger-domain@0.1.0", "licenses": [{"id": "Apache-2.0"}]}],
		},
	})
	some msg in supply_chain.deny with input as outdated_cdx
	msg == "MISSING_SBOM_FORMAT: cyclonedx-1.7 is mandatory"
}

test_reject_retired_spdx_format if {
	mixed := object.union(valid_supply_chain, {
		"sbom": {
			"formats": ["spdx-2.3", "cyclonedx-1.7"],
			"components": [{"purl": "pkg:cargo/libdagger-domain@0.1.0", "licenses": [{"id": "Apache-2.0"}]}],
		},
	})
	some msg1 in supply_chain.deny with input as mixed
	startswith(msg1, "PROHIBITED_SBOM_FORMAT:")

	only_spdx := object.union(valid_supply_chain, {
		"sbom": {
			"formats": ["spdx-2.3"],
			"components": [{"purl": "pkg:cargo/libdagger-domain@0.1.0", "licenses": [{"id": "Apache-2.0"}]}],
		},
	})
	some msg2 in supply_chain.deny with input as only_spdx
	startswith(msg2, "PROHIBITED_SBOM_FORMAT:")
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
			"reset_sha384": valid_reset_sha384,
			"signature_hex": valid_mldsa87_sig_hex,
		},
	})})
	count(leased_scope.deny) > 0 with input as bad_alg_reset

	good_q_boot := object.union(valid_leased_scope_input, {"boot": object.union(valid_leased_scope_input.boot, {
		"last_shutdown_effective_cause": "quarantine",
		"reset_evidence": {
			"algorithm": "ML-DSA-87",
			"approved_by_actor": "human:operator",
			"scope_urn": "urn:ckx:scope:ci-root",
			"reset_sha384": valid_reset_sha384,
			"signature_hex": valid_mldsa87_sig_hex,
		},
	})})
	count(leased_scope.deny) == 0 with input as good_q_boot

	good_secops_boot := object.union(valid_leased_scope_input, {"boot": object.union(valid_leased_scope_input.boot, {
		"last_shutdown_effective_cause": "quarantine",
		"reset_evidence": {
			"algorithm": "ML-DSA-87",
			"approved_by_actor": "secops/oncall-1",
			"scope_urn": "urn:ckx:scope:ci-root",
			"reset_sha384": valid_reset_sha384,
			"signature_hex": valid_mldsa87_sig_hex,
		},
	})})
	count(leased_scope.deny) == 0 with input as good_secops_boot

	good_spiffe_secops_boot := object.union(valid_leased_scope_input, {"boot": object.union(valid_leased_scope_input.boot, {
		"last_shutdown_effective_cause": "quarantine",
		"reset_evidence": {
			"algorithm": "ML-DSA-87",
			"approved_by_actor": "spiffe://ckodex.internal/secops/oncall-1",
			"scope_urn": "urn:ckx:scope:ci-root",
			"reset_sha384": valid_reset_sha384,
			"signature_hex": valid_mldsa87_sig_hex,
		},
	})})
	count(leased_scope.deny) == 0 with input as good_spiffe_secops_boot

	bad_orphan := object.union(valid_leased_scope_input, {"shutdown": object.union(valid_leased_scope_input.shutdown, {"open_children": 1})})
	count(leased_scope.deny) > 0 with input as bad_orphan

	bad_sum := object.union(valid_leased_scope_input, {"shutdown": object.union(valid_leased_scope_input.shutdown, {"settle_ms": 900})})
	count(leased_scope.deny) > 0 with input as bad_sum

	bad_serving_boot := object.union(valid_leased_scope_input, {"boot": object.union(valid_leased_scope_input.boot, {
		"target_phase": "serving",
		"readiness_receipt_emitted": false,
	})})
	count(leased_scope.deny) > 0 with input as bad_serving_boot
}

# P05: Non-object sections, missing fields, type confusion, and empty effects
test_p05_reject_leased_scope_type_and_partial_bypasses if {
	cases := [
		{"derive": null},
		{"heartbeat": false},
		{"cancel": []},
		{"evidence_lease": "invalid"},
		{"boot": 123},
		{"shutdown": true},
		{"derive": {}},
		{"heartbeat": {"missed_count": -1, "remote_revoked": false, "cancelled": false}},
		{"heartbeat": {"missed_count": 1.5, "remote_revoked": false, "cancelled": false}},
		{"heartbeat": {"missed_count": 1, "remote_revoked": "false", "cancelled": false}},
		{"cancel": {"quarantine_observed": "true", "effective_cause": "quarantine"}},
		{"cancel": {"quarantine_observed": false, "effective_cause": ""}},
		{"evidence_lease": object.union(valid_leased_scope_input.evidence_lease, {"effects": []})},
		{"evidence_lease": object.union(valid_leased_scope_input.evidence_lease, {"effects": "emit_receipt"})},
		{"evidence_lease": object.union(valid_leased_scope_input.evidence_lease, {"receipt_elapsed_ms": -1})},
		{"boot": object.union(valid_leased_scope_input.boot, {"scope_urn": "   "})},
		{"boot": object.union(valid_leased_scope_input.boot, {"all_deps_granted": "true"})},
		{"shutdown": object.union(valid_leased_scope_input.shutdown, {"finalize_ms": 0})},
		{"shutdown": object.union(valid_leased_scope_input.shutdown, {"settle_ms": -10})},
	]
	every bad in cases {
		count(leased_scope.deny) > 0 with input as bad
	}
}

# P06: Strict actor regex, 96-hex reset_sha384, and 9254-hex ML-DSA-87 signature_hex
test_p06_reject_invalid_reset_evidence_fields if {
	base_ev := {
		"algorithm": "ML-DSA-87",
		"approved_by_actor": "human:operator",
		"scope_urn": "urn:ckx:scope:ci-root",
		"reset_sha384": valid_reset_sha384,
		"signature_hex": valid_mldsa87_sig_hex,
	}
	bad_evs := [
		object.union(base_ev, {"approved_by_actor": "bot:operator"}),
		object.union(base_ev, {"approved_by_actor": "human:"}),
		object.union(base_ev, {"approved_by_actor": "secops/"}),
		object.union(base_ev, {"approved_by_actor": "spiffe://ckodex.internal/secops/"}),
		object.union(base_ev, {"approved_by_actor": "human:   "}),
		object.union(base_ev, {"approved_by_actor": "secops/ oncall"}),
		object.union(base_ev, {"approved_by_actor": "spiffe://ckodex.internal/secops/   "}),
		object.union(base_ev, {"approved_by_actor": "human:operator\n"}),
		object.union(base_ev, {"approved_by_actor": "human:operator\r"}),
		object.union(base_ev, {"approved_by_actor": "secops/oncall\u0000"}),
		object.union(base_ev, {"approved_by_actor": "spiffe://ckodex.internal/secops/oncall\u001f"}),
		object.union(base_ev, {"approved_by_actor": "human:op\u007f"}),
		object.union(base_ev, {"approved_by_actor": "fake-human:operator"}),
		object.union(base_ev, {"scope_urn": "urn:ckx:scope:other"}),
		object.union(base_ev, {"reset_sha384": "abc"}),
		object.union(base_ev, {"reset_sha384": upper(valid_reset_sha384)}),
		object.union(base_ev, {"signature_hex": "def"}),
		object.union(base_ev, {"signature_hex": concat("", [valid_mldsa87_sig_hex, "aa"])}),
		object.union(base_ev, {"signature_hex": substring(valid_mldsa87_sig_hex, 0, 9253)}),
		object.union(base_ev, {"signature_hex": upper(valid_mldsa87_sig_hex)}),
	]
	every ev in bad_evs {
		bad := object.union(valid_leased_scope_input, {"boot": object.union(valid_leased_scope_input.boot, {
			"last_shutdown_effective_cause": "quarantine",
			"reset_evidence": ev,
		})})
		count(leased_scope.deny) > 0 with input as bad
	}
}

test_all_four_policies_default_deny_empty_input if {
	count(crypto.deny) > 0 with input as {}
	count(zones.deny) > 0 with input as {}
	count(supply_chain.deny) > 0 with input as {}
	count(leased_scope.deny) > 0 with input as {}
}
