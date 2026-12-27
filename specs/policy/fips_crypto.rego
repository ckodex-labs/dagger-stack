package ckodex.monorepo.crypto

import rego.v1

allowed_tls_ciphers := {"TLS_AES_256_GCM_SHA384"}

allowed_kex_groups := {"MLKEM1024", "SecP384r1MLKEM1024"}

cnsa2_native_sigs := {"ML-DSA-87"}

transitional_x509_oidc_sigs := {
	"ECDSA-P384-SHA384",
	"ES384",
	"RSA-PSS-SHA384",
	"RSA-PSS-SHA512",
	"RS384",
	"PS384",
}

allowed_hashes := {"SHA-384", "SHA-512", "HKDF-SHA384"}

forbidden_crypto_deps := {
	"ed25519-dalek",
	"curve25519-dalek",
	"x25519-dalek",
	"p256",
	"x-wing",
	"ring",
	"crypto/ed25519",
	"elliptic.P256",
	"ecdh.X25519",
	"ecdh.P256",
}

fips_post_required_zones := {"Z2-client-core", "Z3-sdks-services"}

deny contains msg if {
	not input.tls_version
	msg := "MISSING_TLS_VERSION: TLSv1.3 required"
}

deny contains msg if {
	input.tls_version != "TLSv1.3"
	msg := sprintf("FORBIDDEN_TLS_VERSION: %s (only TLSv1.3 allowed)", [input.tls_version])
}

deny contains msg if {
	count(input.tls_ciphers) == 0
	msg := "MISSING_TLS_CIPHERS: TLS_AES_256_GCM_SHA384 required"
}

deny contains msg if {
	some cipher in input.tls_ciphers
	not cipher in allowed_tls_ciphers
	msg := sprintf("FORBIDDEN_TLS_CIPHER: %s (only TLS_AES_256_GCM_SHA384 allowed)", [cipher])
}

deny contains msg if {
	count(input.kex_groups) == 0
	msg := "MISSING_KEX_GROUPS: MLKEM1024 or SecP384r1MLKEM1024 required"
}

deny contains msg if {
	some grp in input.kex_groups
	not grp in allowed_kex_groups
	msg := sprintf("FORBIDDEN_KEX_GROUP: %s", [grp])
}

deny contains msg if {
	count(input.signature_entries) == 0
	msg := "MISSING_SIGNATURE_ENTRIES"
}

deny contains msg if {
	some entry in input.signature_entries
	not entry.algorithm in cnsa2_native_sigs
	not entry.algorithm in transitional_x509_oidc_sigs
	msg := sprintf("FORBIDDEN_SIGNATURE_ALGORITHM: %s", [entry.algorithm])
}

deny contains msg if {
	some entry in input.signature_entries
	entry.algorithm in transitional_x509_oidc_sigs
	not is_transitional_usage(entry)
	msg := sprintf("TRANSITIONAL_SIG_MISUSE: %s allowed only for x509_or_oidc_transitional", [entry.algorithm])
}

is_transitional_usage(entry) if {
	entry.usage == "x509_or_oidc_transitional"
}

deny contains msg if {
	some entry in input.signature_entries
	entry.algorithm in transitional_x509_oidc_sigs
	not has_valid_derogation(entry)
	msg := sprintf("MISSING_DEROGATION: transitional %s requires valid derogation metadata", [entry.algorithm])
}

has_valid_derogation(entry) if {
	d := entry.derogation
	is_string(d.authority)
	d.authority != ""
	is_string(d.expiry)
	d.expiry != ""
	count(d.compensating_controls) > 0
}

deny contains msg if {
	count(input.hash_algorithms) == 0
	msg := "MISSING_HASH_ALGORITHMS"
}

deny contains msg if {
	some h in input.hash_algorithms
	not h in allowed_hashes
	msg := sprintf("FORBIDDEN_HASH_ALGORITHM: %s", [h])
}

deny contains msg if {
	some dep in input.dependencies
	dep in forbidden_crypto_deps
	msg := sprintf("FORBIDDEN_CRYPTO_DEPENDENCY: %s", [dep])
}

deny contains msg if {
	input.zone in fips_post_required_zones
	not input.fips_post_verified
	msg := sprintf("FIPS_GATE_FAIL: %s requires fips_post_verified == true", [input.zone])
}

deny contains msg if {
	input.zone in fips_post_required_zones
	input.fips_version <= 0
	msg := sprintf("FIPS_GATE_FAIL: %s requires fips_version > 0", [input.zone])
}

deny contains msg if {
	not input.fips_version
	input.zone in fips_post_required_zones
	msg := sprintf("MISSING_FIPS_VERSION: %s requires fips_version > 0", [input.zone])
}

deny contains msg if {
	not input.zone
	msg := "MISSING_ZONE: zone is required"
}
