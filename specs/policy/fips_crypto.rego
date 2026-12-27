package ckodex.monorepo.crypto

import rego.v1

allowed_zones := {
	"Z0-specs",
	"Z1-runtime",
	"Z2-client-core",
	"Z3-sdks-services",
	"Z4-ci-deploy",
}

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

# Policy floor used when caller does not supply input.evaluation_time_rfc3339.
# Kept pure Rego v1 (no time.*/regex.* builtins) for embedded regorus no_std parity.
policy_not_before_rfc3339 := "2026-12-27T00:00:00Z"

is_true(v) if {
	is_boolean(v)
	v == true
}

is_positive_int(v) if {
	is_number(v)
	floor(v) == v
	v > 0
}

is_non_empty_string(v) if {
	is_string(v)
	trim_space(v) != ""
}

is_ascii_digits(s) if {
	is_string(s)
	count(s) > 0
	trim(s, "0123456789") == ""
}

parse_uint(s) := 0 if {
	is_ascii_digits(s)
	trim_left(s, "0") == ""
}

parse_uint(s) := to_number(stripped) if {
	is_ascii_digits(s)
	stripped := trim_left(s, "0")
	stripped != ""
}

is_leap_year(y) if {
	(y % 400) == 0
}

is_leap_year(y) if {
	(y % 4) == 0
	(y % 100) != 0
}

days_in_month(y, 2) := 29 if {
	is_leap_year(y)
}

days_in_month(y, 2) := 28 if {
	not is_leap_year(y)
}

days_in_month(_, m) := 30 if {
	m in {4, 6, 9, 11}
}

days_in_month(_, m) := 31 if {
	m in {1, 3, 5, 7, 8, 10, 12}
}

adj_year(y, m) := y - 1 if {
	m <= 2
}

adj_year(y, m) := y if {
	m > 2
}

adj_month(m) := m + 9 if {
	m <= 2
}

adj_month(m) := m - 3 if {
	m > 2
}

days_from_civil(y, m, d) := ((((365 * era_y) + floor(era_y / 4)) - floor(era_y / 100)) + floor(era_y / 400)) + floor(((153 * mp) + 2) / 5) + d - 719469 if {
	era_y := adj_year(y, m)
	mp := adj_month(m)
}

parse_tz_offset_seconds("Z") := 0

parse_tz_offset_seconds(tz) := ((oh * 60) + om) * 60 if {
	count(tz) == 6
	startswith(tz, "+")
	substring(tz, 3, 1) == ":"
	oh := parse_uint(substring(tz, 1, 2))
	om := parse_uint(substring(tz, 4, 2))
	oh <= 23
	om <= 59
}

parse_tz_offset_seconds(tz) := 0 - (((oh * 60) + om) * 60) if {
	count(tz) == 6
	startswith(tz, "-")
	substring(tz, 3, 1) == ":"
	oh := parse_uint(substring(tz, 1, 2))
	om := parse_uint(substring(tz, 4, 2))
	oh <= 23
	om <= 59
}

extract_tz_suffix(tail) := tail if {
	not startswith(tail, ".")
}

extract_tz_suffix(tail) := tz if {
	startswith(tail, ".")
	contains(tail, "Z")
	parts := split(tail, "Z")
	count(parts) == 2
	parts[1] == ""
	frac := trim_prefix(parts[0], ".")
	is_ascii_digits(frac)
	tz := "Z"
}

extract_tz_suffix(tail) := tz if {
	startswith(tail, ".")
	contains(tail, "+")
	parts := split(tail, "+")
	count(parts) == 2
	frac := trim_prefix(parts[0], ".")
	is_ascii_digits(frac)
	tz := concat("", ["+", parts[1]])
}

extract_tz_suffix(tail) := tz if {
	startswith(tail, ".")
	contains(tail, "-")
	parts := split(tail, "-")
	count(parts) == 2
	frac := trim_prefix(parts[0], ".")
	is_ascii_digits(frac)
	tz := concat("", ["-", parts[1]])
}

rfc3339_to_epoch_s(s) := ((((days * 86400) + (hh * 3600)) + (mm * 60)) + ss) - offset_s if {
	is_string(s)
	count(s) >= 20
	substring(s, 4, 1) == "-"
	substring(s, 7, 1) == "-"
	substring(s, 10, 1) == "T"
	substring(s, 13, 1) == ":"
	substring(s, 16, 1) == ":"
	y := parse_uint(substring(s, 0, 4))
	mo := parse_uint(substring(s, 5, 2))
	d := parse_uint(substring(s, 8, 2))
	hh := parse_uint(substring(s, 11, 2))
	mm := parse_uint(substring(s, 14, 2))
	ss := parse_uint(substring(s, 17, 2))
	y >= 1970
	mo >= 1
	mo <= 12
	d >= 1
	d <= days_in_month(y, mo)
	hh <= 23
	mm <= 59
	ss <= 59
	tail := substring(s, 19, count(s) - 19)
	tz := extract_tz_suffix(tail)
	offset_s := parse_tz_offset_seconds(tz)
	days := days_from_civil(y, mo, d)
}

reference_epoch_s := eval_epoch if {
	"evaluation_time_rfc3339" in object.keys(input)
	eval_epoch := rfc3339_to_epoch_s(object.get(input, "evaluation_time_rfc3339", null))
	floor_epoch := rfc3339_to_epoch_s(policy_not_before_rfc3339)
	eval_epoch >= floor_epoch
}

reference_epoch_s := floor_epoch if {
	"evaluation_time_rfc3339" in object.keys(input)
	eval_epoch := rfc3339_to_epoch_s(object.get(input, "evaluation_time_rfc3339", null))
	floor_epoch := rfc3339_to_epoch_s(policy_not_before_rfc3339)
	eval_epoch < floor_epoch
}

reference_epoch_s := rfc3339_to_epoch_s(policy_not_before_rfc3339) if {
	not "evaluation_time_rfc3339" in object.keys(input)
}

valid_rfc3339_unexpired(expiry) if {
	expiry_s := rfc3339_to_epoch_s(expiry)
	ref_s := reference_epoch_s
	expiry_s > ref_s
}

token_matches_dep(tok, fl) if {
	tok == fl
}

token_matches_dep(tok, fl) if {
	startswith(tok, concat("", [fl, "@"]))
}

token_matches_dep(tok, fl) if {
	startswith(tok, concat("", [fl, ":"]))
}

token_matches_dep(tok, fl) if {
	startswith(tok, concat("", [fl, " "]))
}

token_matches_dep(tok, fl) if {
	startswith(tok, concat("", [fl, "-"]))
	count(tok) > count(fl) + 1
	is_ascii_digits(substring(tok, count(fl) + 1, 1))
}

is_forbidden_dep(dep) if {
	dep_lower := lower(dep)
	some f in forbidden_crypto_deps
	fl := lower(f)
	token_matches_dep(dep_lower, fl)
}

is_forbidden_dep(dep) if {
	dep_lower := lower(dep)
	some f in forbidden_crypto_deps
	fl := lower(f)
	startswith(dep_lower, concat("", [fl, "/"]))
}

is_forbidden_dep(dep) if {
	dep_lower := lower(dep)
	some f in forbidden_crypto_deps
	fl := lower(f)
	endswith(dep_lower, concat("", ["/", fl]))
}

is_forbidden_dep(dep) if {
	dep_lower := lower(dep)
	some f in forbidden_crypto_deps
	fl := lower(f)
	contains(dep_lower, concat("", ["/", fl, "/"]))
}

is_forbidden_dep(dep) if {
	dep_lower := lower(dep)
	some f in forbidden_crypto_deps
	fl := lower(f)
	contains(dep_lower, concat("", ["/", fl, "@"]))
}

is_forbidden_dep(dep) if {
	dep_lower := lower(dep)
	some f in forbidden_crypto_deps
	fl := lower(f)
	contains(dep_lower, concat("", ["/", fl, ":"]))
}

is_forbidden_dep(dep) if {
	dep_lower := lower(dep)
	some f in forbidden_crypto_deps
	fl := lower(f)
	contains(dep_lower, concat("", ["#", fl, "@"]))
}

is_forbidden_dep(dep) if {
	dep_lower := lower(dep)
	some f in forbidden_crypto_deps
	fl := lower(f)
	endswith(dep_lower, concat("", ["#", fl]))
}

is_forbidden_dep(dep) if {
	dep_lower := lower(dep)
	segments := split(replace(dep_lower, "#", "/"), "/")
	some seg in segments
	some f in forbidden_crypto_deps
	token_matches_dep(seg, lower(f))
}

deny contains msg if {
	"evaluation_time_rfc3339" in object.keys(input)
	not rfc3339_to_epoch_s(object.get(input, "evaluation_time_rfc3339", null))
	msg := "INVALID_EVALUATION_TIME: evaluation_time_rfc3339 must be a valid RFC 3339 timestamp"
}

deny contains msg if {
	"evaluation_time_rfc3339" in object.keys(input)
	eval_epoch := rfc3339_to_epoch_s(object.get(input, "evaluation_time_rfc3339", null))
	eval_epoch < rfc3339_to_epoch_s(policy_not_before_rfc3339)
	msg := "TIME_BACKDATE_VIOLATION: evaluation_time_rfc3339 precedes policy_not_before_rfc3339"
}

deny contains msg if {
	not is_string(object.get(input, "tls_version", null))
	msg := "MISSING_TLS_VERSION: TLSv1.3 string required"
}

deny contains msg if {
	tls_ver := object.get(input, "tls_version", null)
	is_string(tls_ver)
	tls_ver != "TLSv1.3"
	msg := sprintf("FORBIDDEN_TLS_VERSION: %s (only TLSv1.3 allowed)", [tls_ver])
}

deny contains msg if {
	not is_array(object.get(input, "tls_ciphers", null))
	msg := "MISSING_TLS_CIPHERS: tls_ciphers must be a non-empty array"
}

deny contains msg if {
	ciphers := object.get(input, "tls_ciphers", null)
	is_array(ciphers)
	count(ciphers) == 0
	msg := "MISSING_TLS_CIPHERS: TLS_AES_256_GCM_SHA384 required"
}

deny contains msg if {
	ciphers := object.get(input, "tls_ciphers", null)
	is_array(ciphers)
	some cipher in ciphers
	not is_string(cipher)
	msg := "INVALID_TLS_CIPHER: cipher entry must be a string"
}

deny contains msg if {
	ciphers := object.get(input, "tls_ciphers", null)
	is_array(ciphers)
	some cipher in ciphers
	is_string(cipher)
	not cipher in allowed_tls_ciphers
	msg := sprintf("FORBIDDEN_TLS_CIPHER: %s (only TLS_AES_256_GCM_SHA384 allowed)", [cipher])
}

deny contains msg if {
	not is_array(object.get(input, "kex_groups", null))
	msg := "MISSING_KEX_GROUPS: kex_groups must be a non-empty array"
}

deny contains msg if {
	groups := object.get(input, "kex_groups", null)
	is_array(groups)
	count(groups) == 0
	msg := "MISSING_KEX_GROUPS: MLKEM1024 or SecP384r1MLKEM1024 required"
}

deny contains msg if {
	groups := object.get(input, "kex_groups", null)
	is_array(groups)
	some grp in groups
	not is_string(grp)
	msg := "INVALID_KEX_GROUP: kex_groups entry must be a string"
}

deny contains msg if {
	groups := object.get(input, "kex_groups", null)
	is_array(groups)
	some grp in groups
	is_string(grp)
	not grp in allowed_kex_groups
	msg := sprintf("FORBIDDEN_KEX_GROUP: %s", [grp])
}

deny contains msg if {
	not is_array(object.get(input, "signature_entries", null))
	msg := "MISSING_SIGNATURE_ENTRIES: signature_entries must be a non-empty array"
}

deny contains msg if {
	entries := object.get(input, "signature_entries", null)
	is_array(entries)
	count(entries) == 0
	msg := "MISSING_SIGNATURE_ENTRIES"
}

deny contains msg if {
	entries := object.get(input, "signature_entries", null)
	is_array(entries)
	some entry in entries
	not is_object(entry)
	msg := "INVALID_SIGNATURE_ENTRY: signature entry must be an object"
}

deny contains msg if {
	entries := object.get(input, "signature_entries", null)
	is_array(entries)
	some entry in entries
	is_object(entry)
	not is_non_empty_string(object.get(entry, "algorithm", null))
	msg := "MISSING_SIGNATURE_ALGORITHM: signature entry requires non-empty string algorithm"
}

deny contains msg if {
	entries := object.get(input, "signature_entries", null)
	is_array(entries)
	some entry in entries
	is_object(entry)
	not is_non_empty_string(object.get(entry, "usage", null))
	msg := "MISSING_SIGNATURE_USAGE: signature entry requires non-empty string usage"
}

deny contains msg if {
	entries := object.get(input, "signature_entries", null)
	is_array(entries)
	some entry in entries
	is_object(entry)
	alg := object.get(entry, "algorithm", null)
	is_non_empty_string(alg)
	not alg in cnsa2_native_sigs
	not alg in transitional_x509_oidc_sigs
	msg := sprintf("FORBIDDEN_SIGNATURE_ALGORITHM: %s", [alg])
}

deny contains msg if {
	entries := object.get(input, "signature_entries", null)
	is_array(entries)
	some entry in entries
	is_object(entry)
	alg := object.get(entry, "algorithm", null)
	is_non_empty_string(alg)
	alg in transitional_x509_oidc_sigs
	not is_transitional_usage(entry)
	msg := sprintf("TRANSITIONAL_SIG_MISUSE: %s allowed only for x509_or_oidc_transitional", [alg])
}

is_transitional_usage(entry) if {
	usage := object.get(entry, "usage", null)
	is_string(usage)
	usage == "x509_or_oidc_transitional"
}

deny contains msg if {
	entries := object.get(input, "signature_entries", null)
	is_array(entries)
	some entry in entries
	is_object(entry)
	alg := object.get(entry, "algorithm", null)
	is_non_empty_string(alg)
	alg in transitional_x509_oidc_sigs
	not has_valid_derogation(entry)
	msg := sprintf("MISSING_DEROGATION: transitional %s requires valid unexpired derogation metadata", [alg])
}

has_valid_derogation(entry) if {
	d := object.get(entry, "derogation", null)
	is_object(d)
	is_non_empty_string(object.get(d, "authority", null))
	valid_rfc3339_unexpired(object.get(d, "expiry", null))
	ctrls := object.get(d, "compensating_controls", null)
	is_array(ctrls)
	count(ctrls) > 0
	every ctrl in ctrls {
		is_non_empty_string(ctrl)
	}
}

deny contains msg if {
	not is_array(object.get(input, "hash_algorithms", null))
	msg := "MISSING_HASH_ALGORITHMS: hash_algorithms must be a non-empty array"
}

deny contains msg if {
	hashes := object.get(input, "hash_algorithms", null)
	is_array(hashes)
	count(hashes) == 0
	msg := "MISSING_HASH_ALGORITHMS"
}

deny contains msg if {
	hashes := object.get(input, "hash_algorithms", null)
	is_array(hashes)
	some h in hashes
	not is_string(h)
	msg := "INVALID_HASH_ALGORITHM: hash_algorithms entry must be a string"
}

deny contains msg if {
	hashes := object.get(input, "hash_algorithms", null)
	is_array(hashes)
	some h in hashes
	is_string(h)
	not h in allowed_hashes
	msg := sprintf("FORBIDDEN_HASH_ALGORITHM: %s", [h])
}

deny contains msg if {
	not is_array(object.get(input, "dependencies", null))
	msg := "MISSING_DEPENDENCIES: dependencies must be an array"
}

deny contains msg if {
	deps := object.get(input, "dependencies", null)
	is_array(deps)
	some dep in deps
	not is_string(dep)
	msg := "INVALID_DEPENDENCY: dependency entry must be a string"
}

deny contains msg if {
	deps := object.get(input, "dependencies", null)
	is_array(deps)
	some dep in deps
	is_string(dep)
	is_forbidden_dep(dep)
	msg := sprintf("FORBIDDEN_CRYPTO_DEPENDENCY: %s", [dep])
}

deny contains msg if {
	zone := object.get(input, "zone", null)
	is_string(zone)
	zone in fips_post_required_zones
	not is_true(object.get(input, "fips_post_verified", null))
	msg := sprintf("FIPS_GATE_FAIL: %s requires fips_post_verified == true", [zone])
}

deny contains msg if {
	"fips_post_verified" in object.keys(input)
	not is_boolean(object.get(input, "fips_post_verified", null))
	msg := "INVALID_FIPS_POST_VERIFIED: fips_post_verified must be a boolean"
}

deny contains msg if {
	zone := object.get(input, "zone", null)
	is_string(zone)
	zone in fips_post_required_zones
	not is_positive_int(object.get(input, "fips_version", null))
	msg := sprintf("FIPS_GATE_FAIL: %s requires integer fips_version > 0", [zone])
}

deny contains msg if {
	"fips_version" in object.keys(input)
	not is_positive_int(object.get(input, "fips_version", null))
	msg := "INVALID_FIPS_VERSION: fips_version must be an integer > 0"
}

deny contains msg if {
	not is_string(object.get(input, "zone", null))
	msg := "MISSING_ZONE: zone string is required"
}

deny contains msg if {
	zone := object.get(input, "zone", null)
	is_string(zone)
	not zone in allowed_zones
	msg := sprintf("UNDECLARED_ZONE: %s (must be one of Z0-specs..Z4-ci-deploy)", [zone])
}
