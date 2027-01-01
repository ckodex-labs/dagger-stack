package ckodex.monorepo.supply_chain

import rego.v1

denied_licenses := {
	"GPL-2.0-only",
	"GPL-2.0-or-later",
	"GPL-3.0-only",
	"GPL-3.0-or-later",
	"LGPL-2.1-only",
	"LGPL-2.1-or-later",
	"AGPL-3.0-only",
	"AGPL-3.0-or-later",
}

copyleft_prefixes := {
	"gpl-",
	"lgpl-",
	"agpl-",
	"gplv",
	"lgplv",
	"agplv",
	"gpl2",
	"gpl3",
	"lgpl2",
	"lgpl3",
	"agpl3",
}

copyleft_exact := {"gpl", "lgpl", "agpl"}

required_sbom_formats := {"cyclonedx-1.7"}

zero_sha256_digest := "sha256:0000000000000000000000000000000000000000000000000000000000000000"

is_true(v) if {
	is_boolean(v)
	v == true
}

is_non_empty_string(v) if {
	is_string(v)
	trim_space(v) != ""
}

valid_sha256_digest(d) if {
	is_string(d)
	startswith(d, "sha256:")
	d != zero_sha256_digest
	hex_part := trim_prefix(d, "sha256:")
	count(hex_part) == 64
	trim(hex_part, "0123456789abcdef") == ""
}

token_is_copyleft(raw) if {
	t := lower(trim_space(raw))
	t in copyleft_exact
}

token_is_copyleft(raw) if {
	t := lower(trim_space(raw))
	some pfx in copyleft_prefixes
	startswith(t, pfx)
}

expr_has_copyleft(expr) if {
	is_string(expr)
	s1 := replace(expr, "(", " ")
	s2 := replace(s1, ")", " ")
	s3 := replace(s2, "/", " ")
	s4 := replace(s3, ",", " ")
	s5 := replace(s4, "+", " ")
	s6 := replace(s5, ";", " ")
	s7 := replace(s6, "|", " ")
	s8 := replace(s7, "\t", " ")
	s9 := replace(s8, "\n", " ")
	s10 := replace(s9, "\r", " ")
	some tok in split(s10, " ")
	token_is_copyleft(tok)
}

license_is_prohibited(lic) if {
	id := object.get(lic, "id", null)
	is_string(id)
	id in denied_licenses
}

license_is_prohibited(lic) if {
	expr_has_copyleft(object.get(lic, "id", null))
}

license_is_prohibited(lic) if {
	expr_has_copyleft(object.get(lic, "expression", null))
}

deny contains msg if {
	not is_object(object.get(input, "build", null))
	msg := "AIRGAP_VIOLATION: build.offline must be true"
}

deny contains msg if {
	build := object.get(input, "build", null)
	is_object(build)
	not is_true(object.get(build, "offline", null))
	msg := "AIRGAP_VIOLATION: build.offline must be true"
}

deny contains msg if {
	not is_object(object.get(input, "sbom", null))
	msg := "MISSING_SBOM_FORMATS: sbom object is required"
}

deny contains msg if {
	sbom := object.get(input, "sbom", null)
	is_object(sbom)
	not is_array(object.get(sbom, "formats", null))
	msg := "MISSING_SBOM_FORMATS: sbom.formats must be an array"
}

deny contains msg if {
	sbom := object.get(input, "sbom", null)
	is_object(sbom)
	formats := object.get(sbom, "formats", null)
	is_array(formats)
	some fmt in required_sbom_formats
	not fmt in formats
	msg := sprintf("MISSING_SBOM_FORMAT: %s is mandatory", [fmt])
}

deny contains msg if {
	sbom := object.get(input, "sbom", null)
	is_object(sbom)
	formats := object.get(sbom, "formats", null)
	is_array(formats)
	some fmt in formats
	is_string(fmt)
	startswith(lower(trim_space(fmt)), "spdx")
	msg := sprintf("PROHIBITED_SBOM_FORMAT: %s is retired; use cyclonedx-1.7", [fmt])
}

deny contains msg if {
	sbom := object.get(input, "sbom", null)
	is_object(sbom)
	not is_array(object.get(sbom, "components", null))
	msg := "MISSING_SBOM_COMPONENTS: sbom.components must be an array"
}

deny contains msg if {
	sbom := object.get(input, "sbom", null)
	is_object(sbom)
	comps := object.get(sbom, "components", null)
	is_array(comps)
	some comp in comps
	not is_object(comp)
	msg := "INVALID_SBOM_COMPONENT: component must be an object"
}

deny contains msg if {
	sbom := object.get(input, "sbom", null)
	is_object(sbom)
	comps := object.get(sbom, "components", null)
	is_array(comps)
	some comp in comps
	is_object(comp)
	not is_array(object.get(comp, "licenses", null))
	msg := sprintf("INVALID_SBOM_LICENSES: %s licenses must be an array", [object.get(comp, "purl", "<unknown>")])
}

deny contains msg if {
	sbom := object.get(input, "sbom", null)
	is_object(sbom)
	comps := object.get(sbom, "components", null)
	is_array(comps)
	some comp in comps
	is_object(comp)
	lics := object.get(comp, "licenses", null)
	is_array(lics)
	some lic in lics
	not is_object(lic)
	msg := sprintf("INVALID_LICENSE_ENTRY: %s license entry must be an object", [object.get(comp, "purl", "<unknown>")])
}

deny contains msg if {
	sbom := object.get(input, "sbom", null)
	is_object(sbom)
	comps := object.get(sbom, "components", null)
	is_array(comps)
	some comp in comps
	is_object(comp)
	lics := object.get(comp, "licenses", null)
	is_array(lics)
	some lic in lics
	is_object(lic)
	not is_non_empty_string(object.get(lic, "id", null))
	not is_non_empty_string(object.get(lic, "expression", null))
	msg := sprintf("INVALID_LICENSE_ENTRY: %s requires non-empty license id or expression", [object.get(comp, "purl", "<unknown>")])
}

deny contains msg if {
	sbom := object.get(input, "sbom", null)
	is_object(sbom)
	comps := object.get(sbom, "components", null)
	is_array(comps)
	some comp in comps
	is_object(comp)
	lics := object.get(comp, "licenses", null)
	is_array(lics)
	some lic in lics
	is_object(lic)
	license_is_prohibited(lic)
	msg := sprintf("PROHIBITED_LICENSE: %s uses copyleft license %s", [
		object.get(comp, "purl", "<unknown>"),
		object.get(lic, "id", object.get(lic, "expression", "<unknown>")),
	])
}

deny contains msg if {
	not is_object(object.get(input, "dagger_lock", null))
	msg := "MISSING_DAGGER_LOCK: dagger_lock.references array is required"
}

deny contains msg if {
	lock := object.get(input, "dagger_lock", null)
	is_object(lock)
	not is_array(object.get(lock, "references", null))
	msg := "MISSING_DAGGER_LOCK: dagger_lock.references must be an array"
}

deny contains msg if {
	lock := object.get(input, "dagger_lock", null)
	is_object(lock)
	refs := object.get(lock, "references", null)
	is_array(refs)
	some ref in refs
	not is_object(ref)
	msg := "UNPINNED_ARTIFACT: dagger_lock reference must be an object"
}

deny contains msg if {
	lock := object.get(input, "dagger_lock", null)
	is_object(lock)
	refs := object.get(lock, "references", null)
	is_array(refs)
	some ref in refs
	is_object(ref)
	not is_non_empty_string(object.get(ref, "name", null))
	msg := "UNPINNED_ARTIFACT: dagger_lock reference requires non-empty name"
}

deny contains msg if {
	lock := object.get(input, "dagger_lock", null)
	is_object(lock)
	refs := object.get(lock, "references", null)
	is_array(refs)
	some ref in refs
	is_object(ref)
	not valid_sha256_digest(object.get(ref, "digest", null))
	msg := sprintf("UNPINNED_ARTIFACT: %s lacks valid non-zero sha256: digest", [object.get(ref, "name", "<unknown>")])
}

deny contains msg if {
	not is_array(object.get(input, "anti_violations", null))
	msg := "MISSING_ANTI_VIOLATIONS: anti_violations must be an array"
}

# Hard anti-invariants dominate aggregate scores
deny contains msg if {
	anti := object.get(input, "anti_violations", null)
	is_array(anti)
	count(anti) > 0
	some v in anti
	msg := sprintf("ANTI_INVARIANT_VIOLATION: %s", [v])
}
