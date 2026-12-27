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
}

required_sbom_formats := {"spdx-2.3", "cyclonedx-1.7"}

deny contains msg if {
	some comp in input.sbom.components
	some lic in comp.licenses
	lic.id in denied_licenses
	msg := sprintf("PROHIBITED_LICENSE: %s uses %s", [comp.purl, lic.id])
}

deny contains msg if {
	some ref in input.dagger_lock.references
	not startswith(ref.digest, "sha256:")
	msg := sprintf("UNPINNED_ARTIFACT: %s lacks immutable sha256: digest", [ref.name])
}

deny contains msg if {
	not input.build.offline
	msg := "AIRGAP_VIOLATION: build.offline must be true"
}

deny contains msg if {
	not input.sbom.formats
	msg := "MISSING_SBOM_FORMATS: sbom.formats is required"
}

deny contains msg if {
	some fmt in required_sbom_formats
	not fmt in input.sbom.formats
	msg := sprintf("MISSING_SBOM_FORMAT: %s is mandatory", [fmt])
}

# Hard anti-invariants dominate aggregate scores
deny contains msg if {
	count(input.anti_violations) > 0
	some v in input.anti_violations
	msg := sprintf("ANTI_INVARIANT_VIOLATION: %s", [v])
}
