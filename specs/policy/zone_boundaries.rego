package ckodex.monorepo.zones

import rego.v1

allowed_dependencies := {
	"Z0-specs": set(),
	"Z1-runtime": {"Z0-specs"},
	"Z2-client-core": {"Z0-specs"},
	"Z3-sdks-services": {"Z0-specs", "Z2-client-core"},
	"Z4-ci-deploy": {"Z0-specs", "Z1-runtime", "Z2-client-core", "Z3-sdks-services"},
}

zone_spiffe_identities := {
	"Z0-specs": "spiffe://ckodex.internal/ci/signer/specs",
	"Z1-runtime": "spiffe://ckodex.internal/ci/signer/runtime",
	"Z2-client-core": "spiffe://ckodex.internal/ci/signer/client-core",
	"Z3-sdks-services": "spiffe://ckodex.internal/ci/signer/apps",
	"Z4-ci-deploy": "spiffe://ckodex.internal/ci/signer/platform",
}

deny contains msg if {
	not input.build_graph.edges
	msg := "MISSING_BUILD_GRAPH: build_graph.edges is required"
}

deny contains msg if {
	some edge in input.build_graph.edges
	not allowed_dependencies[edge.source_zone]
	msg := sprintf("UNDECLARED_SOURCE_ZONE: %s", [edge.source_zone])
}

deny contains msg if {
	some edge in input.build_graph.edges
	not allowed_dependencies[edge.target_zone]
	msg := sprintf("UNDECLARED_TARGET_ZONE: %s", [edge.target_zone])
}

deny contains msg if {
	some edge in input.build_graph.edges
	edge.source_zone != edge.target_zone
	allowed := allowed_dependencies[edge.source_zone]
	not edge.target_zone in allowed
	msg := sprintf("ZONE_VIOLATION: %s cannot depend on %s", [edge.source_zone, edge.target_zone])
}

deny contains msg if {
	some claim in input.signing_claims
	expected := zone_spiffe_identities[claim.zone]
	claim.spiffe_id != expected
	msg := sprintf("SPIFFE_ESCALATION_DENIED: zone %s claimed %s (expected %s)", [claim.zone, claim.spiffe_id, expected])
}

deny contains msg if {
	some claim in input.signing_claims
	not zone_spiffe_identities[claim.zone]
	msg := sprintf("UNDECLARED_SIGNING_ZONE: %s", [claim.zone])
}
