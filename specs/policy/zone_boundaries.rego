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
	not is_object(object.get(input, "build_graph", null))
	msg := "MISSING_BUILD_GRAPH: build_graph.edges array is required"
}

deny contains msg if {
	bg := object.get(input, "build_graph", null)
	is_object(bg)
	not is_array(object.get(bg, "edges", null))
	msg := "MISSING_BUILD_GRAPH: build_graph.edges must be an array"
}

deny contains msg if {
	bg := object.get(input, "build_graph", null)
	is_object(bg)
	edges := object.get(bg, "edges", null)
	is_array(edges)
	some edge in edges
	not is_object(edge)
	msg := "INVALID_BUILD_EDGE: edge must be an object"
}

deny contains msg if {
	bg := object.get(input, "build_graph", null)
	is_object(bg)
	edges := object.get(bg, "edges", null)
	is_array(edges)
	some edge in edges
	is_object(edge)
	not is_string(object.get(edge, "source_zone", null))
	msg := "INVALID_BUILD_EDGE: source_zone must be a string"
}

deny contains msg if {
	bg := object.get(input, "build_graph", null)
	is_object(bg)
	edges := object.get(bg, "edges", null)
	is_array(edges)
	some edge in edges
	is_object(edge)
	not is_string(object.get(edge, "target_zone", null))
	msg := "INVALID_BUILD_EDGE: target_zone must be a string"
}

deny contains msg if {
	bg := object.get(input, "build_graph", null)
	is_object(bg)
	edges := object.get(bg, "edges", null)
	is_array(edges)
	some edge in edges
	is_object(edge)
	src := object.get(edge, "source_zone", null)
	is_string(src)
	not allowed_dependencies[src]
	msg := sprintf("UNDECLARED_SOURCE_ZONE: %s", [src])
}

deny contains msg if {
	bg := object.get(input, "build_graph", null)
	is_object(bg)
	edges := object.get(bg, "edges", null)
	is_array(edges)
	some edge in edges
	is_object(edge)
	dst := object.get(edge, "target_zone", null)
	is_string(dst)
	not allowed_dependencies[dst]
	msg := sprintf("UNDECLARED_TARGET_ZONE: %s", [dst])
}

deny contains msg if {
	bg := object.get(input, "build_graph", null)
	is_object(bg)
	edges := object.get(bg, "edges", null)
	is_array(edges)
	some edge in edges
	is_object(edge)
	src := object.get(edge, "source_zone", null)
	dst := object.get(edge, "target_zone", null)
	is_string(src)
	is_string(dst)
	src == "Z0-specs"
	dst == "Z0-specs"
	msg := "ZONE_VIOLATION: Z0-specs cannot depend on Z0-specs"
}

deny contains msg if {
	bg := object.get(input, "build_graph", null)
	is_object(bg)
	edges := object.get(bg, "edges", null)
	is_array(edges)
	some edge in edges
	is_object(edge)
	src := object.get(edge, "source_zone", null)
	dst := object.get(edge, "target_zone", null)
	is_string(src)
	is_string(dst)
	src != dst
	allowed := allowed_dependencies[src]
	not dst in allowed
	msg := sprintf("ZONE_VIOLATION: %s cannot depend on %s", [src, dst])
}

deny contains msg if {
	not is_array(object.get(input, "signing_claims", null))
	msg := "MISSING_SIGNING_CLAIMS: signing_claims must be an array"
}

deny contains msg if {
	claims := object.get(input, "signing_claims", null)
	is_array(claims)
	some claim in claims
	not is_object(claim)
	msg := "INVALID_SIGNING_CLAIM: claim must be an object"
}

deny contains msg if {
	claims := object.get(input, "signing_claims", null)
	is_array(claims)
	some claim in claims
	is_object(claim)
	not is_string(object.get(claim, "zone", null))
	msg := "INVALID_SIGNING_CLAIM: zone must be a string"
}

deny contains msg if {
	claims := object.get(input, "signing_claims", null)
	is_array(claims)
	some claim in claims
	is_object(claim)
	not is_string(object.get(claim, "spiffe_id", null))
	msg := "INVALID_SIGNING_CLAIM: spiffe_id must be a string"
}

deny contains msg if {
	claims := object.get(input, "signing_claims", null)
	is_array(claims)
	some claim in claims
	is_object(claim)
	zone := object.get(claim, "zone", null)
	is_string(zone)
	not zone_spiffe_identities[zone]
	msg := sprintf("UNDECLARED_SIGNING_ZONE: %s", [zone])
}

deny contains msg if {
	claims := object.get(input, "signing_claims", null)
	is_array(claims)
	some claim in claims
	is_object(claim)
	zone := object.get(claim, "zone", null)
	sid := object.get(claim, "spiffe_id", null)
	is_string(zone)
	is_string(sid)
	expected := zone_spiffe_identities[zone]
	sid != expected
	msg := sprintf("SPIFFE_ESCALATION_DENIED: zone %s claimed %s (expected %s)", [zone, sid, expected])
}
