package ckodex.monorepo.leased_scope

import rego.v1

scope_sections := {"derive", "heartbeat", "cancel", "evidence_lease", "boot", "shutdown"}

is_non_empty_string(v) if {
	is_string(v)
	trim_space(v) != ""
}

is_non_neg_int(v) if {
	is_number(v)
	floor(v) == v
	v >= 0
}

is_pos_int(v) if {
	is_number(v)
	floor(v) == v
	v > 0
}

is_lower_hex_len(s, n) if {
	is_string(s)
	count(s) == n
	trim(s, "0123456789abcdef") == ""
}

present_sections contains name if {
	some name in scope_sections
	name in object.keys(input)
}

# Default-deny: at least one governed scope section must be present
deny contains msg if {
	count(present_sections) == 0
	msg := "MISSING_SCOPE_INPUT: at least one leased scope operation (derive, heartbeat, cancel, evidence_lease, boot, shutdown) is required"
}

# Every present section must be an object
deny contains msg if {
	some name in present_sections
	not is_object(object.get(input, name, null))
	msg := sprintf("INVALID_SCOPE_SECTION: %s must be an object", [name])
}

# --- derive (I1-I4) ---
derive_bool_fields := {"parent_allow_network", "child_allow_network", "parent_cancelled"}

derive_int_fields := {
	"parent_pool_rank",
	"child_pool_rank",
	"parent_deadline_remaining_ms",
	"child_deadline_ms",
	"parent_budget_steps_remaining",
	"child_budget_steps",
	"parent_budget_wall_ms_remaining",
	"child_budget_wall_ms",
}

deny contains msg if {
	d := object.get(input, "derive", null)
	is_object(d)
	some field in derive_bool_fields
	not is_boolean(object.get(d, field, null))
	msg := sprintf("INVALID_DERIVE_FIELD: %s must be a boolean", [field])
}

deny contains msg if {
	d := object.get(input, "derive", null)
	is_object(d)
	some field in derive_int_fields
	not is_non_neg_int(object.get(d, field, null))
	msg := sprintf("INVALID_DERIVE_FIELD: %s must be a non-negative integer", [field])
}

deny contains msg if {
	d := object.get(input, "derive", null)
	is_object(d)
	not is_non_empty_string(object.get(d, "parent_phase", null))
	msg := "INVALID_DERIVE_FIELD: parent_phase must be a non-empty string"
}

# I1: Authority attenuation only (no pool or network escalation)
deny contains msg if {
	d := object.get(input, "derive", null)
	is_object(d)
	cp := object.get(d, "child_pool_rank", null)
	pp := object.get(d, "parent_pool_rank", null)
	is_non_neg_int(cp)
	is_non_neg_int(pp)
	cp > pp
	msg := "I1 violation: child pool rank exceeds parent pool rank"
}

deny contains msg if {
	d := object.get(input, "derive", null)
	is_object(d)
	cn := object.get(d, "child_allow_network", null)
	pn := object.get(d, "parent_allow_network", null)
	is_boolean(cn)
	is_boolean(pn)
	cn == true
	pn == false
	msg := "I1 violation: child scope cannot enable network when parent forbids it"
}

# I2: Monotonic remaining deadline bound
deny contains msg if {
	d := object.get(input, "derive", null)
	is_object(d)
	cd := object.get(d, "child_deadline_ms", null)
	pd := object.get(d, "parent_deadline_remaining_ms", null)
	is_non_neg_int(cd)
	is_non_neg_int(pd)
	cd > pd
	msg := "I2 violation: child deadline exceeds parent remaining deadline"
}

# I3: Budget carve, never copy
deny contains msg if {
	d := object.get(input, "derive", null)
	is_object(d)
	cb := object.get(d, "child_budget_steps", null)
	pb := object.get(d, "parent_budget_steps_remaining", null)
	is_non_neg_int(cb)
	is_non_neg_int(pb)
	cb > pb
	msg := "I3 violation: child step budget exceeds parent remaining steps"
}

deny contains msg if {
	d := object.get(input, "derive", null)
	is_object(d)
	cw := object.get(d, "child_budget_wall_ms", null)
	pw := object.get(d, "parent_budget_wall_ms_remaining", null)
	is_non_neg_int(cw)
	is_non_neg_int(pw)
	cw > pw
	msg := "I3 violation: child wall-ms budget exceeds parent remaining wall-ms"
}

# I4: Phase guard (Draining / Closed / cancelled parent cannot derive)
deny contains msg if {
	d := object.get(input, "derive", null)
	is_object(d)
	ph := object.get(d, "parent_phase", null)
	is_non_empty_string(ph)
	ph != "serving"
	msg := sprintf("I4 violation: cannot derive while parent phase is %s", [ph])
}

deny contains msg if {
	d := object.get(input, "derive", null)
	is_object(d)
	pc := object.get(d, "parent_cancelled", null)
	is_boolean(pc)
	pc == true
	msg := "I4 violation: cannot derive from cancelled parent scope"
}

# --- heartbeat (I5) ---
deny contains msg if {
	hb := object.get(input, "heartbeat", null)
	is_object(hb)
	not is_non_neg_int(object.get(hb, "missed_count", null))
	msg := "INVALID_HEARTBEAT_FIELD: missed_count must be a non-negative integer"
}

deny contains msg if {
	hb := object.get(input, "heartbeat", null)
	is_object(hb)
	some field in {"remote_revoked", "cancelled"}
	not is_boolean(object.get(hb, field, null))
	msg := sprintf("INVALID_HEARTBEAT_FIELD: %s must be a boolean", [field])
}

# I5: Heartbeat silence / remote revocation cancellation backstop
deny contains msg if {
	hb := object.get(input, "heartbeat", null)
	is_object(hb)
	missed := object.get(hb, "missed_count", null)
	is_non_neg_int(missed)
	missed > 3
	object.get(hb, "cancelled", null) != true
	msg := "I5 violation: heartbeat_missed > 3 must cancel child scope"
}

deny contains msg if {
	hb := object.get(input, "heartbeat", null)
	is_object(hb)
	rev := object.get(hb, "remote_revoked", null)
	is_boolean(rev)
	rev == true
	object.get(hb, "cancelled", null) != true
	msg := "I5 violation: remote revocation must cancel child scope"
}

# --- cancel (I6) ---
deny contains msg if {
	c := object.get(input, "cancel", null)
	is_object(c)
	not is_boolean(object.get(c, "quarantine_observed", null))
	msg := "INVALID_CANCEL_FIELD: quarantine_observed must be a boolean"
}

deny contains msg if {
	c := object.get(input, "cancel", null)
	is_object(c)
	not is_non_empty_string(object.get(c, "effective_cause", null))
	msg := "INVALID_CANCEL_FIELD: effective_cause must be a non-empty string"
}

# I6: Dual-cause Quarantine dominance
deny contains msg if {
	c := object.get(input, "cancel", null)
	is_object(c)
	qo := object.get(c, "quarantine_observed", null)
	is_boolean(qo)
	qo == true
	object.get(c, "effective_cause", null) != "quarantine"
	msg := "I6 violation: quarantine cannot be masked by lower-severity cause"
}

# --- evidence_lease (I7-I8) ---
deny contains msg if {
	el := object.get(input, "evidence_lease", null)
	is_object(el)
	not is_array(object.get(el, "effects", null))
	msg := "INVALID_EVIDENCE_LEASE_FIELD: effects must be a non-empty array"
}

deny contains msg if {
	el := object.get(input, "evidence_lease", null)
	is_object(el)
	effs := object.get(el, "effects", null)
	is_array(effs)
	count(effs) == 0
	msg := "I7 violation: evidence_lease.effects must contain at least emit_receipt"
}

deny contains msg if {
	el := object.get(input, "evidence_lease", null)
	is_object(el)
	some field in {"cancelled", "receipt_emitted"}
	not is_boolean(object.get(el, field, null))
	msg := sprintf("INVALID_EVIDENCE_LEASE_FIELD: %s must be a boolean", [field])
}

deny contains msg if {
	el := object.get(input, "evidence_lease", null)
	is_object(el)
	some field in {"evidence_deadline_ms", "receipt_elapsed_ms"}
	not is_non_neg_int(object.get(el, field, null))
	msg := sprintf("INVALID_EVIDENCE_LEASE_FIELD: %s must be a non-negative integer", [field])
}

# I7: EvidenceLease effect containment ({emit_receipt} only)
deny contains msg if {
	el := object.get(input, "evidence_lease", null)
	is_object(el)
	effs := object.get(el, "effects", null)
	is_array(effs)
	some eff in effs
	not is_string(eff)
	msg := "I7 violation: evidence lease effect must be a string"
}

deny contains msg if {
	el := object.get(input, "evidence_lease", null)
	is_object(el)
	effs := object.get(el, "effects", null)
	is_array(effs)
	some eff in effs
	is_string(eff)
	eff != "emit_receipt"
	msg := sprintf("I7 violation: evidence lease forbids effect '%s'", [eff])
}

# I8: Cancelled work must emit receipt within bounded evidence deadline
deny contains msg if {
	el := object.get(input, "evidence_lease", null)
	is_object(el)
	cancelled := object.get(el, "cancelled", null)
	is_boolean(cancelled)
	cancelled == true
	not is_pos_int(object.get(el, "evidence_deadline_ms", null))
	msg := "I8 violation: evidence_deadline_ms must be > 0 for cancelled scope"
}

deny contains msg if {
	el := object.get(input, "evidence_lease", null)
	is_object(el)
	cancelled := object.get(el, "cancelled", null)
	is_boolean(cancelled)
	cancelled == true
	object.get(el, "receipt_emitted", null) != true
	msg := "I8 violation: cancelled scope must emit receipt"
}

deny contains msg if {
	el := object.get(input, "evidence_lease", null)
	is_object(el)
	cancelled := object.get(el, "cancelled", null)
	is_boolean(cancelled)
	cancelled == true
	elapsed := object.get(el, "receipt_elapsed_ms", null)
	dl := object.get(el, "evidence_deadline_ms", null)
	is_non_neg_int(elapsed)
	is_non_neg_int(dl)
	elapsed > dl
	msg := "I8 violation: cancelled receipt exceeded evidence deadline"
}

# --- boot (I9-I10) ---
deny contains msg if {
	boot := object.get(input, "boot", null)
	is_object(boot)
	not is_non_empty_string(object.get(boot, "scope_urn", null))
	msg := "INVALID_BOOT_FIELD: scope_urn must be a non-empty string"
}

deny contains msg if {
	boot := object.get(input, "boot", null)
	is_object(boot)
	not is_non_empty_string(object.get(boot, "last_shutdown_effective_cause", null))
	msg := "INVALID_BOOT_FIELD: last_shutdown_effective_cause must be a non-empty string"
}

deny contains msg if {
	boot := object.get(input, "boot", null)
	is_object(boot)
	not is_non_empty_string(object.get(boot, "target_phase", null))
	msg := "INVALID_BOOT_FIELD: target_phase must be a non-empty string"
}

deny contains msg if {
	boot := object.get(input, "boot", null)
	is_object(boot)
	some field in {"all_deps_granted", "digests_verified", "readiness_receipt_emitted"}
	not is_boolean(object.get(boot, field, null))
	msg := sprintf("INVALID_BOOT_FIELD: %s must be a boolean", [field])
}

# I9: Boot-time Quarantine history gate (requires ML-DSA-87 human/secops reset evidence)
# Pure Rego v1 prefix and CTL checks (no regex.* builtin) for embedded regorus no_std parity.
ctl_chars := {
	"\u0000", "\u0001", "\u0002", "\u0003", "\u0004", "\u0005", "\u0006", "\u0007",
	"\u0008", "\u0009", "\n", "\u000b", "\u000c", "\r", "\u000e", "\u000f",
	"\u0010", "\u0011", "\u0012", "\u0013", "\u0014", "\u0015", "\u0016", "\u0017",
	"\u0018", "\u0019", "\u001a", "\u001b", "\u001c", "\u001d", "\u001e", "\u001f",
	"\u007f",
}

has_ctl_char(s) if {
	some c in ctl_chars
	contains(s, c)
}

valid_actor_suffix(actor, prefix) if {
	is_string(actor)
	startswith(actor, prefix)
	suffix := trim_prefix(actor, prefix)
	count(suffix) > 0
	trim_space(suffix) == suffix
	not has_ctl_char(actor)
}

valid_reset_actor(actor) if {
	valid_actor_suffix(actor, "human:")
}

valid_reset_actor(actor) if {
	valid_actor_suffix(actor, "secops/")
}

valid_reset_actor(actor) if {
	valid_actor_suffix(actor, "spiffe://ckodex.internal/secops/")
}

valid_reset_evidence(boot) if {
	ev := object.get(boot, "reset_evidence", null)
	is_object(ev)
	alg := object.get(ev, "algorithm", null)
	is_string(alg)
	alg == "ML-DSA-87"
	valid_reset_actor(object.get(ev, "approved_by_actor", null))
	boot_urn := object.get(boot, "scope_urn", null)
	ev_urn := object.get(ev, "scope_urn", null)
	is_non_empty_string(boot_urn)
	is_non_empty_string(ev_urn)
	ev_urn == boot_urn
	is_lower_hex_len(object.get(ev, "reset_sha384", null), 96)
	is_lower_hex_len(object.get(ev, "signature_hex", null), 9254)
}

deny contains msg if {
	boot := object.get(input, "boot", null)
	is_object(boot)
	object.get(boot, "last_shutdown_effective_cause", null) == "quarantine"
	not valid_reset_evidence(boot)
	msg := "I9 violation: quarantine boot refused without valid ML-DSA-87 human/secops reset evidence"
}

# I10: Readiness requires dependency grants, verified digests, and readiness receipt
deny contains msg if {
	boot := object.get(input, "boot", null)
	is_object(boot)
	object.get(boot, "target_phase", null) in {"ready", "serving"}
	object.get(boot, "all_deps_granted", null) != true
	msg := "I10 violation: ready phase requires all dependencies granted"
}

deny contains msg if {
	boot := object.get(input, "boot", null)
	is_object(boot)
	object.get(boot, "target_phase", null) in {"ready", "serving"}
	object.get(boot, "digests_verified", null) != true
	msg := "I10 violation: ready phase requires verified lock and policy digests"
}

deny contains msg if {
	boot := object.get(input, "boot", null)
	is_object(boot)
	object.get(boot, "target_phase", null) in {"ready", "serving"}
	object.get(boot, "readiness_receipt_emitted", null) != true
	msg := "I10 violation: ready phase requires readiness receipt"
}

# --- shutdown (I11-I12) ---
shutdown_int_fields := {
	"open_children",
	"shutdown_deadline_ms",
	"settle_ms",
	"cancel_ms",
	"abort_ms",
	"finalize_ms",
	"release_ms",
}

deny contains msg if {
	sd := object.get(input, "shutdown", null)
	is_object(sd)
	not is_non_empty_string(object.get(sd, "target_phase", null))
	msg := "INVALID_SHUTDOWN_FIELD: target_phase must be a non-empty string"
}

deny contains msg if {
	sd := object.get(input, "shutdown", null)
	is_object(sd)
	some field in shutdown_int_fields
	not is_non_neg_int(object.get(sd, field, null))
	msg := sprintf("INVALID_SHUTDOWN_FIELD: %s must be a non-negative integer", [field])
}

# I11-I12: Orphan-free shutdown & phase budget sum bound
deny contains msg if {
	sd := object.get(input, "shutdown", null)
	is_object(sd)
	object.get(sd, "target_phase", null) == "closed"
	oc := object.get(sd, "open_children", null)
	is_non_neg_int(oc)
	oc > 0
	msg := "I11 violation: cannot close scope with open child scopes"
}

deny contains msg if {
	sd := object.get(input, "shutdown", null)
	is_object(sd)
	not is_pos_int(object.get(sd, "finalize_ms", null))
	msg := "I12 violation: finalize_ms must be > 0"
}

deny contains msg if {
	sd := object.get(input, "shutdown", null)
	is_object(sd)
	s := object.get(sd, "settle_ms", null)
	c := object.get(sd, "cancel_ms", null)
	a := object.get(sd, "abort_ms", null)
	f := object.get(sd, "finalize_ms", null)
	r := object.get(sd, "release_ms", null)
	dl := object.get(sd, "shutdown_deadline_ms", null)
	is_non_neg_int(s)
	is_non_neg_int(c)
	is_non_neg_int(a)
	is_non_neg_int(f)
	is_non_neg_int(r)
	is_non_neg_int(dl)
	total := (((s + c) + a) + f) + r
	total > dl
	msg := "I12 violation: shutdown phase budgets exceed shutdown_deadline_ms"
}
