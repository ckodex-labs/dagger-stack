package ckodex.monorepo.leased_scope

import rego.v1

# Default-deny: at least one governed scope section must be present
deny contains msg if {
	not input.derive
	not input.heartbeat
	not input.cancel
	not input.evidence_lease
	not input.boot
	not input.shutdown
	msg := "MISSING_SCOPE_INPUT: at least one leased scope operation (derive, heartbeat, cancel, evidence_lease, boot, shutdown) is required"
}

# I1: Authority attenuation only (no pool or network escalation)
deny contains msg if {
	d := input.derive
	d.child_pool_rank > d.parent_pool_rank
	msg := "I1 violation: child pool rank exceeds parent pool rank"
}

deny contains msg if {
	d := input.derive
	d.child_allow_network == true
	d.parent_allow_network == false
	msg := "I1 violation: child scope cannot enable network when parent forbids it"
}

# I2: Monotonic remaining deadline bound
deny contains msg if {
	d := input.derive
	d.child_deadline_ms > d.parent_deadline_remaining_ms
	msg := "I2 violation: child deadline exceeds parent remaining deadline"
}

# I3: Budget carve, never copy
deny contains msg if {
	d := input.derive
	d.child_budget_steps > d.parent_budget_steps_remaining
	msg := "I3 violation: child step budget exceeds parent remaining steps"
}

deny contains msg if {
	d := input.derive
	d.child_budget_wall_ms > d.parent_budget_wall_ms_remaining
	msg := "I3 violation: child wall-ms budget exceeds parent remaining wall-ms"
}

# I4: Phase guard (Draining / Closed / cancelled parent cannot derive)
deny contains msg if {
	d := input.derive
	d.parent_phase != "serving"
	msg := sprintf("I4 violation: cannot derive while parent phase is %s", [d.parent_phase])
}

deny contains msg if {
	d := input.derive
	d.parent_cancelled == true
	msg := "I4 violation: cannot derive from cancelled parent scope"
}

# I5: Heartbeat silence / remote revocation cancellation backstop
deny contains msg if {
	hb := input.heartbeat
	hb.missed_count > 3
	hb.cancelled != true
	msg := "I5 violation: heartbeat_missed > 3 must cancel child scope"
}

deny contains msg if {
	hb := input.heartbeat
	hb.remote_revoked == true
	hb.cancelled != true
	msg := "I5 violation: remote revocation must cancel child scope"
}

# I6: Dual-cause Quarantine dominance
deny contains msg if {
	c := input.cancel
	c.quarantine_observed == true
	c.effective_cause != "quarantine"
	msg := "I6 violation: quarantine cannot be masked by lower-severity cause"
}

# I7: EvidenceLease effect containment ({emit_receipt} only)
deny contains msg if {
	some eff in input.evidence_lease.effects
	eff != "emit_receipt"
	msg := sprintf("I7 violation: evidence lease forbids effect '%s'", [eff])
}

# I8: Cancelled work must emit receipt within bounded evidence deadline
deny contains msg if {
	el := input.evidence_lease
	el.cancelled == true
	el.evidence_deadline_ms <= 0
	msg := "I8 violation: evidence_deadline_ms must be > 0 for cancelled scope"
}

deny contains msg if {
	el := input.evidence_lease
	el.cancelled == true
	el.receipt_emitted != true
	msg := "I8 violation: cancelled scope must emit receipt"
}

deny contains msg if {
	el := input.evidence_lease
	el.cancelled == true
	el.receipt_elapsed_ms > el.evidence_deadline_ms
	msg := "I8 violation: cancelled receipt exceeded evidence deadline"
}

# I9: Boot-time Quarantine history gate (requires ML-DSA-87 human/secops reset evidence)
valid_reset_actor(actor) if {
	startswith(actor, "human:")
}

valid_reset_actor(actor) if {
	startswith(actor, "secops/")
}

valid_reset_evidence(boot) if {
	ev := boot.reset_evidence
	ev.algorithm == "ML-DSA-87"
	valid_reset_actor(ev.approved_by_actor)
	ev.scope_urn == boot.scope_urn
	count(ev.reset_sha384) > 0
	count(ev.signature_hex) > 0
}

deny contains msg if {
	boot := input.boot
	boot.last_shutdown_effective_cause == "quarantine"
	not valid_reset_evidence(boot)
	msg := "I9 violation: quarantine boot refused without valid ML-DSA-87 human/secops reset evidence"
}

# I10: Readiness requires dependency grants, verified digests, and readiness receipt
deny contains msg if {
	boot := input.boot
	boot.target_phase == "ready"
	boot.all_deps_granted != true
	msg := "I10 violation: ready phase requires all dependencies granted"
}

deny contains msg if {
	boot := input.boot
	boot.target_phase == "ready"
	boot.digests_verified != true
	msg := "I10 violation: ready phase requires verified lock and policy digests"
}

deny contains msg if {
	boot := input.boot
	boot.target_phase == "ready"
	boot.readiness_receipt_emitted != true
	msg := "I10 violation: ready phase requires readiness receipt"
}

# I11-I12: Orphan-free shutdown & phase budget sum bound
deny contains msg if {
	sd := input.shutdown
	sd.target_phase == "closed"
	sd.open_children > 0
	msg := "I11 violation: cannot close scope with open child scopes"
}

deny contains msg if {
	sd := input.shutdown
	sd.finalize_ms <= 0
	msg := "I12 violation: finalize_ms must be > 0"
}

deny contains msg if {
	sd := input.shutdown
	total := (((sd.settle_ms + sd.cancel_ms) + sd.abort_ms) + sd.finalize_ms) + sd.release_ms
	total > sd.shutdown_deadline_ms
	msg := "I12 violation: shutdown phase budgets exceed shutdown_deadline_ms"
}
