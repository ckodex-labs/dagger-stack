import DaggerParity.Spec

namespace DaggerParity.Proofs

open DaggerParity.Spec

/-! ## Domain A Theorems: Secret URI & Scrubbing Parity -/

theorem secret_bare_or_legacy_always_rejected
    (pathNonEmpty : Bool) (plaintextLen : Nat) :
    validSecretSpec .bareOrLegacy pathNonEmpty plaintextLen = false := by
  rfl

theorem secret_over_128k_always_rejected
    (scheme : SecretScheme) (pathNonEmpty : Bool) (len : Nat)
    (h : len > SECRET_MAX_BYTES) :
    validSecretSpec scheme pathNonEmpty len = false := by
  unfold validSecretSpec
  have hnot : ¬ (len ≤ SECRET_MAX_BYTES) := Nat.not_le_of_gt h
  simp [hnot]

theorem secret_plaintext_noninterference_in_cache_key
    (k h1 h2 : Nat) :
    effectiveCacheKey (some k) h1 = effectiveCacheKey (some k) h2 := by
  rfl

theorem secret_default_cache_key_derived_from_digest
    (digest : Nat) :
    effectiveCacheKey none digest = digest := by
  rfl

/-! ## Domain B Theorems: Workspace Precedence & AOT Codegen Parity -/

theorem workspace_user_overrides_repo_and_base
    (b r u : WorkspaceLayer) (v : Nat) (hu : u.setting = some v) :
    (mergeWorkspace b r u).setting = some v := by
  simp [mergeWorkspace, optOverride, hu]

theorem workspace_included_sdk_never_inherited
    (b r u : WorkspaceLayer) (hr : r.sdkScope = none) (hu : u.sdkScope = none) :
    (mergeWorkspace b r u).sdkScope = none := by
  simp [mergeWorkspace, optOverride, hr, hu]

theorem check_generated_rejects_binding_drift
    (committed generated : Nat) (h : committed ≠ generated) :
    admitWorkspaceCheck true committed generated = false := by
  simp [admitWorkspaceCheck, h]

/-! ## Domain C Theorems: L7 Session Affinity & PR Isolation -/

theorem pr_identity_never_authorized_for_protected_rw
    (tier : BranchTier) :
    authorizePool .PrRunner tier ≠ some .ProtectedRw := by
  cases tier <;> decide

theorem pr_branch_always_enforces_readonly_cache
    (id : WorkloadIdentity) (p : EnginePool)
    (h : authorizePool id .Pr = some p) :
    cacheReadOnlyFor p = true := by
  cases id with
  | ProtectedRunner =>
    simp [authorizePool] at h
    subst h
    rfl
  | PrRunner =>
    simp [authorizePool] at h
    subst h
    rfl
  | Unauthenticated =>
    simp [authorizePool] at h

theorem unauthenticated_always_denied (tier : BranchTier) :
    authorizePool .Unauthenticated tier = none := by
  cases tier <;> rfl

theorem pinned_session_survives_draining
    (pool : EnginePool) :
    resolvePinnedRoute pool pool .Draining true = .Routed pool (cacheReadOnlyFor pool) true := by
  cases pool <;> rfl

theorem pool_mismatch_always_rejected
    (p1 p2 : EnginePool) (st : DrainState) (healthy : Bool) (h : p1 ≠ p2) :
    resolvePinnedRoute p1 p2 st healthy = .Denied := by
  cases p1 <;> cases p2
  · exact absurd rfl h
  · rfl
  · rfl
  · exact absurd rfl h

/-! ## Domain D Theorems: CNSA 2.0 & FIPS 140-3 ABI Parity -/

theorem cnsa2_rejects_tls12_and_legacy
    (tls : TlsVersion) (cipher : TlsCipher) (kex : KexGroup) (sig : SigAlg)
    (tx der : Bool) (htls : tls ≠ .Tls13) :
    admitCrypto tls cipher kex sig tx der = false := by
  cases tls with
  | Tls13 => exact absurd rfl htls
  | Tls12 => rfl
  | TlsLegacy => rfl

theorem cnsa2_rejects_128bit_and_chacha
    (tls : TlsVersion) (cipher : TlsCipher) (kex : KexGroup) (sig : SigAlg)
    (tx der : Bool) (hc : cipher ≠ .Aes256GcmSha384) :
    admitCrypto tls cipher kex sig tx der = false := by
  cases cipher with
  | Aes256GcmSha384 => exact absurd rfl hc
  | Aes128GcmSha256 => cases tls <;> rfl
  | ChaCha20Poly1305 => cases tls <;> rfl

theorem cnsa2_rejects_all_256bit_ecc_and_non_cnsa2_kex
    (tls : TlsVersion) (cipher : TlsCipher) (kex : KexGroup) (sig : SigAlg)
    (tx der : Bool) (hk : kex ≠ .MlKem1024 ∧ kex ≠ .SecP384r1MlKem1024) :
    admitCrypto tls cipher kex sig tx der = false := by
  cases kex with
  | MlKem1024 => exact absurd rfl hk.1
  | SecP384r1MlKem1024 => exact absurd rfl hk.2
  | X25519 => cases tls <;> cases cipher <;> rfl
  | X25519MlKem768 => cases tls <;> cases cipher <;> rfl
  | SecP256r1 => cases tls <;> cases cipher <;> rfl
  | SecP256r1MlKem768 => cases tls <;> cases cipher <;> rfl
  | MlKem768 => cases tls <;> cases cipher <;> rfl
  | SecP384r1Classical => cases tls <;> cases cipher <;> rfl

theorem cnsa2_rejects_all_forbidden_signatures
    (tls : TlsVersion) (cipher : TlsCipher) (kex : KexGroup) (sig : SigAlg)
    (tx der : Bool)
    (hs : sig = .Ed25519 ∨ sig = .EcdsaP256 ∨ sig = .MlDsa65 ∨ sig = .MlDsa44 ∨ sig = .SlhDsa) :
    admitCrypto tls cipher kex sig tx der = false := by
  rcases hs with rfl | rfl | rfl | rfl | rfl <;>
    (cases tls <;> cases cipher <;> cases kex <;> rfl)

theorem transitional_p384_requires_x509_and_derogation
    (tls : TlsVersion) (cipher : TlsCipher) (kex : KexGroup) (tx der : Bool)
    (h : tx = false ∨ der = false) :
    admitCrypto tls cipher kex .EcdsaP384Sha384 tx der = false := by
  rcases h with rfl | rfl <;>
    (cases tls <;> cases cipher <;> cases kex <;> simp [admitCrypto, allowedKex, allowedSig])

theorem ffi_rejects_bad_struct_size_unknown_flags_or_unverified_fips
    (sz minSz maxSz fl fv : Nat) (tailZero pv pf isRel reqLive : Bool)
    (h : sz < minSz ∨ sz > maxSz ∨ (sz > minSz ∧ tailZero = false) ∨ fl ≠ 0 ∨
         pf = true ∨ ((isRel = true ∨ reqLive = true) ∧ (pv = false ∨ fv = 0))) :
    admitFfiInit sz minSz maxSz fl fv tailZero pv pf isRel reqLive = false := by
  unfold admitFfiInit
  rcases h with hlt | hgt | ⟨hgtMin, htz⟩ | hfl | hpf | ⟨hreq, hfips⟩
  · have hnot : ¬ (minSz ≤ sz) := Nat.not_le_of_gt hlt
    simp [hnot]
  · have hnot : ¬ (sz ≤ maxSz) := Nat.not_le_of_gt hgt
    simp [hnot]
  · have hne : sz ≠ minSz := Nat.ne_of_gt hgtMin
    simp [hne, htz]
  · simp [hfl]
  · simp [hpf]
  · rcases hreq with rfl | rfl <;> rcases hfips with rfl | rfl <;> simp

theorem ffi_init_explicit_post_failure_always_rejected
    (sz minSz maxSz fl fv : Nat) (tailZero pv isRel reqLive : Bool) :
    admitFfiInit sz minSz maxSz fl fv tailZero pv true isRel reqLive = false := by
  unfold admitFfiInit
  simp

theorem ffi_init_release_or_live_post_fails_closed
    (sz minSz maxSz fl fv : Nat) (tailZero pv pf isRel reqLive : Bool)
    (hreq : isRel = true ∨ reqLive = true)
    (hfips : pv = false ∨ fv = 0) :
    admitFfiInit sz minSz maxSz fl fv tailZero pv pf isRel reqLive = false := by
  unfold admitFfiInit
  rcases hreq with rfl | rfl <;> rcases hfips with rfl | rfl <;> simp

theorem ffi_init_debug_optional_post_admitted :
    admitFfiInit 32 32 DAGGER_OPTIONS_MAX_STRUCT_SIZE 0 0 true false false false false = true := by
  decide

theorem ffi_options_struct_size_rejects_under_min
    (s : FfiOptionsStruct) (sz : Nat) (tail : List UInt8)
    (h : sz < ffiMinStructSize s) :
    admitOptionsStructSize s sz tail = false := by
  unfold admitOptionsStructSize
  have hnot : ¬ (ffiMinStructSize s ≤ sz) := Nat.not_le_of_gt h
  simp [hnot]

theorem ffi_options_struct_size_rejects_over_max
    (s : FfiOptionsStruct) (sz : Nat) (tail : List UInt8)
    (h : sz > DAGGER_OPTIONS_MAX_STRUCT_SIZE) :
    admitOptionsStructSize s sz tail = false := by
  unfold admitOptionsStructSize
  have hnot : ¬ (sz ≤ DAGGER_OPTIONS_MAX_STRUCT_SIZE) := Nat.not_le_of_gt h
  simp [hnot]

theorem ffi_options_struct_size_rejects_nonzero_tail
    (s : FfiOptionsStruct) (sz : Nat) (tail : List UInt8)
    (hgt : sz > ffiMinStructSize s)
    (hnz : ∃ b ∈ tail, b ≠ 0) :
    admitOptionsStructSize s sz tail = false := by
  unfold admitOptionsStructSize
  have hne : sz ≠ ffiMinStructSize s := Nat.ne_of_gt hgt
  rcases hnz with ⟨b, hb, hbnz⟩
  have hnotAll : tail.all (· == 0) = false := by
    rw [List.all_eq_false]
    exact ⟨b, hb, by simp [hbnz]⟩
  simp [hne, hnotAll]

theorem ffi_options_struct_size_rejects_wrong_tail_length
    (s : FfiOptionsStruct) (sz : Nat) (tail : List UInt8)
    (h : tail.length ≠ sz - ffiMinStructSize s) :
    admitOptionsStructSize s sz tail = false := by
  unfold admitOptionsStructSize
  simp [h]

theorem ffi_options_struct_size_admits_exact_v1 (s : FfiOptionsStruct) :
    admitOptionsStructSize s (ffiMinStructSize s) [] = true := by
  cases s <;> decide

theorem ffi_options_struct_size_admits_v1_plus_8_zero_tail (s : FfiOptionsStruct) :
    admitOptionsStructSize s (ffiMinStructSize s + 8) [0, 0, 0, 0, 0, 0, 0, 0] = true := by
  cases s <;> decide

/-! ## Domain E Theorems: OCI Runtime FSM & Confinement Parity -/

theorem oci_stopped_is_terminal (next : ContainerState) :
    validTransition .Stopped next = false := by
  cases next <;> rfl

theorem oci_creating_cannot_skip_to_running :
    validTransition .Creating .Running = false := by
  rfl

theorem oci_missing_openat2_or_dev_tmpfs_blocks_spawn
    (o f p s : Bool) (h : o = false ∨ f = false ∨ p = false ∨ s = false) :
    canSpawnContainer o f p s = false := by
  rcases h with rfl | rfl | rfl | rfl <;> simp [canSpawnContainer]

/-! ## Domain F Theorems: 6D Vector & Trust-Zone Acyclic DAG -/

theorem anti_invariant_dominates_conformance
    (sv : StateVector) (h : sv.antiCount > 0) :
    isConformant sv = false := by
  unfold isConformant
  have hne : sv.antiCount ≠ 0 := Nat.ne_of_gt h
  simp [hne]

theorem empty_or_unknown_presence_never_conformant
    (sv : StateVector) (h : sv.presence = .Empty ∨ sv.presence = .Unknown) :
    isConformant sv = false := by
  unfold isConformant
  rcases h with hp | hp <;> simp [hp]

theorem trust_zone_edges_strictly_decreasing_acyclic
    (src dst : TrustZone) (h : zoneAllowedEdge src dst = true) :
    zoneRank dst < zoneRank src := by
  cases src <;> cases dst <;> simp [zoneAllowedEdge] at h <;> decide

/-! ## Domain G Theorems: Leased Scope Invariants (I1–I12) -/

theorem scope_i1_derive_rejects_authority_escalation
    (ph : ScopePhase) (pc : Bool) (cp pp : Nat) (cn pn : Bool) (cd pd cb pr : Nat)
    (h : cp > pp ∨ (cn = true ∧ pn = false)) :
    admitDerive ph pc cp pp cn pn cd pd cb pr = false := by
  unfold admitDerive
  rcases h with hpool | ⟨hcn, hpn⟩
  · have hnot : ¬ (cp ≤ pp) := Nat.not_le_of_gt hpool
    simp [hnot]
  · simp [hcn, hpn]

theorem scope_i2_derive_rejects_deadline_extension
    (ph : ScopePhase) (pc : Bool) (cp pp : Nat) (cn pn : Bool) (cd pd cb pr : Nat)
    (h : cd > pd) :
    admitDerive ph pc cp pp cn pn cd pd cb pr = false := by
  unfold admitDerive
  have hnot : ¬ (cd ≤ pd) := Nat.not_le_of_gt h
  simp [hnot]

theorem scope_i3_derive_rejects_budget_overdraw
    (ph : ScopePhase) (pc : Bool) (cp pp : Nat) (cn pn : Bool) (cd pd cb pr : Nat)
    (h : cb > pr) :
    admitDerive ph pc cp pp cn pn cd pd cb pr = false := by
  unfold admitDerive
  have hnot : ¬ (cb ≤ pr) := Nat.not_le_of_gt h
  simp [hnot]

theorem scope_i3_budget_carve_conserves_parent_allocation
    (initial c1 c2 rem1 rem2 : Nat)
    (h1 : carveBudget initial c1 = some rem1)
    (h2 : carveBudget rem1 c2 = some rem2) :
    c1 + c2 + rem2 = initial := by
  unfold carveBudget at h1 h2
  split at h1
  · rename_i hle1
    injection h1 with hr1
    subst hr1
    split at h2
    · rename_i hle2
      injection h2 with hr2
      subst hr2
      rw [Nat.add_assoc, Nat.add_sub_of_le hle2, Nat.add_sub_of_le hle1]
    · cases h2
  · cases h1

theorem scope_i4_derive_rejects_draining_and_non_serving
    (ph : ScopePhase) (pc : Bool) (cp pp : Nat) (cn pn : Bool) (cd pd cb pr : Nat)
    (h : ph ≠ .Serving ∨ pc = true) :
    admitDerive ph pc cp pp cn pn cd pd cb pr = false := by
  unfold admitDerive
  rcases h with hph | hpc
  · cases ph <;> simp_all
  · simp [hpc]

theorem scope_i5_heartbeat_over_three_or_revoke_triggers_cancel
    (missed : Nat) (remoteRevoked : Bool)
    (h : missed > 3 ∨ remoteRevoked = true) :
    heartbeatCancelled missed remoteRevoked = true := by
  unfold heartbeatCancelled
  rcases h with hm | hr
  · simp [hm]
  · simp [hr]

theorem scope_i6_quarantine_dominates_dual_cause_escalation
    (c : CancelCause) :
    escalateCause c .Quarantine = .Quarantine ∧ escalateCause .Quarantine c = .Quarantine := by
  cases c <;> decide

theorem scope_i7_evidence_lease_forbids_non_receipt_effects
    (eff : ScopeEffect) (h : eff ≠ .EmitReceipt) :
    evidenceAllowsEffect eff = false := by
  cases eff with
  | EmitReceipt => exact absurd rfl h
  | DeriveChild => rfl
  | ExecuteQuery => rfl
  | AcquireDependency => rfl
  | MutateState => rfl

theorem scope_i8_cancelled_evidence_requires_cause_and_bounded_receipt
    (hasCause : Bool) (evDeadline elapsed : Nat) (eff : ScopeEffect)
    (h : hasCause = false ∨ eff ≠ .EmitReceipt ∨ evDeadline = 0 ∨ elapsed > evDeadline) :
    admitCancelEvidence hasCause evDeadline elapsed eff = false := by
  unfold admitCancelEvidence
  rcases h with hc | heff | hzd | hov
  · simp [hc]
  · cases eff <;> simp_all [evidenceAllowsEffect]
  · simp [hzd]
  · have hnot : ¬ (elapsed ≤ evDeadline) := Nat.not_le_of_gt hov
    simp [hnot]

theorem scope_i9_history_gate_refuses_unreset_quarantine :
    admitBootHistoryGate (some .Quarantine) false = false := by
  rfl

theorem scope_i10_ready_requires_deps_digests_and_receipt
    (deps lockOk polOk receipt : Bool)
    (h : deps = false ∨ lockOk = false ∨ polOk = false ∨ receipt = false) :
    admitReady deps lockOk polOk receipt = false := by
  rcases h with rfl | rfl | rfl | rfl <;> simp [admitReady]

theorem scope_i11_close_forbids_orphan_children
    (openChildren s c a f r d : Nat) (h : openChildren > 0) :
    admitClose openChildren s c a f r d = false := by
  unfold admitClose
  have hne : openChildren ≠ 0 := Nat.ne_of_gt h
  simp [hne]

theorem scope_i12_close_rejects_phase_budget_overflow_or_zero_finalize
    (openChildren s c a f r d : Nat) (h : f = 0 ∨ s + c + a + f + r > d) :
    admitClose openChildren s c a f r d = false := by
  unfold admitClose
  rcases h with hf | hov
  · simp [hf]
  · have hnot : ¬ (s + c + a + f + r ≤ d) := Nat.not_le_of_gt hov
    simp [hnot]

/-! ## Non-Vacuity Witnesses & Extended Policy Parity Theorems -/

theorem secret_valid_env_admitted :
    validSecretSpec .env true 1024 = true := by
  decide

theorem workspace_check_matching_digest_admitted :
    admitWorkspaceCheck true 42 42 = true := by
  decide

theorem protected_runner_authorized_for_protected_rw :
    authorizePool .ProtectedRunner .Protected = some .ProtectedRw := by
  rfl

theorem cnsa2_valid_mldsa87_admitted :
    admitCrypto .Tls13 .Aes256GcmSha384 .MlKem1024 .MlDsa87 false false = true := by
  rfl

theorem cnsa2_valid_transitional_es384_admitted :
    admitCrypto .Tls13 .Aes256GcmSha384 .SecP384r1MlKem1024 .EcdsaP384Sha384 true true = true := by
  rfl

theorem transitional_rsa_pss_requires_x509_and_derogation
    (tls : TlsVersion) (cipher : TlsCipher) (kex : KexGroup) (tx der : Bool)
    (h : tx = false ∨ der = false) :
    admitCrypto tls cipher kex .RsaPssSha384 tx der = false := by
  rcases h with rfl | rfl <;>
    (cases tls <;> cases cipher <;> cases kex <;> simp [admitCrypto, allowedKex, allowedSig])

theorem cnsa2_rejects_sha256_hash :
    allowedHash .Sha256 = false := by
  rfl

theorem ffi_valid_init_admitted :
    admitFfiInit 32 32 DAGGER_OPTIONS_MAX_STRUCT_SIZE 0 30000 true true false true true = true := by
  decide

theorem ffi_extensible_struct_size_accepts_zero_tail :
    admitFfiInit 40 32 DAGGER_OPTIONS_MAX_STRUCT_SIZE 0 30000 true true false true true = true := by
  decide

theorem oci_valid_lifecycle_and_spawn_admitted :
    validTransition .Creating .Created = true ∧
    validTransition .Created .Running = true ∧
    validTransition .Running .Stopped = true ∧
    canSpawnContainer true true true true = true := by
  decide

theorem redacted_presence_never_conformant
    (sv : StateVector) (h : sv.presence = .Redacted) :
    isConformant sv = false := by
  unfold isConformant
  simp [h]

theorem conformant_state_vector_admitted :
    isConformant {
      presence := .Present
      valence := .Positive
      coherence := .Coherent
      evidence := .Verified
      lifecycle := .ProductionGa
      antiCount := 0
    } = true := by
  decide

theorem trust_zone_no_self_edges (z : TrustZone) :
    zoneAllowedEdge z z = false := by
  cases z <;> rfl

theorem scope_valid_derive_admitted :
    admitDerive .Serving false 0 1 false false 2000 5000 4 10 = true := by
  decide

theorem scope_i5_heartbeat_within_limit_not_cancelled
    (missed : Nat) (h : missed ≤ 3) :
    heartbeatCancelled missed false = false := by
  unfold heartbeatCancelled
  have hnot : ¬ (missed > 3) := Nat.not_lt_of_ge h
  simp [hnot]

theorem scope_i6_escalate_cause_monotonic (cur inc : CancelCause) :
    causeSeverity cur ≤ causeSeverity (escalateCause cur inc) := by
  unfold escalateCause
  split
  · rename_i hgt
    exact Nat.le_of_lt hgt
  · exact Nat.le_refl _

theorem scope_valid_cancel_evidence_admitted :
    admitCancelEvidence true 500 40 .EmitReceipt = true := by
  decide

theorem scope_i9_history_gate_allows_valid_reset :
    admitBootHistoryGateChecked (some .Quarantine) (some {
      algorithm := .MlDsa87
      actorKind := .Human
      actorNonEmpty := true
      matchesScopeUrn := true
      sha384HexLen := 96
      sha384LowerHex := true
      sigHexLen := 9254
      sigLowerHex := true
    }) = true := by
  decide

theorem scope_i9_reset_evidence_rejects_invalid_params
    (ev : ResetEvidence)
    (h : ev.algorithm ≠ .MlDsa87 ∨
         validResetActor ev.actorKind ev.actorNonEmpty = false ∨
         ev.matchesScopeUrn = false ∨
         ev.sha384HexLen ≠ 96 ∨
         ev.sha384LowerHex = false ∨
         ev.sigHexLen ≠ 9254 ∨
         ev.sigLowerHex = false) :
    admitBootHistoryGateChecked (some .Quarantine) (some ev) = false := by
  unfold admitBootHistoryGateChecked validResetEvidence
  rcases h with halg | hact | hurn | hshalen | hshahex | hsiglen | hsighex
  · simp [halg]
  · simp [hact]
  · simp [hurn]
  · simp [hshalen]
  · simp [hshahex]
  · simp [hsiglen]
  · simp [hsighex]

theorem scope_valid_ready_and_close_admitted :
    admitReady true true true true = true ∧
    admitClose 0 300 200 200 200 100 1000 = true := by
  decide

end DaggerParity.Proofs
