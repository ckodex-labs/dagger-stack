; Independent Z3 5.5.0 SMT-LIB2 Verification of Dagger 1.0 Parity & Sovereign Enclave Invariants
; Every obligation negates a safety/parity invariant under (push)/(pop) and requires `unsat`.

(set-logic ALL)

; ============================================================================
; 1. PR Cache-Poisoning Non-Interference & Authorization
; ============================================================================
(declare-datatypes ((WorkloadId 0) (BranchTier 0) (EnginePool 0))
  (((ProtectedRunner) (PrRunner) (Unauthenticated))
   ((TierProtected) (TierPr))
   ((PoolProtectedRw) (PoolIsolatedPrRo))))

(define-fun authorize-pool ((id WorkloadId) (tier BranchTier) (pool EnginePool)) Bool
  (or
    (and (= id ProtectedRunner) (= tier TierProtected) (= pool PoolProtectedRw))
    (and (= id ProtectedRunner) (= tier TierPr) (= pool PoolIsolatedPrRo))
    (and (= id PrRunner) (= tier TierPr) (= pool PoolIsolatedPrRo))))

(define-fun cache-ro ((pool EnginePool)) Bool
  (= pool PoolIsolatedPrRo))

(push)
(declare-const id WorkloadId)
(declare-const tier BranchTier)
(declare-const pool EnginePool)
(assert (authorize-pool id tier pool))
(assert (or
  (and (= id PrRunner) (= pool PoolProtectedRw))
  (and (= id Unauthenticated))
  (and (= tier TierPr) (not (cache-ro pool)))))
(echo "PROVE_PR_NONINTERFERENCE:")
(check-sat)
(pop)

; ============================================================================
; 2. CNSA 2.0 + Zero Active 256-bit ECC & Zero TLS 1.2
; ============================================================================
(declare-datatypes ((TlsVer 0) (Cipher 0) (Kex 0) (Sig 0))
  (((Tls13) (Tls12) (Tls11))
   ((Aes256GcmSha384) (Aes128GcmSha256) (ChaCha20Poly1305))
   ((MlKem1024) (SecP384r1MlKem1024) (X25519) (X25519MlKem768) (SecP256r1) (SecP256r1MlKem768) (MlKem768) (SecP384r1Classical))
   ((MlDsa87) (EcdsaP384Sha384) (RsaPssSha384) (Ed25519) (EcdsaP256) (MlDsa65) (MlDsa44) (SlhDsa))))

(define-fun admit-crypto ((t TlsVer) (c Cipher) (k Kex) (s Sig) (tx Bool) (der Bool)) Bool
  (and
    (= t Tls13)
    (= c Aes256GcmSha384)
    (or (= k MlKem1024) (= k SecP384r1MlKem1024))
    (or
      (= s MlDsa87)
      (and (or (= s EcdsaP384Sha384) (= s RsaPssSha384)) tx der))))

(push)
(declare-const t TlsVer)
(declare-const c Cipher)
(declare-const k Kex)
(declare-const s Sig)
(declare-const tx Bool)
(declare-const der Bool)
(assert (admit-crypto t c k s tx der))
(assert (or
  (not (= t Tls13))
  (not (= c Aes256GcmSha384))
  (= k X25519)
  (= k X25519MlKem768)
  (= k SecP256r1)
  (= k SecP256r1MlKem768)
  (= k MlKem768)
  (= k SecP384r1Classical)
  (= s Ed25519)
  (= s EcdsaP256)
  (= s MlDsa65)
  (= s MlDsa44)
  (= s SlhDsa)
  (and (or (= s EcdsaP384Sha384) (= s RsaPssSha384)) (not (and tx der)))))
(echo "PROVE_CNSA2_ZERO_256ECC_TLS12:")
(check-sat)
(pop)

; ============================================================================
; 3. OCI Runtime Lifecycle FSM Safety
; ============================================================================
(declare-datatypes ((CtrState 0))
  (((Creating) (Created) (Running) (Stopped))))

(define-fun valid-oci-transition ((a CtrState) (b CtrState)) Bool
  (or
    (and (= a Creating) (= b Created))
    (and (= a Created) (= b Running))
    (and (= a Created) (= b Stopped))
    (and (= a Running) (= b Stopped))))

(push)
(declare-const s1 CtrState)
(declare-const s2 CtrState)
(assert (valid-oci-transition s1 s2))
(assert (or
  (= s1 Stopped)
  (and (= s1 Creating) (= s2 Running))))
(echo "PROVE_OCI_FSM_SAFETY:")
(check-sat)
(pop)

; ============================================================================
; 4. Trust-Zone Acyclic DAG Enforcement
; ============================================================================
(declare-datatypes ((Zone 0))
  (((Z0) (Z1) (Z2) (Z3) (Z4))))

(define-fun zone-rank ((z Zone)) Int
  (ite (= z Z0) 0
  (ite (or (= z Z1) (= z Z2)) 1
  (ite (= z Z3) 2 3))))

(define-fun zone-allowed ((s Zone) (d Zone)) Bool
  (or
    (and (= s Z1) (= d Z0))
    (and (= s Z2) (= d Z0))
    (and (= s Z3) (or (= d Z0) (= d Z2)))
    (and (= s Z4) (or (= d Z0) (= d Z1) (= d Z2) (= d Z3)))))

(push)
(declare-const s Zone)
(declare-const d Zone)
(assert (zone-allowed s d))
(assert (or
  (>= (zone-rank d) (zone-rank s))
  (and (= s Z0) (= d Z0))
  (and (= s Z2) (= d Z3))
  (and (= s Z3) (= d Z1))))
(echo "PROVE_TRUST_ZONE_ACYCLIC_DAG:")
(check-sat)
(pop)

; ============================================================================
; 5. Anti-Invariant Dominance Over Aggregate State Vector
; ============================================================================
(define-fun state-conformant ((anti_count Int) (present Bool) (positive Bool) (coherent Bool) (verified Bool) (quarantined Bool) (revoked Bool)) Bool
  (and (= anti_count 0) present positive coherent verified (not quarantined) (not revoked)))

(push)
(declare-const ac Int)
(declare-const pr Bool)
(declare-const po Bool)
(declare-const co Bool)
(declare-const ve Bool)
(declare-const qu Bool)
(declare-const rv Bool)
(assert (> ac 0))
(assert (state-conformant ac pr po co ve qu rv))
(echo "PROVE_ANTI_INVARIANT_DOMINANCE:")
(check-sat)
(pop)

; ============================================================================
; 6. Dagger 1.0 Included [sdks.*] Non-Inheritance
; ============================================================================
(define-fun effective-sdk ((base_has Bool) (base_val Int) (repo_has Bool) (repo_val Int) (user_has Bool) (user_val Int)) Int
  (ite user_has user_val (ite repo_has repo_val 0)))

(push)
(declare-const base_val Int)
(assert (not (= base_val 0)))
(assert (not (= (effective-sdk true base_val false 0 false 0) 0)))
(echo "PROVE_INCLUDED_SDK_NON_INHERITANCE:")
(check-sat)
(pop)

; ============================================================================
; 7. Secret URI Scheme & 128,000-Byte Plaintext Limit
; ============================================================================
(define-fun valid-secret ((allowed_scheme Bool) (non_empty_path Bool) (len Int)) Bool
  (and allowed_scheme non_empty_path (>= len 0) (<= len 128000)))

(push)
(declare-const allowed Bool)
(declare-const nonempty Bool)
(declare-const len Int)
(assert (valid-secret allowed nonempty len))
(assert (or (not allowed) (not nonempty) (> len 128000)))
(echo "PROVE_SECRET_128K_AND_SCHEME_GATE:")
(check-sat)
(pop)

; ============================================================================
; 8. Leased Scope Derivation: Authority, Deadline, Budget Carve & Phase (I1-I4)
; ============================================================================
(declare-datatypes ((ScopePhase 0))
  (((PhaseDeclared) (PhaseResolving) (PhaseVerified) (PhaseReady) (PhaseServing) (PhaseDraining) (PhaseClosed))))

(define-fun admit-scope-derive
    ((phase ScopePhase) (parent_cancelled Bool)
     (child_pool Int) (parent_pool Int)
     (child_net Bool) (parent_net Bool)
     (child_dl Int) (parent_dl Int)
     (c1 Int) (c2 Int) (parent_budget Int)) Bool
  (and
    (= phase PhaseServing)
    (not parent_cancelled)
    (<= child_pool parent_pool)
    (or (not child_net) parent_net)
    (>= child_dl 0)
    (<= child_dl parent_dl)
    (>= parent_budget 0)
    (>= c1 0)
    (<= c1 parent_budget)
    (>= c2 0)
    (<= c2 (- parent_budget c1))))

(push)
(declare-const ph ScopePhase)
(declare-const pc Bool)
(declare-const cp Int)
(declare-const pp Int)
(declare-const cn Bool)
(declare-const pn Bool)
(declare-const cd Int)
(declare-const pd Int)
(declare-const c1 Int)
(declare-const c2 Int)
(declare-const pb Int)
(assert (admit-scope-derive ph pc cp pp cn pn cd pd c1 c2 pb))
(assert (or
  (> cp pp)
  (and cn (not pn))
  (> cd pd)
  (> (+ c1 c2) pb)
  (not (= ph PhaseServing))
  (= ph PhaseDraining)
  (= ph PhaseClosed)
  pc))
(echo "PROVE_LEASED_SCOPE_DERIVE_I1_I4:")
(check-sat)
(pop)

; ============================================================================
; 9. Leased Scope Cancellation, Evidence Containment & History Gate (I5-I9)
; ============================================================================
(declare-datatypes ((CancelCause 0) (ScopeEffect 0))
  (((CauseDeadline) (CauseParentCancelled) (CauseShutdown) (CauseBudgetExhausted) (CauseDrift) (CauseRevoked) (CauseQuarantine))
   ((EffEmitReceipt) (EffDeriveChild) (EffExecuteQuery) (EffAcquireDep) (EffMutateState))))

(define-fun cause-rank ((c CancelCause)) Int
  (ite (= c CauseDeadline) 1
  (ite (= c CauseParentCancelled) 2
  (ite (= c CauseShutdown) 3
  (ite (= c CauseBudgetExhausted) 4
  (ite (= c CauseDrift) 5
  (ite (= c CauseRevoked) 6 7)))))))

(define-fun escalate-cause ((cur CancelCause) (inc CancelCause)) CancelCause
  (ite (> (cause-rank inc) (cause-rank cur)) inc cur))

(define-fun heartbeat-cancelled ((missed Int) (revoked Bool)) Bool
  (or (> missed 3) revoked))

(define-fun evidence-allows ((eff ScopeEffect)) Bool
  (= eff EffEmitReceipt))

(define-fun admit-cancel-evidence ((has_cause Bool) (ev_dl Int) (elapsed Int) (eff ScopeEffect)) Bool
  (and has_cause (evidence-allows eff) (> ev_dl 0) (>= elapsed 0) (<= elapsed ev_dl)))

(define-fun admit-history-gate ((last_was_quarantine Bool) (has_reset Bool)) Bool
  (or (not last_was_quarantine) has_reset))

(push)
(declare-const missed Int)
(declare-const revoked Bool)
(declare-const c CancelCause)
(declare-const eff ScopeEffect)
(declare-const has_cause Bool)
(declare-const ev_dl Int)
(declare-const elapsed Int)
(assert (or
  (and (> missed 3) (not (heartbeat-cancelled missed revoked)))
  (and revoked (not (heartbeat-cancelled missed revoked)))
  (not (= (escalate-cause c CauseQuarantine) CauseQuarantine))
  (not (= (escalate-cause CauseQuarantine c) CauseQuarantine))
  (and (evidence-allows eff) (not (= eff EffEmitReceipt)))
  (and (admit-cancel-evidence has_cause ev_dl elapsed eff)
       (or (not has_cause) (not (= eff EffEmitReceipt)) (<= ev_dl 0) (> elapsed ev_dl)))
  (admit-history-gate true false)))
(echo "PROVE_LEASED_SCOPE_CANCEL_EVIDENCE_I5_I9:")
(check-sat)
(pop)

; ============================================================================
; 10. Leased Scope Readiness, Orphan-Free Close & Shutdown Budgets (I10-I12)
; ============================================================================
(define-fun admit-ready ((deps Bool) (lock_ok Bool) (pol_ok Bool) (receipt Bool)) Bool
  (and deps lock_ok pol_ok receipt))

(define-fun admit-close ((open_children Int) (s Int) (c Int) (a Int) (f Int) (r Int) (dl Int)) Bool
  (and
    (= open_children 0)
    (>= s 0) (>= c 0) (>= a 0) (> f 0) (>= r 0)
    (<= (+ s c a f r) dl)))

(push)
(declare-const deps Bool)
(declare-const lock_ok Bool)
(declare-const pol_ok Bool)
(declare-const receipt Bool)
(declare-const open_children Int)
(declare-const s Int)
(declare-const c Int)
(declare-const a Int)
(declare-const f Int)
(declare-const r Int)
(declare-const dl Int)
(assert (or
  (and (admit-ready deps lock_ok pol_ok receipt)
       (or (not deps) (not lock_ok) (not pol_ok) (not receipt)))
  (and (admit-close open_children s c a f r dl)
       (or (> open_children 0) (<= f 0) (> (+ s c a f r) dl)))))
(echo "PROVE_LEASED_SCOPE_LIFECYCLE_I10_I12:")
(check-sat)
(pop)

; ============================================================================
; 11. Hash Allowlist & I9 Reset Evidence Gate Parity
; ============================================================================
(declare-datatypes ((HashAlg 0) (ResetActor 0))
  (((Sha384) (Sha512) (HkdfSha384) (Sha256))
   ((ActorHuman) (ActorSecops) (ActorBot))))

(define-fun allowed-hash ((h HashAlg)) Bool
  (or (= h Sha384) (= h Sha512) (= h HkdfSha384)))

(define-fun valid-reset-evidence ((s Sig) (a ResetActor) (nonempty Bool) (urn_match Bool) (sha_len Int) (sha_hex Bool) (sig_len Int) (sig_hex Bool)) Bool
  (and
    (= s MlDsa87)
    (or (= a ActorHuman) (= a ActorSecops))
    nonempty
    urn_match
    (= sha_len 96)
    sha_hex
    (= sig_len 9254)
    sig_hex))

(declare-datatypes ((FfiOptionsStruct 0))
  (((InitOptions) (ClientOptions) (SecretOptions) (VerifyOptions) (ScopeOptions) (ScopeDeriveOptions) (ScopeShutdownOptions))))

(define-fun ffi-min-struct-size ((s FfiOptionsStruct)) Int
  (ite (= s InitOptions) 32
  (ite (= s ClientOptions) 56
  (ite (= s SecretOptions) 48
  (ite (= s VerifyOptions) 48
  (ite (= s ScopeOptions) 120
  (ite (= s ScopeDeriveOptions) 88 64)))))))

(define-fun admit-options-struct-size ((s FfiOptionsStruct) (sz Int) (tail_zero Bool)) Bool
  (and
    (>= sz (ffi-min-struct-size s))
    (<= sz 4096)
    (or (= sz (ffi-min-struct-size s)) tail_zero)))

(define-fun admit-ffi-init ((sz Int) (min_sz Int) (max_sz Int) (fl Int) (fv Int) (tail_zero Bool) (pv Bool) (post_fail Bool) (is_rel Bool) (req_live Bool)) Bool
  (and
    (>= sz min_sz)
    (<= sz max_sz)
    (or (= sz min_sz) tail_zero)
    (= fl 0)
    (not post_fail)
    (or (not (or is_rel req_live)) (and pv (> fv 0)))))

(push)
(declare-const h HashAlg)
(declare-const rs Sig)
(declare-const ra ResetActor)
(declare-const rne Bool)
(declare-const rurn Bool)
(declare-const rsha_len Int)
(declare-const rsha_hex Bool)
(declare-const rsig_len Int)
(declare-const rsig_hex Bool)
(declare-const fopt FfiOptionsStruct)
(declare-const fsz Int)
(declare-const fmin Int)
(declare-const fmax Int)
(declare-const ffl Int)
(declare-const ffv Int)
(declare-const ftz Bool)
(declare-const fpv Bool)
(declare-const fpf Bool)
(declare-const fis_rel Bool)
(declare-const freq_live Bool)
(assert (or
  (and (allowed-hash h) (= h Sha256))
  (and (admit-options-struct-size fopt fsz ftz)
       (or (< fsz (ffi-min-struct-size fopt))
           (> fsz 4096)
           (and (> fsz (ffi-min-struct-size fopt)) (not ftz))))
  (and (admit-ffi-init fsz fmin fmax ffl ffv ftz fpv fpf fis_rel freq_live)
       (or (< fsz fmin)
           (> fsz fmax)
           (and (> fsz fmin) (not ftz))
           (not (= ffl 0))
           fpf
           (and (or fis_rel freq_live) (or (not fpv) (<= ffv 0)))))
  (and (valid-reset-evidence rs ra rne rurn rsha_len rsha_hex rsig_len rsig_hex)
       (or (not (= rs MlDsa87))
           (= ra ActorBot)
           (not rne)
           (not rurn)
           (not (= rsha_len 96))
           (not rsha_hex)
           (not (= rsig_len 9254))
           (not rsig_hex)))))
(echo "PROVE_HASH_AND_RESET_EVIDENCE_GATES:")
(check-sat)
(pop)

; ============================================================================
; 12. Positive Non-Vacuity Witnesses Across Domains A-G
; ============================================================================
(push)
(assert (not (and
  (authorize-pool ProtectedRunner TierProtected PoolProtectedRw)
  (authorize-pool PrRunner TierPr PoolIsolatedPrRo)
  (admit-crypto Tls13 Aes256GcmSha384 MlKem1024 MlDsa87 false false)
  (admit-crypto Tls13 Aes256GcmSha384 SecP384r1MlKem1024 EcdsaP384Sha384 true true)
  (allowed-hash Sha384)
  (valid-oci-transition Creating Created)
  (valid-oci-transition Created Running)
  (valid-oci-transition Running Stopped)
  (zone-allowed Z3 Z2)
  (state-conformant 0 true true true true false false)
  (valid-secret true true 1024)
  (admit-scope-derive PhaseServing false 0 1 false false 2000 5000 4 3 10)
  (not (heartbeat-cancelled 3 false))
  (admit-cancel-evidence true 500 40 EffEmitReceipt)
  (admit-history-gate true (valid-reset-evidence MlDsa87 ActorHuman true true 96 true 9254 true))
  (admit-ffi-init 32 32 4096 0 30000 true true false true true)
  (admit-ffi-init 40 32 4096 0 30000 true true false true true)
  (admit-ffi-init 32 32 4096 0 0 true false false false false)
  (not (admit-ffi-init 32 32 4096 0 0 true false true false false))
  (admit-options-struct-size InitOptions 32 true)
  (admit-options-struct-size ClientOptions 64 true)
  (admit-options-struct-size SecretOptions 48 true)
  (admit-options-struct-size VerifyOptions 48 true)
  (admit-options-struct-size ScopeOptions 120 true)
  (admit-options-struct-size ScopeDeriveOptions 88 true)
  (admit-options-struct-size ScopeShutdownOptions 64 true)
  (admit-ready true true true true)
  (admit-close 0 300 200 200 200 100 1000))))
(echo "PROVE_NON_VACUITY_WITNESSES:")
(check-sat)
(pop)
