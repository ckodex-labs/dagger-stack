/-
  Frozen Normative Specification for Dagger 1.0 Parity & Sovereign Enclave Invariants.
  Stage 1 PDE Protocol: This file is SHA-384 pinned in `specs/formal/manifest.sha384.json`.
  Do NOT place proofs or optimizations in this file.
-/

namespace DaggerParity.Spec

/-! ## Domain A: Dagger 1.0 Secret URI & Plaintext Scrubbing Parity -/

inductive SecretScheme where
  | env
  | file
  | cmd
  | vault
  | op
  | doppler
  | awsSm
  | awsPs
  | gcp
  | libsecret
  | llmconfig
  | bareOrLegacy
  deriving DecidableEq, Repr

def SECRET_MAX_BYTES : Nat := 128000

def isAllowedScheme : SecretScheme → Bool
  | .bareOrLegacy => false
  | _ => true

def validSecretSpec (scheme : SecretScheme) (pathNonEmpty : Bool) (plaintextLen : Nat) : Bool :=
  isAllowedScheme scheme && pathNonEmpty && decide (plaintextLen ≤ SECRET_MAX_BYTES)

/-- Matches upstream `core/schema/secret.go`: explicit `cacheKey` overrides plaintext/URI,
    while unset `cacheKey` derives solely from the secret's plaintext digest (`DoNotCache` on plaintext). -/
def effectiveCacheKey (explicitCacheKey : Option Nat) (secretPlaintextDigest : Nat) : Nat :=
  match explicitCacheKey with
  | some k => k
  | none => secretPlaintextDigest

/-! ## Domain B: Dagger 1.0 Workspace Precedence & AOT Codegen Parity -/

structure WorkspaceLayer where
  setting : Option Nat
  sdkScope : Option Nat
  deriving DecidableEq, Repr

def optOverride (high low : Option Nat) : Option Nat :=
  match high with
  | some v => some v
  | none => low

def mergeWorkspace (includedBase repoToml userLocal : WorkspaceLayer) : WorkspaceLayer :=
  {
    setting := optOverride userLocal.setting (optOverride repoToml.setting includedBase.setting)
    -- Dagger 1.0 invariant: included [sdks.*] scopes are NEVER inherited
    sdkScope := optOverride userLocal.sdkScope repoToml.sdkScope
  }

def admitWorkspaceCheck (checkGenerated : Bool) (committedDigest generatedDigest : Nat) : Bool :=
  if checkGenerated then decide (committedDigest == generatedDigest) else true

/-! ## Domain C: L7 Session Affinity & PR Cache-Poisoning Non-Interference (`dagger-lb`) -/

inductive EnginePool where
  | ProtectedRw
  | IsolatedPrRo
  deriving DecidableEq, Repr

inductive DrainState where
  | Active
  | Draining
  | Offline
  deriving DecidableEq, Repr

inductive BranchTier where
  | Protected
  | Pr
  deriving DecidableEq, Repr

inductive WorkloadIdentity where
  | ProtectedRunner
  | PrRunner
  | Unauthenticated
  deriving DecidableEq, Repr

inductive RouteOutcome where
  | Routed (pool : EnginePool) (cacheReadOnly : Bool) (fromExistingPin : Bool)
  | Denied
  deriving DecidableEq, Repr

def authorizePool (id : WorkloadIdentity) (tier : BranchTier) : Option EnginePool :=
  match id, tier with
  | .ProtectedRunner, .Protected => some .ProtectedRw
  | .ProtectedRunner, .Pr => some .IsolatedPrRo
  | .PrRunner, .Pr => some .IsolatedPrRo
  | .PrRunner, .Protected => none
  | .Unauthenticated, _ => none

def cacheReadOnlyFor : EnginePool → Bool
  | .ProtectedRw => false
  | .IsolatedPrRo => true

def resolvePinnedRoute
    (pinnedPool targetPool : EnginePool)
    (engineState : DrainState)
    (healthy : Bool) : RouteOutcome :=
  if pinnedPool != targetPool then
    .Denied
  else if !healthy || engineState == .Offline then
    .Denied
  else
    .Routed targetPool (cacheReadOnlyFor targetPool) true

/-! ## Domain D: C11 ABI & CNSA 2.0 / FIPS 140-3 Parity (`libdagger`) -/

inductive TlsVersion where
  | Tls13
  | Tls12
  | TlsLegacy
  deriving DecidableEq, Repr

inductive TlsCipher where
  | Aes256GcmSha384
  | Aes128GcmSha256
  | ChaCha20Poly1305
  deriving DecidableEq, Repr

inductive KexGroup where
  | MlKem1024
  | SecP384r1MlKem1024
  | X25519
  | X25519MlKem768
  | SecP256r1
  | SecP256r1MlKem768
  | MlKem768
  | SecP384r1Classical
  deriving DecidableEq, Repr

inductive SigAlg where
  | MlDsa87
  | EcdsaP384Sha384
  | RsaPssSha384
  | Ed25519
  | EcdsaP256
  | MlDsa65
  | MlDsa44
  | SlhDsa
  deriving DecidableEq, Repr

def allowedKex : KexGroup → Bool
  | .MlKem1024 => true
  | .SecP384r1MlKem1024 => true
  | _ => false

def allowedSig (sig : SigAlg) (isTransitionalX509 : Bool) (hasValidDerogation : Bool) : Bool :=
  match sig with
  | .MlDsa87 => true
  | .EcdsaP384Sha384 => isTransitionalX509 && hasValidDerogation
  | .RsaPssSha384 => isTransitionalX509 && hasValidDerogation
  | _ => false

def admitCrypto
    (tls : TlsVersion)
    (cipher : TlsCipher)
    (kex : KexGroup)
    (sig : SigAlg)
    (isTransitionalX509 : Bool)
    (hasValidDerogation : Bool) : Bool :=
  (tls == .Tls13) &&
  (cipher == .Aes256GcmSha384) &&
  allowedKex kex &&
  allowedSig sig isTransitionalX509 hasValidDerogation

inductive HashAlg where
  | Sha384
  | Sha512
  | HkdfSha384
  | Sha256
  deriving DecidableEq, Repr

def allowedHash : HashAlg → Bool
  | .Sha384 => true
  | .Sha512 => true
  | .HkdfSha384 => true
  | .Sha256 => false

def DAGGER_OPTIONS_MAX_STRUCT_SIZE : Nat := 4096

inductive FfiOptionsStruct where
  | InitOptions
  | ClientOptions
  | SecretOptions
  | VerifyOptions
  | ScopeOptions
  | ScopeDeriveOptions
  | ScopeShutdownOptions
  deriving DecidableEq, Repr

/-- Exact 64-bit v1 `sizeof` values for all 7 extensible option structs in `specs/abi/dagger.h`. -/
def ffiMinStructSize : FfiOptionsStruct → Nat
  | .InitOptions => 32
  | .ClientOptions => 56
  | .SecretOptions => 48
  | .VerifyOptions => 48
  | .ScopeOptions => 120
  | .ScopeDeriveOptions => 88
  | .ScopeShutdownOptions => 64

/-- Extensible options struct validation across all 7 structs:
    `ffiMinStructSize s ≤ structSize ≤ DAGGER_OPTIONS_MAX_STRUCT_SIZE`,
    `tailBytes.length == structSize - ffiMinStructSize s`,
    and every trailing byte beyond v1 must be zero when `structSize > ffiMinStructSize s`. -/
def admitOptionsStructSize (s : FfiOptionsStruct) (structSize : Nat) (tailBytes : List UInt8) : Bool :=
  decide (ffiMinStructSize s ≤ structSize) &&
  decide (structSize ≤ DAGGER_OPTIONS_MAX_STRUCT_SIZE) &&
  decide (tailBytes.length == structSize - ffiMinStructSize s) &&
  (decide (structSize == ffiMinStructSize s) || tailBytes.all (· == 0))

def admitFfiInit
    (structSize minSize maxSize flags fipsVersion : Nat)
    (unknownTailZero postVerified postExplicitFailure isReleaseBuild requireLivePost : Bool) : Bool :=
  decide (minSize ≤ structSize) &&
  decide (structSize ≤ maxSize) &&
  (decide (structSize == minSize) || unknownTailZero) &&
  decide (flags == 0) &&
  (!postExplicitFailure) &&
  (!(isReleaseBuild || requireLivePost) || (postVerified && decide (fipsVersion > 0)))

/-! ## Domain E: OCI Runtime FSM & Symlink-Confinement Parity (`ckx-libcontainer`) -/

inductive ContainerState where
  | Creating
  | Created
  | Running
  | Stopped
  deriving DecidableEq, Repr

def validTransition (fromState toState : ContainerState) : Bool :=
  match fromState, toState with
  | .Creating, .Created => true
  | .Created, .Running => true
  | .Created, .Stopped => true
  | .Running, .Stopped => true
  | _, _ => false

def canSpawnContainer (openat2 fsopenProc privateDevTmpfs noSymlinks : Bool) : Bool :=
  openat2 && fsopenProc && privateDevTmpfs && noSymlinks

/-! ## Domain F: CKODEX 6D State Vector & Trust-Zone Acyclic DAG -/

inductive Presence where
  | Empty
  | Present
  | Unknown
  | Redacted
  deriving DecidableEq, Repr

inductive Valence where
  | Positive
  | Negative
  | Neutral
  | Mixed
  deriving DecidableEq, Repr

inductive Coherence where
  | Coherent
  | Partial
  | Decoherent
  | Reconciling
  deriving DecidableEq, Repr

inductive EvidenceStatus where
  | Unverified
  | Verified
  | Revoked
  deriving DecidableEq, Repr

inductive LifecycleState where
  | Draft
  | VerifiedHermetic
  | ParityProved
  | SignedCandidate
  | CanaryEnclave
  | ProductionGa
  | Quarantined
  | Revoked
  deriving DecidableEq, Repr

structure StateVector where
  presence : Presence
  valence : Valence
  coherence : Coherence
  evidence : EvidenceStatus
  lifecycle : LifecycleState
  antiCount : Nat
  deriving DecidableEq, Repr

def isConformant (sv : StateVector) : Bool :=
  decide (sv.antiCount == 0) &&
  (sv.presence == .Present) &&
  (sv.valence == .Positive) &&
  (sv.coherence == .Coherent) &&
  (sv.evidence == .Verified) &&
  (sv.lifecycle != .Quarantined) &&
  (sv.lifecycle != .Revoked)

inductive TrustZone where
  | Z0
  | Z1
  | Z2
  | Z3
  | Z4
  deriving DecidableEq, Repr

def zoneRank : TrustZone → Nat
  | .Z0 => 0
  | .Z1 => 1
  | .Z2 => 1
  | .Z3 => 2
  | .Z4 => 3

def zoneAllowedEdge (src dst : TrustZone) : Bool :=
  match src, dst with
  | .Z1, .Z0 => true
  | .Z2, .Z0 => true
  | .Z3, .Z0 => true
  | .Z3, .Z2 => true
  | .Z4, .Z0 => true
  | .Z4, .Z1 => true
  | .Z4, .Z2 => true
  | .Z4, .Z3 => true
  | _, _ => false

/-! ## Domain G: Leased Scope Invariants (I1–I12) & Dual-Cause Governance -/

inductive ScopePhase where
  | Declared
  | Resolving
  | Verified
  | Ready
  | Serving
  | Draining
  | Closed
  deriving DecidableEq, Repr

inductive CancelCause where
  | Deadline
  | ParentCancelled
  | Shutdown
  | BudgetExhausted
  | Drift
  | Revoked
  | Quarantine
  deriving DecidableEq, Repr

def causeSeverity : CancelCause → Nat
  | .Deadline => 1
  | .ParentCancelled => 2
  | .Shutdown => 3
  | .BudgetExhausted => 4
  | .Drift => 5
  | .Revoked => 6
  | .Quarantine => 7

/-- Dual-cause monotonic escalation (`first_cause` stays fixed while `effective_cause`
    escalates strictly by severity rank so `Quarantine` can never be masked). -/
def escalateCause (current incoming : CancelCause) : CancelCause :=
  if causeSeverity incoming > causeSeverity current then incoming else current

inductive ScopeEffect where
  | EmitReceipt
  | DeriveChild
  | ExecuteQuery
  | AcquireDependency
  | MutateState
  deriving DecidableEq, Repr

/-- I7: EvidenceLease effect set is restricted strictly to `{EmitReceipt}`. -/
def evidenceAllowsEffect : ScopeEffect → Bool
  | .EmitReceipt => true
  | _ => false

/-- I3: Atomic budget carving (`carve, never copy`). -/
def carveBudget (remaining requested : Nat) : Option Nat :=
  if requested ≤ remaining then some (remaining - requested) else none

/-- I1–I4: Scope derivation admission predicate. -/
def admitDerive
    (parentPhase : ScopePhase)
    (parentCancelled : Bool)
    (childPoolRank parentPoolRank : Nat)
    (childAllowNetwork parentAllowNetwork : Bool)
    (childDeadline parentDeadline : Nat)
    (childBudget parentRemaining : Nat) : Bool :=
  (parentPhase == .Serving) &&
  (!parentCancelled) &&
  decide (childPoolRank ≤ parentPoolRank) &&
  (!childAllowNetwork || parentAllowNetwork) &&
  decide (childDeadline ≤ parentDeadline) &&
  decide (childBudget ≤ parentRemaining)

/-- I5: Cross-process cancellation bound (`missed > 3` or push/pull remote revocation). -/
def heartbeatCancelled (missedCount : Nat) (remoteRevoked : Bool) : Bool :=
  decide (missedCount > 3) || remoteRevoked

/-- I6–I8: Cancelled action evidence obligation within bounded evidence deadline. -/
def admitCancelEvidence
    (hasCause : Bool)
    (evidenceDeadlineMs receiptElapsedMs : Nat)
    (receiptEffect : ScopeEffect) : Bool :=
  hasCause &&
  evidenceAllowsEffect receiptEffect &&
  decide (evidenceDeadlineMs > 0) &&
  decide (receiptElapsedMs ≤ evidenceDeadlineMs)

inductive ResetActorKind where
  | Human
  | Secops
  | ServiceOrBot
  deriving DecidableEq, Repr

structure ResetEvidence where
  algorithm : SigAlg
  actorKind : ResetActorKind
  actorNonEmpty : Bool
  matchesScopeUrn : Bool
  sha384HexLen : Nat
  sha384LowerHex : Bool
  sigHexLen : Nat
  sigLowerHex : Bool
  deriving DecidableEq, Repr

def validResetActor (kind : ResetActorKind) (nonEmpty : Bool) : Bool :=
  match kind with
  | .Human => nonEmpty
  | .Secops => nonEmpty
  | .ServiceOrBot => false

def validResetEvidence (ev : ResetEvidence) : Bool :=
  (ev.algorithm == .MlDsa87) &&
  validResetActor ev.actorKind ev.actorNonEmpty &&
  ev.matchesScopeUrn &&
  decide (ev.sha384HexLen == 96) &&
  ev.sha384LowerHex &&
  decide (ev.sigHexLen == 9254) &&
  ev.sigLowerHex

/-- I9: Boot-time Quarantine History Gate. -/
def admitBootHistoryGate (lastEffective : Option CancelCause) (hasValidReset : Bool) : Bool :=
  match lastEffective with
  | some .Quarantine => hasValidReset
  | _ => true

def admitBootHistoryGateChecked
    (lastEffective : Option CancelCause)
    (ev : Option ResetEvidence) : Bool :=
  match lastEffective, ev with
  | some .Quarantine, some r => validResetEvidence r
  | some .Quarantine, none => false
  | _, _ => true

/-- I10: Readiness requires all dependency grants, lock/policy digest verification, and receipt. -/
def admitReady
    (allDepsGranted lockDigestMatch policyHashMatch hasReadinessReceipt : Bool) : Bool :=
  allDepsGranted && lockDigestMatch && policyHashMatch && hasReadinessReceipt

/-- I11–I12: Orphan-free closure with positive finalizer budget bounded by shutdown deadline. -/
def admitClose
    (openChildCount settleMs cancelMs abortMs finalizeMs releaseMs shutdownDeadlineMs : Nat) : Bool :=
  decide (openChildCount == 0) &&
  decide (finalizeMs > 0) &&
  decide (settleMs + cancelMs + abortMs + finalizeMs + releaseMs ≤ shutdownDeadlineMs)

end DaggerParity.Spec
