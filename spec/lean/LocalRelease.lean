import Lean

namespace LocalRelease

open Lean

private theorem andIff {a b c d : Prop} (ac : a ↔ c) (bd : b ↔ d) : (a ∧ b) ↔ (c ∧ d) :=
  ⟨fun h => ⟨ac.mp h.1, bd.mp h.2⟩, fun h => ⟨ac.mpr h.1, bd.mpr h.2⟩⟩

private theorem flattenAnd {a b c d : Prop} : (a ∧ (b ∧ c) ∧ d) ↔ (a ∧ b ∧ c ∧ d) :=
  ⟨fun h => ⟨h.1, h.2.1.1, h.2.1.2, h.2.2⟩, fun h => ⟨h.1, ⟨h.2.1, h.2.2.1⟩, h.2.2.2⟩⟩

private theorem appendEmpty {a b : List α} : a ++ b = [] ↔ a = [] ∧ b = [] := by
  cases a with
  | nil => exact ⟨fun h => ⟨rfl, h⟩, fun h => h.2⟩
  | cons x xs => exact ⟨(fun h => by cases h), (fun h => by cases h.1)⟩

private theorem appendChecks {l r : List α} {a b : Prop} (ha : l = [] ↔ a) (hb : r = [] ↔ b) :
    l ++ r = [] ↔ a ∧ b := appendEmpty.trans (andIff ha hb)

private theorem flatMapEmpty {xs : List α} {f : α → List β} :
    xs.flatMap f = [] ↔ ∀ x ∈ xs, f x = [] := by
  induction xs with
  | nil => exact ⟨(fun _ _ h => by cases h), fun _ => rfl⟩
  | cons x xs ih =>
    change f x ++ xs.flatMap f = [] ↔ _
    exact ⟨fun h y mem => by
      cases mem with
      | head => exact (appendEmpty.mp h).1
      | tail _ tail => exact ih.mp (appendEmpty.mp h).2 y tail,
      fun h => appendEmpty.mpr ⟨h x (.head _), ih.mpr (fun y m => h y (.tail _ m))⟩⟩

private theorem headEmpty (xs : List α) : xs.head? = none ↔ xs = [] := by
  cases xs with
  | nil => exact ⟨fun _ => rfl, fun _ => rfl⟩
  | cons x xs => exact ⟨(fun h => by cases h), (fun h => by cases h)⟩

private theorem listEmpty (xs : List α) : xs.isEmpty = true ↔ xs = [] := by
  cases xs with
  | nil => exact ⟨fun _ => rfl, fun _ => rfl⟩
  | cons x xs => exact ⟨(fun h => by cases h), (fun h => by cases h)⟩

private theorem mappedEmpty (f : α → β) (xs : List α) : xs.map f = [] ↔ xs = [] := by
  cases xs with
  | nil => exact ⟨fun _ => rfl, fun _ => rfl⟩
  | cons x xs => exact ⟨(fun h => by cases h), (fun h => by cases h)⟩

private theorem optionalEmpty (x : Option α) : x.toList = [] ↔ x = none := by
  cases x with
  | none => exact ⟨fun _ => rfl, fun _ => rfl⟩
  | some x => exact ⟨(fun h => by cases h), (fun h => by cases h)⟩

private theorem boolNotFalse (b : Bool) : (¬ b = false) ↔ b = true := by
  cases b with
  | true => exact ⟨fun _ => rfl, (fun _ h => by cases h)⟩
  | false => exact ⟨fun h => False.elim (h rfl), (fun h => by cases h)⟩

private theorem boolNotTrue (b : Bool) : (¬ b = true) ↔ b = false := by
  cases b with
  | false => exact ⟨fun _ => rfl, (fun _ h => by cases h)⟩
  | true => exact ⟨fun h => False.elim (h rfl), (fun h => by cases h)⟩

def onlyIf (condition : Prop) [Decidable condition] (value : α) : List α :=
  if condition then [value] else []

private theorem onlyIfEmpty (condition : Prop) [Decidable condition] (value : α) :
    onlyIf condition value = [] ↔ ¬ condition := by
  unfold onlyIf
  split
  next h => exact ⟨(fun impossible => by cases impossible), fun no => False.elim (no h)⟩
  next h => exact ⟨fun _ => h, fun _ => rfl⟩

private theorem boolOrFalse (a b : Bool) : (¬ (a = false ∨ b = false)) ↔ a = true ∧ b = true :=
  ⟨fun h => ⟨(boolNotFalse a).mp (fun bad => h (.inl bad)), (boolNotFalse b).mp (fun bad => h (.inr bad))⟩,
   fun h bad => bad.elim ((boolNotFalse a).mpr h.1) ((boolNotFalse b).mpr h.2)⟩

/- Obligation inventory for p6_readiness.rs and the administrator guide §4.3:
   eligibility (plan, R01–R18 scopes, evidence replacement, R10, P2 backlog, freshness);
   approval (all roles/domains, distinct normalized principals, exact manifest and later time);
   rollout (plan-bound start, valid windows, contiguous credit, seven guardrails, expansion,
   rollback fences/digest, terminal stop). Bytes and decisions are local: no assertion of
   SHA-256 security, evidence/signature/clock authenticity, or deployed fence/rollback effects. -/

inductive Requirement where
  | R01RawReceiptRetireFence | R02DedupLedgerAndPartitionUniqueness
  | R03DeliveryUnknownNoAutoResend | R04LeaseFencingAndCasRollback
  | R05TenantAndGraphIsolation | R06AiPolicyAndRoleBoundary
  | R07FormalSpecAndImplementationEquivalence | R08IndependentAckStateAxes
  | R09RelayAndConsumerIdempotence | R10RegionalDisasterRecovery
  | R11GraphWatermarkAndRebuild | R12CapacityCellSizingAndAiQuota
  | R13FeatureReadinessAndPreviewFallback | R14CellMigrationDualFence
  | R15WormRetentionAndLegalHold | R16InputBoundsAndResourceExhaustion
  | R17SqlResponsibilityAndOracleParity | R18GraphTenancyScalingAndIsolation
  deriving DecidableEq, FromJson, ToJson

def requirements : List Requirement :=
  [.R01RawReceiptRetireFence, .R02DedupLedgerAndPartitionUniqueness, .R03DeliveryUnknownNoAutoResend,
   .R04LeaseFencingAndCasRollback, .R05TenantAndGraphIsolation, .R06AiPolicyAndRoleBoundary,
   .R07FormalSpecAndImplementationEquivalence, .R08IndependentAckStateAxes,
   .R09RelayAndConsumerIdempotence, .R10RegionalDisasterRecovery, .R11GraphWatermarkAndRebuild,
   .R12CapacityCellSizingAndAiQuota, .R13FeatureReadinessAndPreviewFallback, .R14CellMigrationDualFence,
   .R15WormRetentionAndLegalHold, .R16InputBoundsAndResourceExhaustion,
   .R17SqlResponsibilityAndOracleParity, .R18GraphTenancyScalingAndIsolation]

inductive Severity where
  | P0 | P1 | P2
  deriving DecidableEq, ToJson

inductive Scope where
  | CoreEdiMandatory | P5GraphAiOptional | RegionalDrDependent
  deriving DecidableEq, ToJson

def severity : Requirement → Severity
  | .R01RawReceiptRetireFence | .R02DedupLedgerAndPartitionUniqueness
  | .R03DeliveryUnknownNoAutoResend | .R04LeaseFencingAndCasRollback
  | .R05TenantAndGraphIsolation | .R06AiPolicyAndRoleBoundary
  | .R08IndependentAckStateAxes | .R09RelayAndConsumerIdempotence
  | .R14CellMigrationDualFence | .R15WormRetentionAndLegalHold => .P0
  | .R18GraphTenancyScalingAndIsolation => .P2
  | _ => .P1

def scope : Requirement → Scope
  | .R10RegionalDisasterRecovery => .RegionalDrDependent
  | .R06AiPolicyAndRoleBoundary | .R11GraphWatermarkAndRebuild
  | .R13FeatureReadinessAndPreviewFallback | .R18GraphTenancyScalingAndIsolation => .P5GraphAiOptional
  | _ => .CoreEdiMandatory

inductive Topology where
  | SingleRegionPrimary | SingleRegionJapanEast | RegionalDrRequired
  deriving DecidableEq, FromJson

def mandatory (topology : Topology) (p5 : Bool) (id : Requirement) : Bool :=
  match scope id with
  | .CoreEdiMandatory => severity id != .P2
  | .P5GraphAiOptional => p5 && severity id != .P2
  | .RegionalDrDependent => topology == .RegionalDrRequired

theorem mandatory_scope_iff (topology : Topology) (p5 : Bool) (id : Requirement) :
    mandatory topology p5 id = true ↔
      (scope id = .CoreEdiMandatory ∧ severity id ≠ .P2) ∨
      (scope id = .P5GraphAiOptional ∧ p5 = true ∧ severity id ≠ .P2) ∨
      (scope id = .RegionalDrDependent ∧ topology = .RegionalDrRequired) := by
  cases id <;> cases topology <;> cases p5 <;> decide

def asciiBetween (c low high : Char) : Bool := low.toNat ≤ c.toNat && c.toNat ≤ high.toNat

def canonicalDigest (s : String) : Bool :=
  s.utf8ByteSize == 64 && s.toList.all (fun c => asciiBetween c '0' '9' || asciiBetween c 'a' 'f')

def validCell (s : String) : Bool :=
  !s.isEmpty && s.utf8ByteSize ≤ 64 && s.toList.all (fun c =>
    asciiBetween c '0' '9' || asciiBetween c 'a' 'z' || asciiBetween c 'A' 'Z' || c == '-' || c == '_')

-- Unicode White_Space, as used by Rust str::trim; ASCII-only folding is intentional.
def whitespace (c : Char) : Bool :=
  let n := c.toNat
  (9 ≤ n && n ≤ 13) || n == 0x20 || n == 0x85 || n == 0xa0 || n == 0x1680 ||
    (0x2000 ≤ n && n ≤ 0x200a) || n == 0x2028 || n == 0x2029 || n == 0x202f ||
    n == 0x205f || n == 0x3000

def trimmed (s : String) : List Char :=
  ((s.toList.dropWhile whitespace).reverse.dropWhile whitespace).reverse

def normalizedAsciiKey (s : String) : String :=
  String.mk ((trimmed s).map fun c => if asciiBetween c 'A' 'Z' then Char.ofNat (c.toNat + 32) else c)

def principalKey := normalizedAsciiKey

inductive Status where
  | Verified | PendingExternalTarget | Failed
  deriving DecidableEq, FromJson, ToJson

structure Measurement where
  primary_region : String
  recovery_region : String
  recovery_region_ga_confirmed : Bool
  rpo_bits : Nat
  rto_bits : Nat
  four_system_reconciled : Bool
  source_egress_fenced : Bool
  deriving FromJson

def DrObjectives (m : Measurement) : Prop :=
  trimmed m.primary_region ≠ [] ∧ trimmed m.recovery_region ≠ [] ∧
    normalizedAsciiKey m.primary_region ≠ normalizedAsciiKey m.recovery_region ∧
    m.recovery_region_ga_confirmed = true ∧
    m.four_system_reconciled = true ∧ m.source_egress_fenced = true ∧
    (m.rpo_bits ≤ 0x408c200000000000 ∨ m.rpo_bits = 0x8000000000000000) ∧
    0 < m.rto_bits ∧ m.rto_bits ≤ 0x40cc200000000000

instance (m : Measurement) : Decidable (DrObjectives m) := by unfold DrObjectives; infer_instance

-- Nonnegative IEEE-754 binary64 values are ordered by unsigned bits. The RPO policy also
-- admits negative zero. NaN, infinities and negative nonzero values are outside the ranges.
def meetsDr (m : Measurement) : Bool := if DrObjectives m then true else false

theorem dr_objectives_iff (m : Measurement) : meetsDr m = true ↔ DrObjectives m := by
  unfold meetsDr
  split
  next h => exact ⟨fun _ => h, fun _ => rfl⟩
  next h => exact ⟨(fun impossible => by cases impossible), fun yes => False.elim (h yes)⟩

theorem normalized_same_region_rejected (m : Measurement) :
    normalizedAsciiKey m.primary_region = normalizedAsciiKey m.recovery_region → meetsDr m = false := by
  intro same
  have invalid : ¬ DrObjectives m := fun valid => valid.2.2.1 same
  rw [meetsDr, if_neg invalid]

structure Evidence where
  requirement : Requirement
  status : Status
  artifact_uri : String
  artifact_sha256 : String
  verified_at_epoch_ms : Nat
  regional_dr : Option Measurement
  deriving FromJson

def validEvidence (e : Evidence) : Bool :=
  canonicalDigest e.artifact_sha256 && !(trimmed e.artifact_uri).isEmpty

def usableEvidence (e : Evidence) : Bool :=
  if e.status = .Verified then validEvidence e else false

def evidenceFor (evidence : List Evidence) (id : Requirement) : Option Evidence :=
  (evidence.filter (fun e => e.requirement == id)).getLast?

def currentEvidence (evidence : List Evidence) : List Evidence :=
  requirements.filterMap (evidenceFor evidence)

def evidenceTimestamps (evidence : List Evidence) : List Nat :=
  ((currentEvidence evidence).filter usableEvidence).map Evidence.verified_at_epoch_ms

def latestEvidence (evidence : List Evidence) : Nat :=
  (evidenceTimestamps evidence).foldl max 0

private theorem foldMaximumBound (times : List Nat) (baseline cutoff : Nat) :
    times.foldl max baseline ≤ cutoff ↔ baseline ≤ cutoff ∧ ∀ time ∈ times, time ≤ cutoff := by
  induction times generalizing baseline with
  | nil => exact ⟨fun h => ⟨h, (fun _ mem => by cases mem)⟩, fun h => h.1⟩
  | cons time times ih =>
    have maxBound : max baseline time ≤ cutoff ↔ baseline ≤ cutoff ∧ time ≤ cutoff := by
      rw [Nat.max_def]
      split
      next h => exact ⟨fun yes => ⟨Nat.le_trans h yes, yes⟩, fun yes => yes.2⟩
      next h => exact ⟨fun yes => ⟨yes, Nat.le_trans (Nat.le_of_lt (Nat.lt_of_not_ge h)) yes⟩, fun yes => yes.1⟩
    change times.foldl max (max baseline time) ≤ cutoff ↔ _
    exact (ih _).trans ((andIff maxBound Iff.rfl).trans
      ⟨fun h => ⟨h.1.1, fun item mem => by
        cases mem with
        | head => exact h.1.2
        | tail _ tail => exact h.2 item tail⟩,
        fun h => ⟨⟨h.1, h.2 time (.head _)⟩, fun item mem => h.2 item (.tail _ mem)⟩⟩)

theorem latest_evidence_bound (evidence : List Evidence) (cutoff : Nat) :
    latestEvidence evidence ≤ cutoff ↔ ∀ time ∈ evidenceTimestamps evidence, time ≤ cutoff :=
  (foldMaximumBound (evidenceTimestamps evidence) 0 cutoff).trans
    ⟨fun h => h.2, fun h => ⟨Nat.zero_le cutoff, h⟩⟩

structure Bundle where
  image_digest : String
  sbom_spdx_sha256 : String
  slsa_provenance_sha256 : String
  deriving DecidableEq, FromJson

def validBundle (b : Bundle) : Bool :=
  (b.image_digest.toList.take 7 == "sha256:".toList && canonicalDigest (b.image_digest.drop 7)) &&
    canonicalDigest b.sbom_spdx_sha256 && canonicalDigest b.slsa_provenance_sha256

structure Thresholds where
  max_ingress_p99_ms : Nat
  max_processing_p99_ms : Nat
  max_error_budget_burn_rate_milli : Nat
  min_canary_observation_ms : Nat
  deriving DecidableEq, FromJson, ToJson

def defaultThresholds : Thresholds := ⟨500, 5000, 1000, 3600000⟩

structure Plan where
  target_sha256 : String
  topology_scope : Topology
  p5_graph_ai_enabled : Bool
  -- Rust supplies cells in BTreeSet order with duplicates removed.
  cells : List String
  canary_cell : String
  candidate_bundle : Bundle
  rollback_bundle : Bundle
  thresholds : Thresholds
  deriving DecidableEq, FromJson

inductive PlanError where
  | InvalidTargetDigest | InvalidCells | InvalidCandidateBundle | InvalidRollbackBundle
  | IdenticalCandidateAndRollbackDigest | InvalidCanaryObservationDuration
  deriving FromJson, ToJson

def planErrors (p : Plan) : List PlanError :=
  onlyIf (canonicalDigest p.target_sha256 = false) .InvalidTargetDigest ++
  (onlyIf (p.cells.contains p.canary_cell = false ∨ p.cells.all validCell = false) .InvalidCells ++
  (onlyIf (validBundle p.candidate_bundle = false) .InvalidCandidateBundle ++
  (onlyIf (validBundle p.rollback_bundle = false) .InvalidRollbackBundle ++
  (onlyIf (p.candidate_bundle.image_digest = p.rollback_bundle.image_digest) .IdenticalCandidateAndRollbackDigest ++
  onlyIf (p.thresholds.min_canary_observation_ms = 0) .InvalidCanaryObservationDuration))))

def validatePlan (p : Plan) : Option PlanError := (planErrors p).head?

theorem valid_plan_iff (p : Plan) :
    validatePlan p = none ↔
      canonicalDigest p.target_sha256 = true ∧
      p.cells.contains p.canary_cell = true ∧ p.cells.all validCell = true ∧
      validBundle p.candidate_bundle = true ∧ validBundle p.rollback_bundle = true ∧
      p.candidate_bundle.image_digest ≠ p.rollback_bundle.image_digest ∧
      0 < p.thresholds.min_canary_observation_ms := by
  unfold validatePlan planErrors
  let zero : (¬ p.thresholds.min_canary_observation_ms = 0) ↔ 0 < p.thresholds.min_canary_observation_ms :=
    ⟨Nat.pos_of_ne_zero, Nat.ne_of_gt⟩
  refine (headEmpty _).trans (Iff.trans ?_ flattenAnd)
  exact appendChecks ((onlyIfEmpty _ _).trans (boolNotFalse _))
    (appendChecks ((onlyIfEmpty _ _).trans (boolOrFalse _ _))
    (appendChecks ((onlyIfEmpty _ _).trans (boolNotFalse _))
    (appendChecks ((onlyIfEmpty _ _).trans (boolNotFalse _))
    (appendChecks (onlyIfEmpty _ _) ((onlyIfEmpty _ _).trans zero)))))

inductive Role where
  | Business | Security | Sre
  deriving DecidableEq, FromJson, ToJson

def roles : List Role := [.Business, .Security, .Sre]

structure Approval where
  role : Role
  approver_principal_id : String
  manifest_sha256 : String
  approved_at_epoch_ms : Nat
  approved_contract_and_cost : Bool
  approved_slo_and_error_budget : Bool
  approved_audit_and_worm_retention : Bool
  approved_recovery_and_dr_scope : Bool
  deriving FromJson

def coversDomains (a : Approval) : Bool :=
  !(trimmed a.approver_principal_id).isEmpty && canonicalDigest a.manifest_sha256 &&
    a.approved_contract_and_cost && a.approved_slo_and_error_budget &&
    a.approved_audit_and_worm_retention && a.approved_recovery_and_dr_scope

inductive BlockReason where
  | MissingRequirementRecord : Requirement → BlockReason
  | UnmetMandatoryRequirement (requirement : Requirement) (severity : Severity) (status : Status)
  | InvalidEvidenceDigest : Requirement → BlockReason
  | RegionalDrUnverified
  | InvalidRolloutPlan : PlanError → BlockReason
  | MissingStakeholderApproval : Role → BlockReason
  | DuplicateStakeholderRole : Role → BlockReason
  | ApprovalManifestMismatch (role : Role) (expected_sha256 actual_sha256 : String)
  | ApprovalPredatesEvidence (role : Role) (approved_at_epoch_ms latest_evidence_epoch_ms : Nat)
  | IncompleteDomainSignOff : Role → BlockReason
  | DuplicateApproverPrincipal : String → BlockReason
  deriving ToJson

def drCovered (entry : Option Evidence) : Bool :=
  entry.any fun e => usableEvidence e && e.regional_dr.any meetsDr

def requiredReasons (id : Requirement) (entry : Option Evidence) : List BlockReason :=
  match entry with
  | none => [.MissingRequirementRecord id]
  | some e =>
    if e.status = .Verified then onlyIf (validEvidence e = false) (.InvalidEvidenceDigest id)
    else [.UnmetMandatoryRequirement id (severity id) e.status]

theorem required_evidence_iff (id : Requirement) (entry : Option Evidence) :
    requiredReasons id entry = [] ↔ entry.any usableEvidence = true := by
  cases entry with
  | none => exact ⟨(fun h => by cases h), (fun h => by cases h)⟩
  | some e =>
    change requiredReasons id (some e) = [] ↔ usableEvidence e = true
    by_cases h : e.status = .Verified
    · rw [requiredReasons, usableEvidence, if_pos h, if_pos h]
      exact (onlyIfEmpty _ _).trans (boolNotFalse _)
    · rw [requiredReasons, usableEvidence, if_neg h, if_neg h]
      exact ⟨(fun bad => by cases bad), (fun bad => by cases bad)⟩

def evidenceReasons (p : Plan) (id : Requirement) (entry : Option Evidence) : List BlockReason :=
  (if mandatory p.topology_scope p.p5_graph_ai_enabled id = true then requiredReasons id entry else []) ++
  onlyIf ((id = .R10RegionalDisasterRecovery ∧ p.topology_scope = .RegionalDrRequired ∧
    entry.isSome = true) ∧ drCovered entry = false) .RegionalDrUnverified

theorem evidence_scope_iff (p : Plan) (id : Requirement) (entry : Option Evidence) :
    evidenceReasons p id entry = [] ↔
      (mandatory p.topology_scope p.p5_graph_ai_enabled id = true → entry.any usableEvidence = true) ∧
      (id = .R10RegionalDisasterRecovery → p.topology_scope = .RegionalDrRequired →
        entry.isSome = true → drCovered entry = true) := by
  unfold evidenceReasons
  apply appendChecks
  · by_cases h : mandatory p.topology_scope p.p5_graph_ai_enabled id = true
    · rw [if_pos h]
      exact (required_evidence_iff id entry).trans ⟨fun yes _ => yes, fun f => f h⟩
    · rw [if_neg h]
      exact ⟨fun _ bad => False.elim (h bad), fun _ => rfl⟩
  · exact (onlyIfEmpty _ _).trans ⟨fun h a b c => (boolNotFalse _).mp (fun bad => h ⟨⟨a, b, c⟩, bad⟩),
      fun h bad => (boolNotFalse _).mpr (h bad.1.1 bad.1.2.1 bad.1.2.2) bad.2⟩

def roleReasons (manifest : String) (latest : Nat) (role : Role) (entry : Option Approval) :
    List BlockReason :=
  match entry with
  | none => [.MissingStakeholderApproval role]
  | some a =>
    onlyIf (coversDomains a = false) (.IncompleteDomainSignOff role) ++
    (onlyIf (a.manifest_sha256 ≠ manifest) (.ApprovalManifestMismatch role manifest a.manifest_sha256) ++
    onlyIf (a.approved_at_epoch_ms ≤ latest) (.ApprovalPredatesEvidence role a.approved_at_epoch_ms latest))

theorem approval_record_iff (manifest : String) (latest : Nat) (role : Role) (entry : Option Approval) :
    roleReasons manifest latest role entry = [] ↔
      ∃ a, entry = some a ∧ coversDomains a = true ∧
        a.manifest_sha256 = manifest ∧ latest < a.approved_at_epoch_ms := by
  cases entry with
  | none =>
    exact ⟨(fun h => by cases h), (fun ⟨_, h, _⟩ => by cases h)⟩
  | some a =>
    unfold roleReasons
    refine Iff.trans ?_ ⟨fun h => ⟨a, rfl, h⟩, fun ⟨_, eq, h⟩ => (Option.some.inj eq).symm ▸ h⟩
    exact appendChecks ((onlyIfEmpty _ _).trans (boolNotFalse _))
      (appendChecks ((onlyIfEmpty _ _).trans ⟨Decidable.not_not.mp, fun yes no => no yes⟩)
        ((onlyIfEmpty _ _).trans ⟨Nat.lt_of_not_ge, Nat.not_le_of_gt⟩))

def approvalFor (approvals : List Approval) (role : Role) : Option Approval :=
  (approvals.filter (fun a => a.role == role)).getLast?

def collisions (approvals : List Approval) (principals : List String := []) (seen : List Role := []) :
    List BlockReason :=
  match approvals with
  | [] => []
  | a :: rest =>
    let principal := principalKey a.approver_principal_id
    onlyIf (principal.isEmpty = false ∧ principals.contains principal = true) (.DuplicateApproverPrincipal principal) ++
    (onlyIf (seen.contains a.role = true) (.DuplicateStakeholderRole a.role) ++
    collisions rest (principal :: principals) (a.role :: seen))

def CollisionFree (approvals : List Approval) (principals : List String := []) (seen : List Role := []) : Prop :=
  match approvals with
  | [] => True
  | a :: rest =>
    let principal := principalKey a.approver_principal_id
    (principal.isEmpty = true ∨ principals.contains principal = false) ∧ seen.contains a.role = false ∧
      CollisionFree rest (principal :: principals) (a.role :: seen)

theorem approval_collisions_iff (approvals : List Approval) (principals : List String) (seen : List Role) :
    collisions approvals principals seen = [] ↔ CollisionFree approvals principals seen := by
  have truthTable (empty repeatPrincipal : Bool) :
      (¬ (empty = false ∧ repeatPrincipal = true)) ↔ empty = true ∨ repeatPrincipal = false := by
    cases empty <;> cases repeatPrincipal <;> decide
  induction approvals generalizing principals seen with
  | nil => exact ⟨fun _ => trivial, fun _ => rfl⟩
  | cons a rest ih =>
    dsimp only [collisions, CollisionFree]
    exact appendChecks ((onlyIfEmpty _ _).trans (truthTable _ _))
      (appendChecks ((onlyIfEmpty _ _).trans (boolNotTrue _)) (ih _ _))

def readinessReasons (p : Plan) (evidence : List Evidence) (manifest : String) (approvals : List Approval) :
    List BlockReason :=
  ((validatePlan p).toList.map BlockReason.InvalidRolloutPlan) ++
    (requirements.flatMap (fun id => evidenceReasons p id (evidenceFor evidence id)) ++
    (collisions approvals ++
    roles.flatMap (fun role => roleReasons manifest (latestEvidence evidence) role (approvalFor approvals role))))

def ready (p : Plan) (evidence : List Evidence) (manifest : String) (approvals : List Approval) : Bool :=
  (readinessReasons p evidence manifest approvals).isEmpty

theorem release_readiness_iff (p : Plan) (evidence : List Evidence) (manifest : String)
    (approvals : List Approval) :
    ready p evidence manifest approvals = true ↔
      validatePlan p = none ∧
      (∀ id ∈ requirements, evidenceReasons p id (evidenceFor evidence id) = []) ∧
      CollisionFree approvals [] [] ∧
      (∀ role ∈ roles, roleReasons manifest (latestEvidence evidence) role (approvalFor approvals role) = []) := by
  unfold ready readinessReasons
  exact (listEmpty _).trans (appendChecks ((mappedEmpty _ _).trans (optionalEmpty _))
    (appendChecks flatMapEmpty (appendChecks (approval_collisions_iff _ _ _) flatMapEmpty)))

structure Telemetry where
  cell_id : String
  window_start_epoch_ms : Nat
  window_end_epoch_ms : Nat
  ingress_p99_ms : Nat
  processing_p99_ms : Nat
  error_budget_burn_rate_milli : Nat
  duplicate_business_effects : Nat
  unknown_auto_resends : Nat
  audit_gaps_or_secret_leaks : Nat
  cross_tenant_or_fence_violations : Nat
  deriving FromJson

inductive Breach where
  | IngressLatencyExceeded (cell_id : String) (observed_ms limit_ms : Nat)
  | ProcessingLatencyExceeded (cell_id : String) (observed_ms limit_ms : Nat)
  | ErrorBudgetBurnExceeded (cell_id : String) (observed_milli limit_milli : Nat)
  | DuplicateBusinessEffectDetected (cell_id : String) (count : Nat)
  | UnknownAutoResendDetected (cell_id : String) (count : Nat)
  | AuditGapOrSecretLeakDetected (cell_id : String) (count : Nat)
  | CrossTenantOrFenceViolationDetected (cell_id : String) (count : Nat)
  deriving ToJson

def breaches (t : Thresholds) (s : Telemetry) : List Breach :=
  onlyIf (t.max_ingress_p99_ms < s.ingress_p99_ms) (.IngressLatencyExceeded s.cell_id s.ingress_p99_ms t.max_ingress_p99_ms) ++
  (onlyIf (t.max_processing_p99_ms < s.processing_p99_ms)
    (.ProcessingLatencyExceeded s.cell_id s.processing_p99_ms t.max_processing_p99_ms) ++
  (onlyIf (t.max_error_budget_burn_rate_milli < s.error_budget_burn_rate_milli)
    (.ErrorBudgetBurnExceeded s.cell_id s.error_budget_burn_rate_milli t.max_error_budget_burn_rate_milli) ++
  (onlyIf (0 < s.duplicate_business_effects) (.DuplicateBusinessEffectDetected s.cell_id s.duplicate_business_effects) ++
  (onlyIf (0 < s.unknown_auto_resends) (.UnknownAutoResendDetected s.cell_id s.unknown_auto_resends) ++
  (onlyIf (0 < s.audit_gaps_or_secret_leaks) (.AuditGapOrSecretLeakDetected s.cell_id s.audit_gaps_or_secret_leaks) ++
  onlyIf (0 < s.cross_tenant_or_fence_violations) (.CrossTenantOrFenceViolationDetected s.cell_id s.cross_tenant_or_fence_violations))))))

theorem guardrails_clear_iff (t : Thresholds) (s : Telemetry) :
    breaches t s = [] ↔
      s.ingress_p99_ms ≤ t.max_ingress_p99_ms ∧
      s.processing_p99_ms ≤ t.max_processing_p99_ms ∧
      s.error_budget_burn_rate_milli ≤ t.max_error_budget_burn_rate_milli ∧
      s.duplicate_business_effects = 0 ∧ s.unknown_auto_resends = 0 ∧
      s.audit_gaps_or_secret_leaks = 0 ∧ s.cross_tenant_or_fence_violations = 0 := by
  unfold breaches
  let bound {x y : Nat} : (¬ y < x) ↔ x ≤ y := ⟨Nat.le_of_not_lt, Nat.not_lt_of_ge⟩
  let zero {x : Nat} : (¬ 0 < x) ↔ x = 0 :=
    ⟨fun h => Nat.eq_zero_of_le_zero (Nat.le_of_not_lt h), (fun h => h ▸ Nat.lt_irrefl _)⟩
  exact appendChecks ((onlyIfEmpty _ _).trans bound)
    (appendChecks ((onlyIfEmpty _ _).trans bound)
    (appendChecks ((onlyIfEmpty _ _).trans bound)
    (appendChecks ((onlyIfEmpty _ _).trans zero)
    (appendChecks ((onlyIfEmpty _ _).trans zero)
    (appendChecks ((onlyIfEmpty _ _).trans zero) ((onlyIfEmpty _ _).trans zero))))))

inductive Stage where
  | Blocked
  | CanarySingleCell (canary_cell : String)
      (started_at_epoch_ms observed_through_epoch_ms observed_healthy_ms : Nat)
  | ExpandedMultiCell (active_cells : List String)
  | FullProduction (active_cells : List String)
  | HaltedAndRolledBack (breaches : List Breach) (rolled_back_to_digest : String)
      (fenced_cells : List String)
  deriving ToJson

inductive RolloutError where
  | ReadinessNotMet | RolloutPlanMismatch | InvalidStageTransition
  | InvalidTelemetryWindow (start_ms end_ms received_ms : Nat)
  | TelemetryPredatesCanary (start_ms started_at_ms : Nat)
  | OverlappingCanaryWindow (start_ms observed_through_ms : Nat)
  | InsufficientCanaryObservation (observed_ms required_ms : Nat)
  | UnknownCell : String → RolloutError
  deriving ToJson

def startCanary (p approved : Plan) (isReady : Bool) (s : Stage) (atTime : Nat) :
    Except RolloutError Stage :=
  if !isReady then .error .ReadinessNotMet
  else if approved ≠ p then .error .RolloutPlanMismatch
  else match s with
    | .Blocked => .ok (.CanarySingleCell p.canary_cell atTime atTime 0)
    | _ => .error .InvalidStageTransition

theorem canary_start_iff (p approved : Plan) (isReady : Bool) (s : Stage) (atTime : Nat) :
    startCanary p approved isReady s atTime = .ok (.CanarySingleCell p.canary_cell atTime atTime 0) ↔
      isReady = true ∧ approved = p ∧ s = .Blocked := by
  cases isReady with
  | false => exact ⟨(fun h => by cases h), (fun h => by cases h.1)⟩
  | true =>
    change (if approved ≠ p then Except.error RolloutError.RolloutPlanMismatch else match s with
      | .Blocked => Except.ok (Stage.CanarySingleCell p.canary_cell atTime atTime 0)
      | _ => Except.error .InvalidStageTransition) = Except.ok (.CanarySingleCell p.canary_cell atTime atTime 0) ↔ _
    by_cases h : approved = p
    · rw [if_neg (fun neq => neq h)]
      cases s
      · exact ⟨fun _ => ⟨rfl, h, rfl⟩, fun _ => rfl⟩
      all_goals exact ⟨(fun bad => by cases bad), (fun bad => by cases bad.2.2)⟩
    · rw [if_pos h]
      exact ⟨(fun bad => by cases bad), fun bad => False.elim (h bad.2.1)⟩

def activeCells : Stage → List String
  | .CanarySingleCell cell .. => [cell]
  | .ExpandedMultiCell cells | .FullProduction cells => cells
  | _ => []

def activeDigest (p : Plan) : Stage → String
  | .Blocked | .HaltedAndRolledBack .. => p.rollback_bundle.image_digest
  | _ => p.candidate_bundle.image_digest

def windowError (sample : Telemetry) (received : Nat) : Option RolloutError :=
  let start := sample.window_start_epoch_ms
  let stop := sample.window_end_epoch_ms
  if start < stop ∧ stop ≤ received then none else some (.InvalidTelemetryWindow start stop received)

def telemetryError (s : Stage) (sample : Telemetry) (received : Nat) : Option RolloutError :=
  let start := sample.window_start_epoch_ms
  let window := windowError sample received
  let inactive := some (.UnknownCell sample.cell_id)
  match s with
  | .Blocked | .HaltedAndRolledBack .. => some .InvalidStageTransition
  | .CanarySingleCell cell started .. =>
    if sample.cell_id ≠ cell then inactive
    else if start < started then some (.TelemetryPredatesCanary start started)
    else window
  | .ExpandedMultiCell cells | .FullProduction cells =>
    if cells.contains sample.cell_id then window else inactive

def SampleFromActiveStage (s : Stage) (sample : Telemetry) : Prop :=
  match s with
  | .Blocked | .HaltedAndRolledBack .. => False
  | .CanarySingleCell cell started .. =>
    sample.cell_id = cell ∧ started ≤ sample.window_start_epoch_ms
  | .ExpandedMultiCell cells | .FullProduction cells => cells.contains sample.cell_id = true

theorem telemetry_valid_iff (s : Stage) (sample : Telemetry) (received : Nat) :
    telemetryError s sample received = none ↔
      SampleFromActiveStage s sample ∧ sample.window_start_epoch_ms < sample.window_end_epoch_ms ∧
        sample.window_end_epoch_ms ≤ received := by
  have window : windowError sample received = none ↔
      sample.window_start_epoch_ms < sample.window_end_epoch_ms ∧ sample.window_end_epoch_ms ≤ received := by
    dsimp only [windowError]
    split
    next h => exact ⟨fun _ => h, fun _ => rfl⟩
    next h => exact ⟨(fun bad => by cases bad), fun valid => False.elim (h valid)⟩
  cases s with
  | Blocked | HaltedAndRolledBack =>
    exact ⟨(fun bad => by cases bad), fun bad => False.elim bad.1⟩
  | CanarySingleCell cell started through credit =>
    dsimp only [telemetryError, SampleFromActiveStage]
    by_cases cellMatch : sample.cell_id = cell
    · rw [if_neg (fun neq => neq cellMatch)]
      by_cases precedes : sample.window_start_epoch_ms < started
      · rw [if_pos precedes]
        exact ⟨(fun bad => by cases bad), fun h => False.elim (Nat.not_lt_of_ge h.1.2 precedes)⟩
      · rw [if_neg precedes]
        exact window.trans ⟨fun w => ⟨⟨cellMatch, Nat.le_of_not_lt precedes⟩, w⟩, fun h => h.2⟩
    · rw [if_pos cellMatch]
      exact ⟨(fun bad => by cases bad), fun h => False.elim (cellMatch h.1.1)⟩
  | ExpandedMultiCell cells | FullProduction cells =>
    dsimp only [telemetryError, SampleFromActiveStage]
    by_cases active : cells.contains sample.cell_id = true
    · rw [if_pos active]
      exact window.trans ⟨fun w => ⟨active, w⟩, fun h => h.2⟩
    · rw [if_neg active]
      exact ⟨(fun bad => by cases bad), fun h => False.elim (active h.1)⟩

def healthyCredit (through credit start stop : Nat) : Nat :=
  (if start = through then credit else 0) + (stop - start)

def healthyStep (s : Stage) (sample : Telemetry) : Except RolloutError Stage :=
  match s with
  | .CanarySingleCell cell started through credit =>
    let start := sample.window_start_epoch_ms
    let stop := sample.window_end_epoch_ms
    if start < through then .error (.OverlappingCanaryWindow start through)
    else .ok (.CanarySingleCell cell started stop (healthyCredit through credit start stop))
  | _ => .ok s

def ingest (p : Plan) (s : Stage) (sample : Telemetry) (received : Nat) : Except RolloutError Stage :=
  match telemetryError s sample received with
  | some error => .error error
  | none =>
    match breaches p.thresholds sample with
    | [] => healthyStep s sample
    | b :: bs => .ok (.HaltedAndRolledBack (b :: bs) p.rollback_bundle.image_digest (activeCells s))

theorem accepted_breach_rolls_back (p : Plan) (s : Stage) (sample : Telemetry) (received : Nat)
    (b : Breach) (bs : List Breach) :
    telemetryError s sample received = none → breaches p.thresholds sample = b :: bs →
      ingest p s sample received =
        .ok (.HaltedAndRolledBack (b :: bs) p.rollback_bundle.image_digest (activeCells s)) := by
  intro valid breach
  rw [ingest, valid, breach]

theorem healthy_canary_windows (cell : String) (started through credit : Nat) (sample : Telemetry) :
    (sample.window_start_epoch_ms < through →
      healthyStep (.CanarySingleCell cell started through credit) sample =
        .error (.OverlappingCanaryWindow sample.window_start_epoch_ms through)) ∧
    (sample.window_start_epoch_ms = through →
      healthyStep (.CanarySingleCell cell started through credit) sample =
        .ok (.CanarySingleCell cell started sample.window_end_epoch_ms
          (credit + (sample.window_end_epoch_ms - through)))) ∧
    (through < sample.window_start_epoch_ms →
      healthyStep (.CanarySingleCell cell started through credit) sample =
        .ok (.CanarySingleCell cell started sample.window_end_epoch_ms
          (sample.window_end_epoch_ms - sample.window_start_epoch_ms))) := by
  refine ⟨?_, ?_, ?_⟩
  · intro h; rw [healthyStep, if_pos h]
  · intro h
    rw [healthyStep, if_neg (fun bad => Nat.lt_irrefl _ (h ▸ bad)), healthyCredit, if_pos h, h]
  · intro h
    rw [healthyStep, if_neg (Nat.not_lt_of_le (Nat.le_of_lt h)), healthyCredit, if_neg (Nat.ne_of_gt h)]
    rw [Nat.zero_add]

private theorem subAfterAdd (a k : Nat) : a + k - a = k := by
  induction a with
  | zero => rw [Nat.zero_add, Nat.sub_zero]
  | succ n ih => rw [Nat.succ_add, Nat.succ_sub_succ_eq_sub, ih]

theorem healthy_credit_bounded (through credit start stop : Nat) :
    credit ≤ through → through ≤ start → start < stop → healthyCredit through credit start stop ≤ stop := by
  intro hCredit _ hStop
  unfold healthyCredit
  split
  next h =>
    rw [h] at hStop ⊢
    calc
      credit + (stop - through) ≤ through + (stop - through) := Nat.add_le_add_right hCredit _
      _ = stop := by
        obtain ⟨k, hk⟩ := Nat.le.dest (Nat.le_of_lt hStop)
        rw [← hk, subAfterAdd]
  next _ =>
    rw [Nat.zero_add]
    exact Nat.sub_le _ _

def validExpansion (p : Plan) (next : List String) : Bool :=
  !next.isEmpty && next.all (p.cells.contains ·)

def promotionStage (p : Plan) (current next : List String) : Stage :=
  let combined := p.cells.filter (fun c => current.contains c || next.contains c)
  if combined.length = p.cells.length then .FullProduction combined else .ExpandedMultiCell combined

def CanaryPromotionTarget (p : Plan) (canary : String) (next : List String) : Prop :=
  p.cells.length = 1 ∨ (next.any (fun cell => cell != canary)) = true

instance (p : Plan) (canary : String) (next : List String) :
    Decidable (CanaryPromotionTarget p canary next) := by unfold CanaryPromotionTarget; infer_instance

def expand (p : Plan) (s : Stage) (next : List String) : Except RolloutError Stage :=
  match s with
  | .CanarySingleCell cell _ _ credit =>
    if validExpansion p next = true then
      let minimum := p.thresholds.min_canary_observation_ms
      if credit < minimum then .error (.InsufficientCanaryObservation credit minimum)
      else if CanaryPromotionTarget p cell next then .ok (promotionStage p [cell] next)
      else .error .InvalidStageTransition
    else .error .InvalidStageTransition
  | .ExpandedMultiCell active =>
    if validExpansion p next = true then .ok (promotionStage p active next) else .error .InvalidStageTransition
  | _ => .error .InvalidStageTransition

theorem canary_promotion_iff (p : Plan) (cell : String) (started through credit : Nat)
    (next : List String) :
    expand p (.CanarySingleCell cell started through credit) next = .ok (promotionStage p [cell] next) ↔
      validExpansion p next = true ∧ p.thresholds.min_canary_observation_ms ≤ credit ∧
        CanaryPromotionTarget p cell next := by
  dsimp only [expand]
  by_cases h : validExpansion p next = true
  · rw [if_pos h]
    by_cases short : credit < p.thresholds.min_canary_observation_ms
    · rw [if_pos short]
      exact ⟨(fun impossible => by cases impossible), fun bad => False.elim (Nat.not_lt_of_ge bad.2.1 short)⟩
    · rw [if_neg short]
      by_cases target : CanaryPromotionTarget p cell next
      · rw [if_pos target]
        exact ⟨fun _ => ⟨h, Nat.le_of_not_lt short, target⟩, fun _ => rfl⟩
      · rw [if_neg target]
        exact ⟨(fun impossible => by cases impossible), fun bad => False.elim (target bad.2.2)⟩
  · rw [if_neg h]
    exact ⟨(fun impossible => by cases impossible), fun bad => False.elim (h bad.1)⟩

theorem canary_only_multicell_rejected (p : Plan) (cell : String) (started through credit : Nat) :
    1 < p.cells.length → p.thresholds.min_canary_observation_ms ≤ credit →
      expand p (.CanarySingleCell cell started through credit) [cell] = .error .InvalidStageTransition := by
  intro multicell observed
  have repeats : ([cell].any (fun id => id != cell)) = false := by
    change (!(decide (cell = cell)) || false) = false
    rw [decide_eq_true rfl]
    rfl
  have noProgress : ¬ CanaryPromotionTarget p cell [cell] :=
    fun h => h.elim (Nat.ne_of_gt multicell) (fun grows => by rw [repeats] at grows; cases grows)
  dsimp only [expand]
  by_cases valid : validExpansion p [cell] = true
  · rw [if_pos valid, if_neg (Nat.not_lt_of_ge observed), if_neg noProgress]
  · rw [if_neg valid]

theorem expanded_promotion_iff (p : Plan) (active next : List String) :
    expand p (.ExpandedMultiCell active) next = .ok (promotionStage p active next) ↔
      validExpansion p next = true := by
  dsimp only [expand]
  split
  next h => exact ⟨fun _ => h, fun _ => rfl⟩
  next h => exact ⟨(fun bad => by cases bad), fun yes => False.elim (h yes)⟩

theorem full_cannot_expand (p : Plan) (active next : List String) :
    expand p (.FullProduction active) next = .error .InvalidStageTransition := rfl

theorem rollback_terminal (p : Plan) (bs : List Breach) (digest : String) (fenced next : List String)
    (sample : Telemetry) (time : Nat) :
    let s := Stage.HaltedAndRolledBack bs digest fenced
    startCanary p p true s time = .error .InvalidStageTransition ∧
      ingest p s sample time = .error .InvalidStageTransition ∧
      expand p s next = .error .InvalidStageTransition ∧ activeDigest p s = p.rollback_bundle.image_digest := by
  refine ⟨?_, rfl, rfl, rfl⟩
  change (if p ≠ p then .error .RolloutPlanMismatch else .error .InvalidStageTransition) =
    (Except.error .InvalidStageTransition : Except RolloutError Stage)
  rw [if_neg (fun h => h rfl)]

-- This specifies the deterministic preimage, not the SHA-256 algorithm or its security.
def u64be (n : Nat) : ByteArray :=
  ⟨#[56, 48, 40, 32, 24, 16, 8, 0].map (fun shift => UInt8.ofNat (n >>> shift))⟩

def framedString (s : String) : ByteArray := u64be s.utf8ByteSize ++ s.toUTF8

def bitByte (b : Bool) : UInt8 := if b then 1 else 0

def topologyByte : Topology → UInt8
  | .SingleRegionPrimary => 0
  | .SingleRegionJapanEast => 1
  | .RegionalDrRequired => 2

def statusByte : Status → UInt8
  | .Verified => 0
  | .PendingExternalTarget => 1
  | .Failed => 2

def bundleBytes (b : Bundle) : ByteArray :=
  framedString b.image_digest ++ framedString b.sbom_spdx_sha256 ++ framedString b.slsa_provenance_sha256

def measurementBytes : Option Measurement → ByteArray
  | none => ⟨#[0]⟩
  | some m => ⟨#[1]⟩ ++ framedString m.primary_region ++ framedString m.recovery_region ++
    ⟨#[bitByte m.recovery_region_ga_confirmed]⟩ ++ u64be m.rpo_bits ++ u64be m.rto_bits ++
    ⟨#[bitByte m.four_system_reconciled, bitByte m.source_egress_fenced]⟩

def evidenceBytes : Option Evidence → ByteArray
  | none => ⟨#[0]⟩
  | some e => ⟨#[1, statusByte e.status]⟩ ++ framedString e.artifact_uri ++ framedString e.artifact_sha256 ++
    u64be e.verified_at_epoch_ms ++ measurementBytes e.regional_dr

def manifestBytes (p : Plan) (evidence : List Evidence) : ByteArray :=
  let t := p.thresholds
  let header := "edi-local:p6-readiness:v3\x00".toUTF8 ++
    ⟨#[topologyByte p.topology_scope, bitByte p.p5_graph_ai_enabled]⟩ ++ framedString p.target_sha256 ++
    (p.cells.foldl (fun bytes cell => bytes ++ framedString cell) (u64be p.cells.length)) ++
    framedString p.canary_cell ++ bundleBytes p.candidate_bundle ++ bundleBytes p.rollback_bundle ++
    u64be t.max_ingress_p99_ms ++ u64be t.max_processing_p99_ms ++
    u64be t.max_error_budget_burn_rate_milli ++ u64be t.min_canary_observation_ms
  (requirements.zipIdx 1).foldl (fun bytes (id, index) =>
    let code := if index < 10 then s!"R0{index}" else s!"R{index}"
    bytes ++ code.toUTF8 ++ evidenceBytes (evidenceFor evidence id)) header

structure ReadinessVector where
  plan : Plan
  evidence : List Evidence
  expected_manifest : String
  approvals : List Approval
  deriving FromJson

structure ReadinessSnapshot where
  is_ready : Bool
  plan_error : Option PlanError
  latest_evidence_epoch_ms : Nat
  regional_dr_covered : Bool
  p2_backlog_items : List Requirement
  block_reasons : List BlockReason
  manifest_preimage : List Nat
  deriving ToJson

def readinessSnapshot (v : ReadinessVector) : ReadinessSnapshot :=
  ⟨ready v.plan v.evidence v.expected_manifest v.approvals, validatePlan v.plan, latestEvidence v.evidence,
    drCovered (evidenceFor v.evidence .R10RegionalDisasterRecovery),
    requirements.filter (fun id => severity id == .P2 && !(evidenceFor v.evidence id).any usableEvidence),
    readinessReasons v.plan v.evidence v.expected_manifest v.approvals,
    (manifestBytes v.plan v.evidence).data.toList.map UInt8.toNat⟩

inductive Action where
  | Start (approved_plan : Plan) (is_ready : Bool) (time : Nat)
  | Ingest (sample : Telemetry) (time : Nat)
  | Expand (cells : List String)
  deriving FromJson

structure RolloutVector where
  plan : Plan
  actions : List Action
  deriving FromJson

structure StageSnapshot where
  error : Option RolloutError
  stage : Stage
  image : String
  deriving ToJson

def runActions (p : Plan) (s : Stage) : List Action → List StageSnapshot
  | [] => []
  | a :: rest =>
    let result := match a with
      | .Start approved isReady time => startCanary p approved isReady s time
      | .Ingest sample time => ingest p s sample time
      | .Expand cells => expand p s cells
    let (next, error) := match result with
      | .ok next => (next, none)
      | .error e => (s, some e)
    ⟨error, next, activeDigest p next⟩ :: runActions p next rest

def rolloutSnapshot (v : RolloutVector) : List StageSnapshot :=
  ⟨none, .Blocked, activeDigest v.plan .Blocked⟩ :: runActions v.plan .Blocked v.actions

def evaluate (mode : String) (j : Json) : Except String Json := do
  match mode with
  | "readiness" => return toJson (readinessSnapshot (← fromJson? j))
  | "rollout" => return toJson (rolloutSnapshot (← fromJson? j))
  | "catalog" => return toJson (requirements.map fun id => (id, severity id, scope id), defaultThresholds)
  | _ => throw "unknown release oracle mode"

end LocalRelease

def main (args : List String) : IO UInt32 := do
  let [mode] := args | return 2
  let input ← IO.getStdin
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    match Lean.Json.parse line >>= LocalRelease.evaluate mode with
    | .ok result => IO.println result.compress
    | .error error => IO.eprintln error; return 2
  return 0
