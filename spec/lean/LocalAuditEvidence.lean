import Lean

namespace LocalAuditEvidence

open Lean

/- Offline acceptance in audit/verify_audit.py, audit/export/reconcile_blob.py (inventory),
   audit-worm/scripts/probe.py (elapsed retention) and release/{verify_release,verify_attested_release}.py.
   Inputs are decoded fields, computed byte counts/digests, checkpoint inventory and timestamps.
   File/JSON/CLI grammar, checkpoint loading and download/relist checks, attestation intake,
   SHA-256 computation, trusted time, live storage behavior and deployment effects are outside
   the model. The attestation result is supplied separately; it is not established by Lean. -/

private def admitted (p : Prop) [Decidable p] : Bool := if p then true else false

private theorem admitted_iff (p : Prop) [Decidable p] : admitted p = true ↔ p := by
  unfold admitted
  split
  next h => exact ⟨fun _ => h, fun _ => rfl⟩
  next h => exact ⟨(fun t => by cases t), fun t => False.elim (h t)⟩

private theorem andTrue (a b : Bool) : (a && b) = true ↔ a = true ∧ b = true := by
  cases a with
  | false => exact ⟨(fun h => by cases h), (fun h => by cases h.1)⟩
  | true => exact ⟨fun h => ⟨rfl, h⟩, fun h => h.2⟩

private theorem iffAnd {p q r s : Prop} (hp : p ↔ r) (hq : q ↔ s) : p ∧ q ↔ r ∧ s :=
  ⟨fun h => ⟨hp.mp h.1, hq.mp h.2⟩, fun h => ⟨hp.mpr h.1, hq.mpr h.2⟩⟩

private def between (lo hi c : Char) : Bool := lo.toNat ≤ c.toNat && c.toNat ≤ hi.toNat
private def lowerAlnum (c : Char) : Bool := between '0' '9' c || between 'a' 'z' c
private def lowerHex (c : Char) : Bool := between '0' '9' c || between 'a' 'f' c
private def fixedHex (n : Nat) (s : String) : Bool := s.utf8ByteSize == n && s.toList.all lowerHex

private def splitAt (delimiter : Char) : List Char → List Char → List (List Char)
  | [], acc => [acc.reverse]
  | c :: cs, acc =>
    if c == delimiter then acc.reverse :: splitAt delimiter cs [] else splitAt delimiter cs (c :: acc)

private def uuid4 (s : String) : Bool :=
  match splitAt '-' s.toList [] with
  | [a, b, '4' :: c, v :: d, e] =>
    a.length == 8 && b.length == 4 && c.length == 3 && d.length == 3 && e.length == 12 &&
      ['8', '9', 'a', 'b'].contains v && (a ++ b ++ c ++ d ++ e).all lowerHex
  | _ => false

private def auditState (s : String) : Bool :=
  ["LEASED", "APPLIED", "SENDING", "TRANSPORT_CONFIRMED", "UNKNOWN"].contains s

structure ManifestRow where
  sequence : Option Int
  digest : String
  deriving FromJson

structure EvidenceRow where
  sequence : Option Int
  actor : String
  tenant : String
  trace : String
  message : String
  mappingVersion : String
  certificateVersion : String
  acknowledgment : Option String
  approval : Option String
  messageDigest : String
  oldState : String
  newState : String
  digest : String
  deriving FromJson

structure AuditInput where
  manifestBytes : Nat
  evidenceBytes : Nat
  manifest : List ManifestRow
  evidence : List EvidenceRow
  deriving FromJson

def evidenceMetadata (r : EvidenceRow) : Bool :=
  [r.actor, r.tenant, r.trace, r.message, r.mappingVersion, r.certificateVersion].all uuid4 &&
  r.acknowledgment.all uuid4 && r.approval.all uuid4 && fixedHex 64 r.messageDigest &&
  auditState r.oldState && auditState r.newState

def AuditRowMatches (position : Int) (m : ManifestRow) (e : EvidenceRow) : Prop :=
  m.sequence = some position ∧ e.sequence = some position ∧ fixedHex 64 m.digest = true ∧
    evidenceMetadata e = true ∧ e.digest = m.digest

instance (position : Int) (m : ManifestRow) (e : EvidenceRow) :
    Decidable (AuditRowMatches position m e) := by unfold AuditRowMatches; infer_instance

inductive AuditAligned : Int → List ManifestRow → List EvidenceRow → Prop where
  | nil (position : Int) : AuditAligned position [] []
  | cons {position m e ms es} :
      AuditRowMatches position m e → AuditAligned (position + 1) ms es →
      AuditAligned position (m :: ms) (e :: es)

private def auditRows : Int → List ManifestRow → List EvidenceRow → Bool
  | _, [], [] => true
  | position, m :: ms, e :: es =>
      admitted (AuditRowMatches position m e) && auditRows (position + 1) ms es
  | _, _, _ => false

private theorem auditRows_iff (position : Int) (ms : List ManifestRow) (es : List EvidenceRow) :
    auditRows position ms es = true ↔ AuditAligned position ms es := by
  induction ms generalizing position es with
  | nil =>
    cases es with
    | nil => exact ⟨fun _ => .nil _, fun _ => rfl⟩
    | cons e es => exact ⟨(fun h => by cases h), (fun h => by cases h)⟩
  | cons m ms ih =>
    cases es with
    | nil => exact ⟨(fun h => by cases h), (fun h => by cases h)⟩
    | cons e es =>
      have steps := (andTrue _ _).trans (iffAnd (admitted_iff (AuditRowMatches position m e))
        (ih (position + 1) es))
      exact steps.trans ⟨fun h => .cons h.1 h.2, fun h => by cases h with | cons a b => exact ⟨a, b⟩⟩

def AuditBounds (x : AuditInput) : Prop :=
  x.manifestBytes ≤ 4 * 1024 * 1024 ∧ x.evidenceBytes ≤ 4 * 1024 * 1024 ∧
    1 ≤ x.manifest.length ∧ x.manifest.length ≤ 4096

instance (x : AuditInput) : Decidable (AuditBounds x) := by unfold AuditBounds; infer_instance

def auditAccepts (x : AuditInput) : Bool :=
  admitted (AuditBounds x) && auditRows 1 x.manifest x.evidence

theorem audit_accepts_iff (x : AuditInput) :
    auditAccepts x = true ↔ AuditBounds x ∧ AuditAligned 1 x.manifest x.evidence :=
  (andTrue _ _).trans (iffAnd (admitted_iff _) (auditRows_iff _ _ _))

theorem audit_aligned_same_count (position : Int) (ms : List ManifestRow) (es : List EvidenceRow)
    (aligned : AuditAligned position ms es) : ms.length = es.length := by
  induction aligned with
  | nil => rfl
  | cons _ _ ih => exact congrArg (· + 1) ih

structure InventoryEntry where
  name : String
  bytes : Nat
  deriving FromJson

structure BlobListing where
  name : String
  bytes : Nat
  blobType : String
  etag : String
  deriving FromJson

structure InventoryInput where
  expected : List InventoryEntry
  pages : List (List BlobListing)
  deriving FromJson

private def listedETag (etag : String) : Bool :=
  match etag.toList with
  | '"' :: '0' :: 'x' :: rest =>
    match rest.reverse with
    | '"' :: chars =>
      1 ≤ chars.length && chars.length ≤ 32 &&
        chars.all (fun c => lowerHex c || between 'A' 'F' c)
    | _ => false
  | _ => false

def ListingMatches (e : InventoryEntry) (b : BlobListing) : Prop :=
  e.name = b.name ∧ e.bytes = b.bytes ∧ b.blobType = "BlockBlob" ∧ listedETag b.etag = true

instance (e : InventoryEntry) (b : BlobListing) : Decidable (ListingMatches e b) := by
  unfold ListingMatches
  infer_instance

private def anyListing (e : InventoryEntry) (bs : List BlobListing) : Bool :=
  bs.any fun b => admitted (ListingMatches e b)

private def listedOnce : List BlobListing → Bool
  | [] => true
  | b :: bs => !(bs.any fun c => c.name == b.name) && listedOnce bs

def inventoryAccepts (x : InventoryInput) : Bool :=
  let listed := x.pages.flatten
  admitted (x.pages.length ≤ 33) &&
    (listedOnce listed &&
      (x.expected.all (fun e => anyListing e listed) &&
        listed.all (fun b => x.expected.any fun e => admitted (ListingMatches e b))))

private theorem reflectAll {f : α → Bool} (xs : List α) :
    xs.all f = true ↔ ∀ x ∈ xs, f x = true := by
  induction xs with
  | nil => exact ⟨(fun _ _ h => by cases h), fun _ => rfl⟩
  | cons x xs ih =>
    change (f x && xs.all f) = true ↔ _
    exact (andTrue _ _).trans ⟨(fun h y mem => by
      cases mem with
      | head => exact h.1
      | tail _ tail => exact ih.mp h.2 y tail),
      fun h => ⟨h x (.head _), ih.mpr (fun y m => h y (.tail _ m))⟩⟩

private theorem reflectAny {f : α → Bool} (xs : List α) :
    xs.any f = true ↔ ∃ x ∈ xs, f x = true := by
  induction xs with
  | nil => exact ⟨(fun h => by cases h), (fun ⟨_, h, _⟩ => by cases h)⟩
  | cons x xs ih =>
    change (f x || xs.any f) = true ↔ _
    cases h : f x with
    | true => exact ⟨fun _ => ⟨x, .head _, h⟩, fun _ => rfl⟩
    | false =>
      exact ⟨fun yes =>
        let ⟨y, mem, hit⟩ := ih.mp yes
        ⟨y, .tail _ mem, hit⟩, fun ⟨y, mem, hit⟩ => by
        cases mem with
        | head => cases h.symm.trans hit
        | tail _ tail => exact ih.mpr ⟨y, tail, hit⟩⟩

private theorem allHaveMatch {P : α → β → Prop} [∀ a b, Decidable (P a b)]
    (as : List α) (bs : List β) :
    (as.all fun a => bs.any fun b => admitted (P a b)) = true ↔
      ∀ a ∈ as, ∃ b ∈ bs, P a b := by
  refine (reflectAll as).trans ⟨?_, ?_⟩
  · intro all a amem
    obtain ⟨b, bmem, yes⟩ := (reflectAny bs).mp (all a amem)
    exact ⟨b, bmem, (admitted_iff _).mp yes⟩
  · intro all a amem
    obtain ⟨b, bmem, yes⟩ := all a amem
    exact (reflectAny bs).mpr ⟨b, bmem, (admitted_iff _).mpr yes⟩

private theorem listedOnce_iff (bs : List BlobListing) :
    listedOnce bs = true ↔ bs.Pairwise (fun b c => b.name ≠ c.name) := by
  induction bs with
  | nil => exact ⟨fun _ => .nil, fun _ => rfl⟩
  | cons b bs ih =>
    have freshIff : (!(bs.any fun c => c.name == b.name)) = true ↔ ∀ c ∈ bs, b.name ≠ c.name := by
      have hits := reflectAny (f := fun c : BlobListing => c.name == b.name) bs
      constructor
      · intro no c mem eq
        have yes := hits.mpr ⟨c, mem, beq_iff_eq.mpr eq.symm⟩
        rw [yes] at no
        cases no
      · intro distinct
        cases h : bs.any (fun c => c.name == b.name) with
        | false => rfl
        | true =>
          obtain ⟨c, mem, eq⟩ := hits.mp h
          exact False.elim (distinct c mem (beq_iff_eq.mp eq).symm)
    refine ((andTrue _ _).trans (iffAnd freshIff ih)).trans ⟨?_, ?_⟩
    · exact fun h => .cons h.1 h.2
    · intro distinct
      cases distinct with
      | cons fresh tail => exact ⟨fresh, tail⟩

theorem inventory_exact_membership_iff (x : InventoryInput) :
    inventoryAccepts x = true ↔
      x.pages.length ≤ 33 ∧ x.pages.flatten.Pairwise (fun b c => b.name ≠ c.name) ∧
      (∀ e ∈ x.expected, ∃ b ∈ x.pages.flatten, ListingMatches e b) ∧
      (∀ b ∈ x.pages.flatten, ∃ e ∈ x.expected, ListingMatches e b) := by
  have expected := allHaveMatch (P := ListingMatches) x.expected x.pages.flatten
  have observed := allHaveMatch (P := fun b e => ListingMatches e b) x.pages.flatten x.expected
  exact (andTrue _ _).trans (iffAnd (admitted_iff _)
    ((andTrue _ _).trans (iffAnd (listedOnce_iff _) ((andTrue _ _).trans (iffAnd expected observed)))))

def retentionElapsed (created now : Int) : Bool := admitted (created + 87000 ≤ now)

theorem retention_elapsed_iff (created now : Int) :
    retentionElapsed created now = true ↔ created + 87000 ≤ now :=
  admitted_iff _

private def imageDigest (s : String) : Bool :=
  s.toList.take 7 == "sha256:".toList && fixedHex 64 (s.drop 7)

private def repositorySegment : Bool → List Char → Bool
  | ready, [] => ready
  | ready, c :: cs =>
    if lowerAlnum c then repositorySegment true cs
    else ready && ['.', '_', '-'].contains c && repositorySegment false cs

private def acrRepository (s : String) : Bool :=
  match splitAt '/' s.toList [] with
  | registry :: part :: parts =>
    let suffix := ".azurecr.io".toList
    let account := registry.take (registry.length - suffix.length)
    5 ≤ account.length && account.length ≤ 50 && account.all lowerAlnum &&
      registry.drop account.length == suffix &&
      s.utf8ByteSize ≤ 255 && (part :: parts).all (repositorySegment false)
  | _ => false

private def revision (s : String) : Bool :=
  match s.toList with
  | [] => false
  | c :: cs => lowerAlnum c && cs.length ≤ 62 && cs.all (fun x => lowerAlnum x || x == '-')

structure Targets where
  dev : String
  staging : String
  production : String
  deriving FromJson

structure ReleasePlan where
  sourceCommit : String
  imageRepository : String
  candidateDigest : String
  knownGoodDigest : String
  expandSha256 : String
  targets : Targets
  planSha : String
  deriving FromJson

structure StageReceipt where
  environment : String
  targetSha256 : String
  planSha256 : String
  observedDigest : String
  result : String
  deriving DecidableEq, FromJson

structure ReleaseRequest where
  planSha256 : String
  action : String
  environment : String
  targetSha256 : String
  desiredDigest : String
  observedDigest : String
  observedRevision : String
  observedExpandSha256 : String
  candidateCompatible : Bool
  knownGoodCompatible : Bool
  backfill : String
  workerFence : String
  previousStages : List StageReceipt
  requestSha : String
  deriving FromJson

structure Approval where
  decision : String
  requestSha256 : String
  deriving FromJson

structure ReleaseInput where
  plan : ReleasePlan
  request : ReleaseRequest
  approval : Approval
  deriving FromJson

def PlanValid (p : ReleasePlan) : Prop :=
  fixedHex 40 p.sourceCommit = true ∧ acrRepository p.imageRepository = true ∧
  imageDigest p.candidateDigest = true ∧ imageDigest p.knownGoodDigest = true ∧
  p.candidateDigest ≠ p.knownGoodDigest ∧ fixedHex 64 p.expandSha256 = true ∧
  [p.targets.dev, p.targets.staging, p.targets.production].all (fixedHex 64) = true ∧
  p.targets.dev ≠ p.targets.staging ∧ p.targets.dev ≠ p.targets.production ∧
  p.targets.staging ≠ p.targets.production

instance (p : ReleasePlan) : Decidable (PlanValid p) := by unfold PlanValid; infer_instance

def RequestApproved (x : ReleaseInput) : Prop :=
  x.request.planSha256 = x.plan.planSha ∧ x.approval.decision = "approved" ∧
  x.approval.requestSha256 = x.request.requestSha

instance (x : ReleaseInput) : Decidable (RequestApproved x) := by unfold RequestApproved; infer_instance

def selectRelease (p : ReleasePlan) : String → Option (String × String)
  | "promote" => some (p.knownGoodDigest, p.candidateDigest)
  | "rollback" => some (p.candidateDigest, p.knownGoodDigest)
  | _ => none

def targetAndReceipts (p : ReleasePlan) (environment : String) : Option (String × List StageReceipt) :=
  let dev := ⟨"dev", p.targets.dev, p.planSha, p.candidateDigest, "verified"⟩
  let staging := ⟨"staging", p.targets.staging, p.planSha, p.candidateDigest, "verified"⟩
  match environment with
  | "dev" => some (p.targets.dev, [])
  | "staging" => some (p.targets.staging, [dev])
  | "production" => some (p.targets.production, [dev, staging])
  | _ => none

def RequestBound (x : ReleaseInput) : Prop :=
  selectRelease x.plan x.request.action = some (x.request.observedDigest, x.request.desiredDigest) ∧
  targetAndReceipts x.plan x.request.environment = some (x.request.targetSha256, x.request.previousStages) ∧
  revision x.request.observedRevision = true ∧
  x.request.observedExpandSha256 = x.plan.expandSha256 ∧ x.request.knownGoodCompatible = true ∧
  (x.request.backfill = "verified" ∨ x.request.backfill = "failed" ∨ x.request.backfill = "incomplete") ∧
  x.request.workerFence = "verified" ∧
  (x.request.action = "promote" → x.request.backfill = "verified" ∧ x.request.candidateCompatible = true)

instance (x : ReleaseInput) : Decidable (RequestBound x) := by unfold RequestBound; infer_instance

def releaseAccepts (x : ReleaseInput) : Bool :=
  admitted (PlanValid x.plan) && (admitted (RequestApproved x) && admitted (RequestBound x))

theorem release_accepts_iff (x : ReleaseInput) :
    releaseAccepts x = true ↔ PlanValid x.plan ∧ RequestApproved x ∧ RequestBound x :=
  (andTrue _ _).trans (iffAnd (admitted_iff _)
    ((andTrue _ _).trans (iffAnd (admitted_iff _) (admitted_iff _))))

theorem accepted_release_exact_target (x : ReleaseInput) (accepted : releaseAccepts x = true) :
    targetAndReceipts x.plan x.request.environment = some (x.request.targetSha256, x.request.previousStages) :=
  ((release_accepts_iff x).mp accepted).2.2.2.1

structure Proposal where
  action : String
  environment : String
  targetSha256 : String
  requestedImage : String
  expectedRevision : String
  expectedCurrentDigest : String
  deriving ToJson

def proposal (x : ReleaseInput) : Proposal :=
  ⟨x.request.action, x.request.environment, x.request.targetSha256,
    x.plan.imageRepository ++ "@" ++ x.request.desiredDigest,
    x.request.observedRevision, x.request.observedDigest⟩

def releaseProposal (x : ReleaseInput) : Option Proposal :=
  if releaseAccepts x then some (proposal x) else none

structure ApprovedPins where
  planSha256 : String
  requestSha256 : String
  repository : String
  repositoryId : String
  workflow : String
  releaseRef : String
  releaseCommit : String
  trustedRootSha256 : String
  deriving FromJson

structure AttestedInput where
  release : ReleaseInput
  pins : ApprovedPins
  expectedPinsSha : String
  actualPinsSha : String
  intakeSucceeded : Bool
  deriving FromJson

structure AttestationSelection where
  imageRepository : String
  digest : String
  repository : String
  repositoryId : String
  workflow : String
  releaseRef : String
  releaseCommit : String
  trustedRootSha256 : String
  deriving ToJson

def selection (x : AttestedInput) : AttestationSelection :=
  ⟨x.release.plan.imageRepository, x.release.request.desiredDigest, x.pins.repository,
    x.pins.repositoryId, x.pins.workflow, x.pins.releaseRef, x.pins.releaseCommit,
    x.pins.trustedRootSha256⟩

def PinsBound (x : AttestedInput) : Prop :=
  fixedHex 64 x.expectedPinsSha = true ∧ x.actualPinsSha = x.expectedPinsSha ∧
  x.pins.planSha256 = x.release.request.planSha256 ∧ x.pins.requestSha256 = x.release.approval.requestSha256 ∧
  (x.release.request.action = "promote" → x.pins.releaseCommit = x.release.plan.sourceCommit)

instance (x : AttestedInput) : Decidable (PinsBound x) := by unfold PinsBound; infer_instance

def attestedAccepts (x : AttestedInput) : Bool :=
  releaseAccepts x.release && (admitted (PinsBound x) && x.intakeSucceeded)

theorem attested_accepts_iff (x : AttestedInput) :
    attestedAccepts x = true ↔
      (PlanValid x.release.plan ∧ RequestApproved x.release ∧ RequestBound x.release) ∧
        PinsBound x ∧ x.intakeSucceeded = true :=
  (andTrue _ _).trans (iffAnd (release_accepts_iff _) ((andTrue _ _).trans (iffAnd (admitted_iff _) Iff.rfl)))

structure AttestedPreview where
  planSha256 : String
  requestSha256 : String
  approvedPinsSha256 : String
  release : Proposal
  selection : AttestationSelection
  deriving ToJson

def attestedPreview (x : AttestedInput) : Option AttestedPreview :=
  if attestedAccepts x then
    some ⟨x.pins.planSha256, x.pins.requestSha256, x.expectedPinsSha, proposal x.release, selection x⟩
  else none

theorem attested_preview_binds_selection (x : AttestedInput) (r : AttestedPreview)
    (accepted : attestedPreview x = some r) : PinsBound x ∧ r.selection = selection x := by
  unfold attestedPreview at accepted
  split at accepted
  next h =>
    have allowed := ((attested_accepts_iff x).mp h).2.1
    cases accepted
    exact ⟨allowed, rfl⟩
  next _ => cases accepted

private def runAs [FromJson α] [ToJson β] (f : α → β) (input : Json) : Except String Json := do
  return toJson (f (← fromJson? input))

structure RetentionObservation where
  created : Int
  now : Int
  deriving FromJson

private def execute (query : Json) : Except String Json := do
  let input ← query.getObjVal? "input"
  match ← query.getObjValAs? String "mode" with
  | "audit" => runAs auditAccepts input
  | "inventory" => runAs inventoryAccepts input
  | "retention" => runAs (fun (x : RetentionObservation) => retentionElapsed x.created x.now) input
  | "release" => runAs releaseProposal input
  | "attested" => runAs attestedPreview input
  | _ => throw "unknown evidence model"

end LocalAuditEvidence

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    match Lean.Json.parse line >>= LocalAuditEvidence.execute with
    | .ok result => stdout.putStrLn result.compress
    | .error reason => throw (IO.userError reason)
