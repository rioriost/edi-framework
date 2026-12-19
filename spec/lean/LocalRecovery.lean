import Lean

namespace LocalRecovery

open Lean

/- Offline contracts for recovery/{verify_recovery,project_suppression}.py and edi-ha/{watch,qualify,inventory}.py.
   Inputs are decoded receipts, timestamps and observed byte hashes. Schema/CLI parsing, hash
   computation, custody and observer authenticity, watcher SQL/Blob/broker payload validation,
   live clocks, physical fencing, PostgreSQL execution and service effects are not modeled. -/

private def admitted (p : Prop) [Decidable p] : Bool := if p then true else false

private theorem admitted_iff (p : Prop) [Decidable p] : admitted p = true ↔ p := by
  unfold admitted
  split
  next h => exact ⟨fun _ => h, fun _ => rfl⟩
  next h => exact ⟨(fun t => by cases t), fun t => False.elim (h t)⟩

private theorem andTrue {a b : Bool} (h : (a && b) = true) : a = true ∧ b = true := by
  cases a <;> cases b <;> first | exact ⟨rfl, rfl⟩ | cases h

def second : Int := 1000000

-- UTC inputs are decoded instants in microseconds, not readings of a live clock.
structure Limits where
  rpo : Int
  rto : Int
  deriving FromJson

def defaultLimits : Limits := ⟨900, 14400⟩

def meetsRpo (limits : Limits) (incident commit : Int) : Bool :=
  admitted (incident - commit ≤ limits.rpo * second)

def meetsRto (limits : Limits) (incident ack : Int) : Bool :=
  admitted (ack - incident ≤ limits.rto * second)

theorem recovery_targets_iff (limits : Limits) (incident commit ack : Int) :
    (meetsRpo limits incident commit = true ↔ incident - commit ≤ limits.rpo * second) ∧
    (meetsRto limits incident ack = true ↔ ack - incident ≤ limits.rto * second) :=
  ⟨admitted_iff _, admitted_iff _⟩

private def between (lo hi c : Char) : Bool := lo.toNat ≤ c.toNat && c.toNat ≤ hi.toNat

private def hexLower (c : Char) : Bool := between '0' '9' c || between 'a' 'f' c

def validDigest (digest : String) : Bool :=
  digest.utf8ByteSize == 64 && digest.toList.all hexLower

private def unique [BEq α] : List α → Bool
  | [] => true
  | x :: xs => !xs.contains x && unique xs

def disjoint [BEq α] (xs ys : List α) : Bool :=
  xs.all (fun x => !ys.contains x)

private def sameIds (xs ys : List String) : Bool :=
  xs.all (fun x => ys.contains x) && ys.all (fun y => xs.contains y)

structure Four (α : Type) where
  db : α
  blob : α
  audit : α
  partner : α
  deriving DecidableEq, FromJson

def Four.map (f : α → β) (systems : Four α) : Four β :=
  ⟨f systems.db, f systems.blob, f systems.audit, f systems.partner⟩

def Four.all (systems : Four α) (p : α → Bool) : Bool :=
  p systems.db && p systems.blob && p systems.audit && p systems.partner

structure Checkpoint where
  sequence : Int
  committed : Int
  digests : Four String
  deriving DecidableEq, FromJson

private def validRows (incident : Int) : Int → Option Int → List Checkpoint → Bool
  | _, _, [] => true
  | seq, prev, row :: rows =>
      admitted (row.sequence = seq ∧ row.committed ≤ incident) &&
      (prev.all fun before => admitted (before ≤ row.committed)) &&
      row.digests.all validDigest && validRows incident (seq + 1) (some row.committed) rows

structure Measured where
  version : Int
  closed : Int
  count : Int
  deriving FromJson

structure Source where
  incident : Int
  epoch : Int
  rows : List Checkpoint
  measured : Option Measured
  unknown : List String
  confirmed : List String
  deriving FromJson

def validSource (s : Source) : Bool :=
  validRows s.incident 1 none s.rows && match s.rows.getLast? with
  | none => false
  | some last =>
    match s.measured with
    | none => admitted (last.committed = s.incident)
    | some m => admitted (m.version = 2 ∧ s.incident ≤ m.closed ∧ m.count = (s.rows.length : Int))

structure ReadbackRow where
  sequence : Int
  digest : String
  deriving DecidableEq, FromJson

structure Readback where
  version : Int
  system : String
  sourceSha : String
  epoch : Int
  actualSha : String
  rows : List ReadbackRow
  deriving FromJson

structure ReadbackInput where
  source : Source
  sourceSha : String
  approvalSourceSha : String
  approvalSha : String
  approvalPin : String
  approvalVersion : Int
  epoch : Int
  pins : Four String
  observations : Four (Option Readback)
  deriving FromJson

private def readbackMatches (input : ReadbackInput) (name pin : String) (get : Four String → String) :
    Option Readback → Option Nat
  | none => none
  | some row =>
    let n := row.rows.length
    if validDigest pin && admitted (row.actualSha = pin ∧ row.version = 1 ∧ row.system = name ∧
        row.sourceSha = input.sourceSha ∧ row.epoch = input.epoch ∧
        row.rows = (input.source.rows.take n).map (fun r => ⟨r.sequence, get r.digests⟩))
    then some n else none

def shorter (a b : Nat) : Nat := if a ≤ b then a else b

private theorem leShorter (a b n : Nat) : n ≤ shorter a b ↔ n ≤ a ∧ n ≤ b := by
  unfold shorter
  split
  next h => exact ⟨fun l => ⟨l, Nat.le_trans l h⟩, And.left⟩
  next h =>
    have ba := (Nat.le_total b a).elim id (fun ab => False.elim (h ab))
    exact ⟨fun l => ⟨Nat.le_trans l ba, l⟩, And.right⟩

def commonLength (counts : Four Nat) : Nat :=
  shorter counts.db (shorter counts.blob (shorter counts.audit counts.partner))

theorem four_system_prefix_is_shortest (counts : Four Nat) (n : Nat) :
    n ≤ commonLength counts ↔ n ≤ counts.db ∧ n ≤ counts.blob ∧ n ≤ counts.audit ∧ n ≤ counts.partner := by
  unfold commonLength
  exact (leShorter _ _ _).trans ⟨fun h => ⟨h.1, ((leShorter _ _ _).mp h.2).1,
      (leShorter _ _ _).mp ((leShorter _ _ _).mp h.2).2⟩,
    fun h => ⟨h.1, (leShorter _ _ _).mpr ⟨h.2.1, (leShorter _ _ _).mpr h.2.2⟩⟩⟩

def verifiedCounts (i : ReadbackInput) : Option (Four Nat) := do
  if !(validSource i.source && validDigest i.approvalPin &&
      admitted (i.approvalSha = i.approvalPin ∧ i.approvalVersion = 1 ∧
        i.approvalSourceSha = i.sourceSha ∧ 0 ≤ i.source.epoch ∧ i.source.epoch < i.epoch))
    then none
  else
    let db ← readbackMatches i "db" i.pins.db Four.db i.observations.db
    let blob ← readbackMatches i "blob" i.pins.blob Four.blob i.observations.blob
    let audit ← readbackMatches i "audit" i.pins.audit Four.audit i.observations.audit
    let partner ← readbackMatches i "partner" i.pins.partner Four.partner i.observations.partner
    some ⟨db, blob, audit, partner⟩

def derivePrefix (i : ReadbackInput) : Option Nat := do
  let counts ← verifiedCounts i
  let n := commonLength counts
  if n = 0 then none else some n

theorem derived_prefix_requires_nonempty_verified_counts (i : ReadbackInput) (n : Nat) :
    derivePrefix i = some n →
      ∃ counts, verifiedCounts i = some counts ∧ n = commonLength counts ∧ 0 < n := by
  cases hc : verifiedCounts i with
  | none => intro h; unfold derivePrefix at h; rw [hc] at h; cases h
  | some counts =>
    intro h
    unfold derivePrefix at h
    rw [hc] at h
    change (if commonLength counts = 0 then none else some (commonLength counts)) = some n at h
    split at h
    next _ => cases h
    next nz =>
      have hn := (Option.some.inj h).symm
      exact ⟨counts, rfl, hn, hn.symm ▸ Nat.pos_of_ne_zero nz⟩

structure ReadbackReport where
  version : Option Int
  previous : Int
  epoch : Int
  rows : List Checkpoint
  rowsText : String
  sourceSha : String
  approvalPin : String
  deriving FromJson

structure ApprovedLimits where
  version : Int
  scope : String
  sourceSha : String
  epoch : Int
  pin : String
  actualSha : String
  limits : Limits
  deriving FromJson

def ObjectivesBound (input : ApprovedLimits) (report : ReadbackReport) : Prop :=
  validDigest input.pin = true ∧ input.actualSha = input.pin ∧ input.version = 1 ∧
  input.scope = "same-region" ∧ input.sourceSha = report.sourceSha ∧ input.epoch = report.epoch ∧
  0 < input.limits.rpo ∧ input.limits.rpo ≤ 2147483647 ∧
  0 < input.limits.rto ∧ input.limits.rto ≤ 2147483647

instance (input : ApprovedLimits) (report : ReadbackReport) : Decidable (ObjectivesBound input report) := by
  unfold ObjectivesBound
  infer_instance

def approvedObjectives (input : ApprovedLimits) (report : ReadbackReport) : Bool :=
  admitted (ObjectivesBound input report)

theorem approved_objectives_are_bounded (input : ApprovedLimits) (report : ReadbackReport) :
    approvedObjectives input report = true →
      0 < input.limits.rpo ∧ input.limits.rpo ≤ 2147483647 ∧
      0 < input.limits.rto ∧ input.limits.rto ≤ 2147483647 :=
  fun h => ((admitted_iff _).mp h).2.2.2.2.2.2

structure Reconciliation where
  previous : Int
  epoch : Int
  ingressFence : Int
  writeFence : Int
  egressFence : Int
  newFence : Int
  started : Int
  ready : Int
  reconciled : Int
  rows : List Checkpoint
  rowsText : String
  held : List String
  retained : List String
  deriving FromJson

def FenceOrder (s : Source) (r : Reconciliation) : Prop :=
  s.incident ≤ min r.ingressFence (min r.writeFence r.egressFence) ∧
  max r.ingressFence (max r.writeFence r.egressFence) ≤ r.started ∧
  r.started ≤ r.ready ∧ r.ready ≤ r.reconciled ∧ r.newFence ≤ r.started

instance (s : Source) (r : Reconciliation) : Decidable (FenceOrder s r) := by
  unfold FenceOrder
  infer_instance

def Suppression (s : Source) (r : Reconciliation) : Prop :=
  disjoint s.unknown s.confirmed = true ∧ sameIds s.unknown r.held = true ∧
  sameIds s.confirmed r.retained = true ∧
  [s.unknown, s.confirmed, r.held, r.retained].all (fun ids => ids.all validDigest && unique ids) = true

instance (s : Source) (r : Reconciliation) : Decidable (Suppression s r) := by
  unfold Suppression
  infer_instance

def reconcile (s : Source) (r : Reconciliation) (approved : Option ApprovedLimits)
    (report : Option ReadbackReport) : Bool :=
  validSource s && validRows s.incident 1 none r.rows &&
  admitted (FenceOrder s r ∧ Suppression s r ∧
    0 ≤ s.epoch ∧ r.previous = s.epoch ∧ r.previous < r.epoch ∧
    r.rows ≠ [] ∧ r.rows = s.rows.take r.rows.length) &&
  (report.all fun rb => admitted (r.rows = rb.rows ∧ r.rowsText = rb.rowsText ∧
    r.previous = rb.previous ∧ r.epoch = rb.epoch)) &&
  (match approved, report with
   | none, _ => true
   | some input, some rb => approvedObjectives input rb
   | some _, none => false) &&
  (s.measured.all fun m => admitted (approved.isSome = true ∧
    (report.bind ReadbackReport.version) = some 2 ∧
    max r.ingressFence (max r.writeFence r.egressFence) ≤ m.closed ∧ m.closed ≤ r.reconciled))

theorem reconciliation_requires_fences_and_prefix (s : Source) (r : Reconciliation)
    (approved : Option ApprovedLimits) (report : Option ReadbackReport) :
    reconcile s r approved report = true →
      FenceOrder s r ∧ Suppression s r ∧ 0 ≤ s.epoch ∧ r.previous = s.epoch ∧
      r.previous < r.epoch ∧ r.rows ≠ [] ∧ r.rows = s.rows.take r.rows.length := by
  intro h
  unfold reconcile at h
  exact (admitted_iff _).mp (andTrue (andTrue (andTrue (andTrue h).1).1).1).2

structure Dispatch where
  id : String
  sent : Int
  deriving FromJson

structure Resumption where
  approved : Int
  routed : Int
  enabled : Int
  intake : Int
  ack : Int
  probe : String
  emitted : List Dispatch
  deriving FromJson

def ResumeOrder (reconciled : Int) (r : Resumption) : Prop :=
  reconciled ≤ r.approved ∧ r.approved ≤ r.routed ∧ r.routed ≤ r.enabled ∧ r.enabled ≤ r.ack ∧
  r.routed ≤ r.intake ∧ r.intake ≤ r.ack

instance (reconciled : Int) (r : Resumption) : Decidable (ResumeOrder reconciled r) := by
  unfold ResumeOrder
  infer_instance

def DispatchWindow (r : Resumption) (d : Dispatch) : Prop :=
  validDigest d.id = true ∧ r.enabled ≤ d.sent ∧ d.sent ≤ r.ack ∧ (d.id = r.probe → r.intake ≤ d.sent)

instance (r : Resumption) (d : Dispatch) : Decidable (DispatchWindow r d) := by
  unfold DispatchWindow
  infer_instance

def resume (r : Resumption) (reconciled : Int) (suppressed : List String) : Bool :=
  let ids := r.emitted.map Dispatch.id
  admitted (ResumeOrder reconciled r ∧ unique ids = true ∧ disjoint suppressed ids = true ∧
    ids.contains r.probe = true ∧ r.emitted.all (fun d => admitted (DispatchWindow r d)) = true)

private theorem allMembers {xs : List α} {p : α → Bool} (h : xs.all p = true) {x : α}
    (hx : x ∈ xs) : p x = true := by
  induction xs with
  | nil => cases hx
  | cons head tail ih =>
    have both := andTrue h
    cases hx with
    | head => exact both.1
    | tail _ member => exact ih both.2 member

theorem resumption_requires_fresh_dispatch (r : Resumption) (reconciled : Int)
    (suppressed : List String) (d : Dispatch) :
    resume r reconciled suppressed = true → d ∈ r.emitted →
      ResumeOrder reconciled r ∧ disjoint suppressed (r.emitted.map Dispatch.id) = true ∧
      (r.emitted.map Dispatch.id).contains r.probe = true ∧ DispatchWindow r d := by
  intro h hd
  have checks := (admitted_iff _).mp h
  exact ⟨checks.1, checks.2.2.1, checks.2.2.2.1, (admitted_iff _).mp (allMembers checks.2.2.2.2 hd)⟩

structure RecoveryInput where
  source : Source
  reconciliation : Reconciliation
  resumed : Option Resumption
  approved : Option ApprovedLimits
  report : Option ReadbackReport
  deriving FromJson

def limitsFor (i : RecoveryInput) : Limits :=
  (i.approved.map ApprovedLimits.limits).getD defaultLimits

structure Verdict where
  rpoMicros : Int
  rtoMicros : Option Int
  rpoOk : Bool
  rtoOk : Option Bool
  recovered : Nat
  missing : Nat
  deriving ToJson

def recoveryVerdict (i : RecoveryInput) : Option Verdict := do
  let r := i.reconciliation
  if !reconcile i.source r i.approved i.report then none else
    let last ← r.rows.getLast?
    let lim := limitsFor i
    let rpo := i.source.incident - last.committed
    let rpoOk := meetsRpo lim i.source.incident last.committed
    let recovered := r.rows.length
    let missing := i.source.rows.length - recovered
    match i.resumed with
    | none => some ⟨rpo, none, rpoOk, none, recovered, missing⟩
    | some resumed =>
      if resume resumed r.reconciled (r.held ++ i.source.confirmed) then
        some ⟨rpo, some (resumed.ack - i.source.incident), rpoOk, some (meetsRto lim i.source.incident resumed.ack),
          recovered, missing⟩
      else none

-- Hashes and serialized reconciliation fields are opaque observations; only their bindings are checked.
structure Approval where
  pin : String
  actualSha : String
  sourceSha : String
  recSha : String
  inputPin : Option String
  objectivesPin : Option String
  approved : Int
  approvedText : String
  deriving FromJson

structure ApprovalInput where
  pre : RecoveryInput
  approval : Approval
  sourceSha : String
  recSha : String
  expectedRec : String
  finalRec : Option String
  finalApprovedText : Option String
  resumed : Option Resumption
  currentEpoch : Option Int
  checkedAt : Int
  deriving FromJson

def approvalBinds (i : ApprovalInput) : Bool :=
  let a := i.approval
  validDigest a.pin && admitted (a.pin = a.actualSha ∧ a.sourceSha = i.sourceSha ∧
    a.recSha = i.recSha ∧ a.inputPin = i.pre.report.map ReadbackReport.approvalPin ∧
    a.objectivesPin = i.pre.approved.map ApprovedLimits.pin) &&
    (i.pre.report.all fun rb => admitted (a.sourceSha = rb.sourceSha))

def cutoverOrder (rec : Reconciliation) (approval : Approval) (current checkedAt : Int) : Bool :=
  admitted (current = rec.previous ∧ rec.reconciled ≤ approval.approved ∧ approval.approved ≤ checkedAt)

theorem cutover_requires_current_epoch_and_past_approval (rec : Reconciliation) (approval : Approval)
    (current checkedAt : Int) :
    cutoverOrder rec approval current checkedAt = true ↔
      current = rec.previous ∧ rec.reconciled ≤ approval.approved ∧ approval.approved ≤ checkedAt :=
  admitted_iff _

def review (i : ApprovalInput) : Bool :=
  approvalBinds i && ((recoveryVerdict { i.pre with resumed := none }).any Verdict.rpoOk)

def cutover (i : ApprovalInput) : Bool :=
  review i && (i.pre.source.measured.isSome && (i.currentEpoch.any fun current =>
    cutoverOrder i.pre.reconciliation i.approval current i.checkedAt))

def approvedRecovery (i : ApprovalInput) : Option Verdict := do
  if !(review i && admitted (i.finalRec = some i.expectedRec ∧
      i.finalApprovedText = some i.approval.approvedText)) then none else
    let resumed ← i.resumed
    recoveryVerdict { i.pre with resumed := some resumed }

theorem approved_recovery_binds_exact_reconciliation (i : ApprovalInput) (v : Verdict) :
    approvedRecovery i = some v →
      review i = true ∧ i.finalRec = some i.expectedRec ∧
      i.finalApprovedText = some i.approval.approvedText := by
  unfold approvedRecovery
  cases hgate : (review i && admitted (i.finalRec = some i.expectedRec ∧
      i.finalApprovedText = some i.approval.approvedText))
  · intro h; cases h
  · intro _
    exact ⟨(andTrue hgate).1, (admitted_iff _).mp (andTrue hgate).2⟩

structure Node where
  id : String
  zone : String
  deriving DecidableEq, FromJson

structure Roles where
  writer : Node
  reader : Node
  deriving DecidableEq, FromJson

def Roles.reverse (r : Roles) : Roles := ⟨r.reader, r.writer⟩

private def canonicalUuid (value : String) : Bool :=
  let chars := value.toList
  chars.length == 36 && (chars.zipIdx).all (fun (c, i) =>
    if [8, 13, 18, 23].contains i then c == '-' else hexLower c) &&
    value != "00000000-0000-0000-0000-000000000000"

structure LogicalKey where
  tenant : String
  agreement : String
  message : String
  deriving BEq, DecidableEq

def validLogicalKey (k : LogicalKey) : Bool :=
  ["edi_tenant_a", "edi_tenant_b"].contains k.tenant && k.agreement == "order-v1" &&
  !k.message.isEmpty && k.message.length ≤ 64 && k.message.toList.all (fun c =>
    between 'A' 'Z' c || between 'a' 'z' c || between '0' '9' c || c == '_' || c == '-')

-- Valid keys contain only the admitted ASCII alphabet, so these JSON strings require no escaping.
def logicalFrame (k : LogicalKey) : String :=
  "[\"" ++ k.tenant ++ "\",\"" ++ k.agreement ++ "\",\"" ++ k.message ++ "\"]"

inductive DeliveryState where
  | queued | unknown | transportConfirmed
  deriving DecidableEq

inductive SuppressionClass where
  | ignore | hold | retain
  deriving DecidableEq

def classifySuppression : DeliveryState → Bool → Option Bool → Option SuppressionClass
  | .queued, false, none => some .ignore
  | .unknown, true, none => some .hold
  | .transportConfirmed, true, some true => some .retain
  | _, _, _ => none

theorem retain_iff_accepted_transport (state : DeliveryState) (attempt : Bool) (transport : Option Bool) :
    classifySuppression state attempt transport = some .retain ↔
      state = .transportConfirmed ∧ attempt = true ∧ transport = some true := by
  cases transport with
  | none => cases state <;> cases attempt <;> decide
  | some accepted => cases state <;> cases attempt <;> cases accepted <;> decide

theorem hold_iff_unknown_without_transport (state : DeliveryState) (attempt : Bool) (transport : Option Bool) :
    classifySuppression state attempt transport = some .hold ↔
      state = .unknown ∧ attempt = true ∧ transport = none := by
  cases transport with
  | none => cases state <;> cases attempt <;> decide
  | some accepted => cases state <;> cases attempt <;> cases accepted <;> decide

theorem ignore_iff_unattempted_queued (state : DeliveryState) (attempt : Bool) (transport : Option Bool) :
    classifySuppression state attempt transport = some .ignore ↔
      state = .queued ∧ attempt = false ∧ transport = none := by
  cases transport with
  | none => cases state <;> cases attempt <;> decide
  | some accepted => cases state <;> cases attempt <;> cases accepted <;> decide

structure SqlSuppressionTables where
  deliveries : List (LogicalKey × DeliveryState)
  attempts : List (LogicalKey × String)
  acknowledgments : List (LogicalKey × String × Bool)

def SqlSuppressionTables.Bound (s : SqlSuppressionTables) : Prop :=
  s.deliveries.length ≤ 64 ∧ s.attempts.length ≤ 64 ∧ s.acknowledgments.length ≤ 64

instance (s : SqlSuppressionTables) : Decidable s.Bound := by
  unfold SqlSuppressionTables.Bound
  infer_instance

def SqlSuppressionTables.Joined (s : SqlSuppressionTables) : Prop :=
  let deliveries := s.deliveries.map Prod.fst
  let attempts := s.attempts.map Prod.fst
  let acks := s.acknowledgments.map fun (k, kind, _) => (k, kind)
  unique deliveries = true ∧ unique attempts = true ∧ unique (s.attempts.map Prod.snd) = true ∧
    unique acks = true ∧ s.attempts.all (fun (k, id) => deliveries.contains k && canonicalUuid id) = true ∧
    s.acknowledgments.all (fun (k, kind, _) =>
      attempts.contains k && ["transport", "functional", "business"].contains kind) = true

instance (s : SqlSuppressionTables) : Decidable s.Joined := by
  unfold SqlSuppressionTables.Joined
  infer_instance

structure SuppressionFrames where
  held : List String := []
  retained : List String := []
  deriving ToJson

def projectSuppression (s : SqlSuppressionTables) : Option SuppressionFrames := do
  if !(admitted (s.Bound ∧ s.Joined) && (s.deliveries.map Prod.fst).all validLogicalKey) then none else
    s.deliveries.foldlM (fun acc (k, state) => do
      let attempted := s.attempts.any (fun (other, _) => other == k)
      let transport := (s.acknowledgments.find? fun (other, kind, _) => other == k && kind == "transport")
        |>.map fun (_, _, accepted) => accepted
      match ← classifySuppression state attempted transport with
      | .ignore => some acc
      | .hold => some {acc with held := logicalFrame k :: acc.held}
      | .retain => some {acc with retained := logicalFrame k :: acc.retained}) {}

theorem sql_projection_requires_bounded_unique_join (s : SqlSuppressionTables) (frames : SuppressionFrames) :
    projectSuppression s = some frames → s.Bound ∧ s.Joined := by
  unfold projectSuppression
  cases hgate : (admitted (s.Bound ∧ s.Joined) && (s.deliveries.map Prod.fst).all validLogicalKey)
  · intro h; cases h
  · intro _
    exact (admitted_iff _).mp (andTrue hgate).1

private def sqlRow (row : Json) : Option (LogicalKey × List Json) := do
  let .arr items := row | none
  let .str tenant :: .str agreement :: .str message :: rest := items.toList | none
  some (⟨tenant, agreement, message⟩, rest)

private def sqlRows (tables : Json) (field : String) (detail : List Json → Option α) :
    Option (List (LogicalKey × α)) := do
  let .arr items ← (tables.getObjVal? field).toOption | none
  if items.size > 64 then none else
    items.toList.mapM fun row => do
      let (key, tail) ← sqlRow row
      let payload ← detail tail
      some (key, payload)

def suppressionFromReadback (tables : Json) : Option SuppressionFrames := do
  let .obj names := tables | none
  if names.size != 3 then none else
    let deliveries ← sqlRows tables "delivery" fun tail =>
      match tail with
      | [.str "queued"] => some .queued
      | [.str "unknown"] => some .unknown
      | [.str "transport_confirmed"] => some .transportConfirmed
      | _ => none
    let attempts ← sqlRows tables "delivery_attempt" fun tail =>
      match tail with
      | [.str id] => some id
      | _ => none
    let acks ← sqlRows tables "ack" fun tail =>
      match tail with
      | [.str kind, .bool accepted] => some (kind, accepted)
      | _ => none
    projectSuppression ⟨deliveries, attempts, acks.map fun (k, kind, accepted) => (k, kind, accepted)⟩

private def validRoleNode (cluster : String) (n : Node) : Bool :=
  let base := cluster ++ "/pools/defaultpool/nodes/"
  let label := n.id.toList.drop base.length
  let alnum c := between 'a' 'z' c || between '0' '9' c
  n.id.startsWith base && label.length ≤ 63 &&
    label.head?.any alnum && label.getLast?.any alnum &&
    label.all (fun c => alnum c || c == '-') && ["1", "2", "3"].contains n.zone

private def validRoles (cluster : String) (r : Roles) : Bool :=
  validRoleNode cluster r.writer && validRoleNode cluster r.reader &&
    r.writer.id != r.reader.id && r.writer.zone != r.reader.zone

structure WatchPlan where
  pin : String
  cluster : String
  run : String
  route : String
  start : Int
  requestBy : Int
  finish : Int
  sampleSeconds : Int
  deriving FromJson

def validWindow (p : WatchPlan) : Bool :=
  admitted (p.start < p.requestBy ∧ p.requestBy < p.finish ∧
    p.finish ≤ p.start + 300 * second ∧ 1 ≤ p.sampleSeconds ∧ p.sampleSeconds ≤ 45)

def WatchPlan.limit (p : WatchPlan) : Int := p.sampleSeconds * second

structure Request where
  method : String
  path : String
  api : String
  mode : String
  status : Int
  id : String
  deriving DecidableEq, FromJson

def haApi : String := "2026-10-01-preview"

private def requestMatches (p : WatchPlan) (r : Request) : Bool :=
  admitted (r.method = "POST" ∧ r.path = p.cluster ++ "/failover" ∧
    r.api = haApi ∧ r.mode = "planned" ∧ r.status = 202) && canonicalUuid r.id

structure Reversal where
  id : String
  status : Int
  terminal : String
  route : String
  roles : Roles
  deriving FromJson

structure Attempt where
  key : String
  index : Nat
  resume : String
  deriving FromJson

structure Transient where
  key : String
  stage : String
  code : String
  noEgress : Bool
  deriving FromJson

def transientSuccessor (current key : String) (t : Transient) : Option String :=
  if admitted (t.key = key ∧ t.noEgress = true ∧ ["08006", "08007", "57P01"].contains t.code = true)
  then
    if current == "ingress" && t.stage == "ingress" then some "apply"
    else if (current == "ingress" || current == "apply") && t.stage == "apply" then some "publish"
    else none
  else none

theorem transient_after_publish_is_rejected (key : String) (t : Transient) :
    transientSuccessor "publish" key t = none := by
  unfold transientSuccessor
  split <;> rfl

structure Ack where
  key : String
  delivery : String
  auth : String
  status : Int
  sequence : Int
  sql : String
  blob : String
  bus : String
  dispatch : List String
  partner : List String
  expectedDispatch : String
  expectedPartner : String
  deriving FromJson

structure Inventory where
  sql : List String := []
  blobs : List String := []
  bus : List String := []
  dispatch : List String := []
  partner : List String := []
  queueEmpty : Bool := true
  deriving DecidableEq, FromJson

private def Inventory.matches (a b : Inventory) : Bool :=
  sameIds a.sql b.sql && admitted (a.blobs = b.blobs ∧ a.bus = b.bus ∧ a.dispatch = b.dispatch ∧
    a.partner = b.partner ∧ a.queueEmpty = b.queueEmpty)

structure WatchRecord where
  kind : String
  observedAt : Int
  previous : String
  digest : String
  route : Option String
  tls : Option String
  inventory : Option Inventory
  roles : Option Roles
  attempt : Option Attempt
  request : Option Request
  reversal : Option Reversal
  transient : Option Transient
  ack : Option Ack
  deriving FromJson

structure WatchInput where
  plan : WatchPlan
  keys : List String
  records : List WatchRecord
  deriving FromJson

structure Samples where
  bracketMs : Int
  maxGapMs : Int
  orders : Nat
  attempts : Nat
  transients : Nat
  deriving ToJson

private structure WatchState where
  previous : String
  last : Option Int := none
  activity : Int
  roles : Option Roles := none
  request : Option (Int × String) := none
  reversal : Option Int := none
  active : Option Int := none
  started : Int := 0
  attempts : Nat := 0
  transients : Nat := 0
  stage : String := "ingress"
  crossed : Bool := false
  samples : List (Int × Int) := []
  deliveries : List String := []
  sequences : List Int := []
  inventory : Inventory := {}
  result : Option Samples := none

private def sampleGap : List Int → Int
  | a :: b :: rest => max ((b - a) / 1000) (sampleGap (b :: rest))
  | _ => 0

def BracketEvidence (request reversed lastPre firstPostBegin firstPostAck : Int) : Prop :=
  lastPre < request ∧ request < reversed ∧ reversed < firstPostBegin ∧ firstPostBegin < firstPostAck

instance (a b c d e : Int) : Decidable (BracketEvidence a b c d e) := by
  unfold BracketEvidence
  infer_instance

def ackBracket (request reversed lastPre firstPostBegin firstPostAck : Int) : Option Int :=
  if BracketEvidence request reversed lastPre firstPostBegin firstPostAck
  then some ((firstPostAck - lastPre) / 1000) else none

theorem bracket_requires_new_post_reversal_order (request reversed pre began ack ms : Int) :
    ackBracket request reversed pre began ack = some ms →
      BracketEvidence request reversed pre began ack ∧ ms = (ack - pre) / 1000 := by
  unfold ackBracket
  split
  next h => intro e; exact ⟨h, (Option.some.inj e).symm⟩
  next _ => intro e; cases e

private def stepWatch (p : WatchPlan) (keys : List String) (s : WatchState) (r : WatchRecord) :
    Option WatchState := do
  let now := r.observedAt
  let routeOk := admitted (r.route = some p.route ∧ r.tls = some "TLSv1.3")
  if !(s.result.isNone && admitted (r.previous = s.previous ∧ p.start ≤ now ∧ now ≤ p.finish) &&
      (s.last.all fun last => admitted (last < now))) then none else
    let s := {s with previous := r.digest, last := some now}
    if s.roles.isNone && r.kind != "ready" then none else
      match r.kind with
      | "ready" => do
        let roles ← r.roles
        let inventory ← r.inventory
        if s.roles.isNone && routeOk && inventory.matches {} && validRoles p.cluster roles &&
            admitted (now < p.requestBy)
        then some {s with roles := some roles, activity := now}
        else none
      | "begin" => do
        let event ← r.attempt
        let key ← keys[s.samples.length]?
        if routeOk && s.active.isNone && admitted (s.attempts < 32 ∧ now - s.activity ≤ p.limit ∧
            event.key = key ∧ event.index = s.attempts + 1 ∧ event.resume = s.stage)
        then some {s with
          active := some now
          attempts := event.index
          started := if s.stage == "ingress" then now else s.started}
        else none
      | "request" => do
        let event ← r.request
        let (_, lastAck) ← s.samples.getLast?
        if s.request.isNone && requestMatches p event &&
            admitted (now - lastAck ≤ p.limit ∧ now ≤ p.requestBy)
        then some {s with request := some (now, event.id)}
        else none
      | "reversal" => do
        let event ← r.reversal
        let (_, id) ← s.request
        let roles ← s.roles
        if s.reversal.isNone && admitted (event.id = id ∧ event.status = 200 ∧
            event.terminal = "Succeeded" ∧ event.route = p.route ∧ event.roles = roles.reverse)
        then some {s with reversal := some now}
        else none
      | "ack" | "transient" => do
        let began ← s.active
        let key ← keys[s.samples.length]?
        if now - began > p.limit then none else
          let crosses := s.request.isSome && (s.reversal.all fun reversed => admitted (began < reversed))
          let s := {s with active := none, activity := now, crossed := s.crossed || crosses}
          if r.kind == "transient" then do
            let event ← r.transient
            let next ← transientSuccessor s.stage key event
            some {s with stage := next, transients := s.transients + 1}
          else do
            let ack ← r.ack
            if canonicalUuid ack.delivery && admitted (ack.key = key ∧ ack.auth = "partner" ∧ ack.status = 204 ∧
                ack.dispatch = [ack.expectedDispatch] ∧ ack.partner = [ack.expectedPartner] ∧
                s.deliveries.contains ack.delivery = false ∧ s.sequences.contains ack.sequence = false)
            then
              let i := s.inventory
              some {s with
                stage := "ingress"
                samples := s.samples ++ [(s.started, now)]
                deliveries := ack.delivery :: s.deliveries
                sequences := ack.sequence :: s.sequences
                inventory := {i with
                  sql := i.sql ++ [ack.sql]
                  blobs := i.blobs ++ [ack.blob]
                  bus := i.bus ++ [ack.bus]
                  dispatch := i.dispatch ++ ack.dispatch
                  partner := i.partner ++ ack.partner}}
            else none
      | "final" => do
        let inventory ← r.inventory
        let (request, _) ← s.request
        let reversed ← s.reversal
        let (_, pre) ← (s.samples.filter fun (_, endAt) => admitted (endAt < request)).getLast?
        let (began, ack) ← s.samples.find? fun (began, _) => admitted (reversed < began)
        let bracket ← ackBracket request reversed pre began ack
        if routeOk && s.active.isNone && s.crossed && inventory.matches s.inventory &&
            admitted (s.stage = "ingress" ∧ now - s.activity ≤ p.limit)
        then some {s with
          result := some ⟨bracket, sampleGap (s.samples.map Prod.snd), s.samples.length, s.attempts, s.transients⟩}
        else none
      | _ => none

def watch (i : WatchInput) : Option Samples := do
  if !validWindow i.plan || i.records.length > 68 then none else
    let s ← i.records.foldlM (stepWatch i.plan i.keys) {previous := i.plan.pin, activity := i.plan.start}
    s.result

structure ArmObservation where
  version : Int
  status : String
  observedAt : Int
  pin : String
  run : String
  deployment : String
  route : String
  roles : Roles
  deriving FromJson

structure ArmOperation where
  version : Int
  pin : String
  deployment : String
  before : ArmObservation
  after : ArmObservation
  post : Request
  sent : Int
  accepted : Int
  pollAt : Int
  postOperation : String
  pollOperation : String
  pollMethod : String
  pollApi : String
  pollId : String
  pollStatus : Int
  pollTerminal : String
  deriving FromJson

structure ArmJoin where
  plan : WatchPlan
  expectedOperation : String
  expectedId : String
  roles : Roles
  ready : Int
  request : Int
  reversal : Int
  observed : ArmOperation
  deriving FromJson

def ArmTimeline (i : ArmJoin) : Prop :=
  let o := i.observed
  i.plan.start ≤ o.before.observedAt ∧ o.before.observedAt ≤ i.ready ∧ i.ready ≤ o.sent ∧ o.sent = i.request ∧
  i.request ≤ o.accepted ∧ o.accepted ≤ i.plan.requestBy ∧ o.accepted ≤ o.pollAt ∧
  o.pollAt ≤ o.after.observedAt ∧ o.after.observedAt ≤ i.reversal ∧ i.reversal ≤ i.plan.finish ∧
  i.ready - o.before.observedAt ≤ i.plan.limit ∧ i.reversal - o.after.observedAt ≤ 5 * second

instance (i : ArmJoin) : Decidable (ArmTimeline i) := by unfold ArmTimeline; infer_instance

private def armObserved (p : WatchPlan) (deployment : String) (o : ArmObservation) : Bool :=
  admitted (o.version = 1 ∧ o.status = "arm-observed" ∧ o.pin = p.pin ∧
    o.run = p.run ∧ o.deployment = deployment ∧ o.route = p.route)

private def deploymentLabel (s : String) : Bool :=
  let chars := s.toList
  let suffix := chars.drop 9
  chars.length == 23 && chars.take 9 == "p3-ediha-".toList &&
    (suffix.take 8).all (between '0' '9') &&
    suffix[8]? == some 't' && ((suffix.drop 9).take 4).all (between '0' '9') &&
    suffix[13]? == some 'z'

def armCorrelated (i : ArmJoin) : Bool :=
  let o := i.observed
  admitted (o.version = 1 ∧ o.pin = i.plan.pin ∧
    o.before.roles = i.roles ∧ o.after.roles = i.roles.reverse ∧
    o.post.id = i.expectedId ∧ o.postOperation = i.expectedOperation ∧
    o.pollOperation = i.expectedOperation ∧ o.pollMethod = "GET" ∧ o.pollApi = haApi ∧
    o.pollId = i.expectedId ∧ o.pollStatus = 200 ∧ o.pollTerminal = "Succeeded" ∧ ArmTimeline i) &&
  requestMatches i.plan o.post && armObserved i.plan o.deployment o.before &&
  armObserved i.plan o.deployment o.after && deploymentLabel o.deployment

theorem paired_arm_observations_bind_roles_request_and_timeline (i : ArmJoin) :
    armCorrelated i = true →
      i.observed.before.roles = i.roles ∧ i.observed.after.roles = i.roles.reverse ∧
      i.observed.post.id = i.expectedId ∧ i.observed.postOperation = i.expectedOperation ∧
      i.observed.pollOperation = i.expectedOperation ∧ i.observed.pollId = i.expectedId ∧ ArmTimeline i := by
  intro h
  unfold armCorrelated at h
  have joins := (admitted_iff _).mp (andTrue (andTrue (andTrue (andTrue h).1).1).1).1
  exact ⟨joins.2.2.1, joins.2.2.2.1, joins.2.2.2.2.1, joins.2.2.2.2.2.1,
    joins.2.2.2.2.2.2.1, joins.2.2.2.2.2.2.2.2.2.1, joins.2.2.2.2.2.2.2.2.2.2.2.2⟩

structure InventoryObservation where
  kind : String
  observedAt : Int
  epoch : String
  fencedFrom : Int
  inventory : Inventory
  deriving FromJson

structure InventoryJoin where
  readyAt : Int
  finalAt : Int
  lastAck : Int
  expected : Inventory
  before : InventoryObservation
  after : InventoryObservation
  deriving FromJson

def inventoryCorrelated (i : InventoryJoin) : Bool :=
  admitted (i.before.kind = "ready" ∧ i.after.kind = "final" ∧ i.before.observedAt = i.readyAt ∧
    i.after.observedAt = i.finalAt ∧ i.before.epoch ≠ i.after.epoch ∧ i.lastAck ≤ i.after.fencedFrom) &&
  i.before.inventory.matches {} && i.after.inventory.matches i.expected

theorem paired_inventory_requires_distinct_fences (i : InventoryJoin) :
    inventoryCorrelated i = true → i.before.epoch ≠ i.after.epoch ∧ i.lastAck ≤ i.after.fencedFrom := by
  intro h
  unfold inventoryCorrelated at h
  exact ((admitted_iff _).mp (andTrue (andTrue h).1).1).2.2.2.2

structure BlobEntry where
  name : String
  tag : String
  size : Int
  kind : String
  deriving DecidableEq, FromJson

structure BlobList where
  observedAt : Int
  complete : Bool
  items : List BlobEntry
  deriving FromJson

structure BlobRead where
  observedAt : Int
  name : String
  ifMatch : String
  tag : String
  status : Int
  body : String
  deriving FromJson

structure BlobExpected where
  name : String
  size : Int
  body : String
  deriving FromJson

structure BlobPair where
  opened : Int
  captured : Int
  before : BlobList
  after : BlobList
  reads : List BlobRead
  expected : List BlobExpected
  deriving FromJson

private def validTag (tag : String) : Bool :=
  match tag.toList with
  | '"' :: '0' :: 'x' :: tail =>
    match tail.reverse with
    | '"' :: digits => !digits.isEmpty && digits.length ≤ 32 &&
        digits.all (fun c => hexLower c || between 'A' 'F' c)
    | _ => false
  | _ => false

def BlobLease (i : BlobPair) (r : BlobRead) (entry : BlobEntry) : Prop :=
  r.name = entry.name ∧ r.ifMatch = entry.tag ∧ r.tag = entry.tag ∧ r.status = 206 ∧
  i.before.observedAt ≤ r.observedAt ∧ r.observedAt ≤ i.after.observedAt

instance (i : BlobPair) (r : BlobRead) (entry : BlobEntry) : Decidable (BlobLease i r entry) := by
  unfold BlobLease
  infer_instance

private def blobListing (i : BlobPair) (l : BlobList) : Bool :=
  let names := l.items.map BlobEntry.name
  l.complete && l.items.length ≤ 32 && unique names && sameIds names (i.expected.map BlobExpected.name) &&
  l.items.all (fun row => validDigest row.name && validTag row.tag && row.kind == "BlockBlob" &&
    i.expected.any (fun e => admitted (e.name = row.name ∧ e.size = row.size)))

def blobPaired (i : BlobPair) : Bool :=
  blobListing i i.before && blobListing i i.after &&
  admitted (i.opened ≤ i.before.observedAt ∧ i.before.observedAt ≤ i.after.observedAt ∧
    i.after.observedAt ≤ i.captured) &&
  i.before.items.all (fun row => i.after.items.any (fun after => admitted (row = after))) &&
  i.reads.length ≤ 32 && unique (i.reads.map BlobRead.name) &&
  sameIds (i.reads.map BlobRead.name) (i.expected.map BlobExpected.name) &&
  i.reads.all (fun r => (i.before.items.any (fun row => admitted (BlobLease i r row))) &&
    i.expected.any (fun e => admitted (e.name = r.name ∧ e.body = r.body)))

private theorem anyMember {xs : List α} {p : α → Bool} (h : xs.any p = true) :
    ∃ x ∈ xs, p x = true := by
  induction xs with
  | nil => cases h
  | cons head tail ih =>
    cases he : p head with
    | true => exact ⟨head, .head _, he⟩
    | false =>
      let ⟨x, mem, good⟩ := ih (by change (p head || tail.any p) = true at h; rw [he] at h; exact h)
      exact ⟨x, .tail _ mem, good⟩

theorem paired_blob_reads_require_stable_etag_and_window (i : BlobPair) (r : BlobRead) :
    blobPaired i = true → r ∈ i.reads →
      ∃ entry ∈ i.before.items, entry ∈ i.after.items ∧ BlobLease i r entry := by
  intro h mem
  have read := andTrue (allMembers (andTrue h).2 mem)
  let ⟨entry, listed, lease⟩ := anyMember read.1
  have same := (andTrue (andTrue (andTrue (andTrue (andTrue h).1).1).1).1).2
  let ⟨after, inAfter, equal⟩ := anyMember (allMembers same listed)
  exact ⟨entry, listed, ((admitted_iff _).mp equal).symm ▸ inAfter, (admitted_iff _).mp lease⟩

structure QueueObservation where
  observedAt : Int
  metrics : List (Option Int)
  activePeek : Nat
  deadLetterPeek : Nat
  deriving FromJson

structure QueuePair where
  opened : Int
  captured : Int
  before : QueueObservation
  after : QueueObservation
  deriving FromJson

def queueEmpty (o : QueueObservation) : Prop :=
  o.metrics = List.replicate 5 (some 0) ∧ o.activePeek = 0 ∧ o.deadLetterPeek = 0

instance (o : QueueObservation) : Decidable (queueEmpty o) := by unfold queueEmpty; infer_instance

def queuePaired (i : QueuePair) : Bool :=
  admitted (queueEmpty i.before ∧ queueEmpty i.after ∧ i.opened ≤ i.before.observedAt ∧
    i.before.observedAt ≤ i.after.observedAt ∧ i.after.observedAt ≤ i.captured)

theorem paired_queue_requires_two_empty_observations (i : QueuePair) :
    queuePaired i = true ↔ queueEmpty i.before ∧ queueEmpty i.after ∧ i.opened ≤ i.before.observedAt ∧
      i.before.observedAt ≤ i.after.observedAt ∧ i.after.observedAt ≤ i.captured :=
  admitted_iff _

structure Query where
  mode : String
  input : Json
  deriving FromJson

private def response [FromJson α] [ToJson β] (f : α → β) (input : Json) : Except String Json :=
  (fromJson? input).map fun i => toJson (f i)

def oracle (q : Query) : Except String Json :=
  match q.mode with
  | "recovery" => response recoveryVerdict q.input
  | "derive" => response derivePrefix q.input
  | "cutover" => response cutover q.input
  | "final" => response approvedRecovery q.input
  | "watch" => response watch q.input
  | "arm" => response armCorrelated q.input
  | "inventory" => response inventoryCorrelated q.input
  | "blob" => response blobPaired q.input
  | "queue" => response queuePaired q.input
  | "suppression" => .ok (toJson (suppressionFromReadback q.input))
  | other => .error s!"unsupported recovery oracle mode: {other}"

end LocalRecovery

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    match Lean.Json.parse line >>= Lean.fromJson? >>= LocalRecovery.oracle with
    | .ok result => stdout.putStrLn result.compress
    | .error reason => throw (IO.userError reason)
