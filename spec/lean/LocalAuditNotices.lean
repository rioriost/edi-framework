import Lean

namespace LocalAuditNotices

open Lean

/- P3 local notice decisions over decoded fields and UTC microsecond offsets. SQLite/filesystem
   behavior, publisher and broker transport, wire parsing, clocks, generated UUID freshness,
   digest computation and signature authenticity are not proved. Receipt digests and the
   independent signature verifier's decision are inputs to the model. -/

def anomalyReason := "reconciliation_anomaly"
def backlogReason := "backlog_age_exceeded"
def collectorReason := "collector_unavailable"

def AuditReason (reason : String) : Prop := reason = anomalyReason ∨ reason = backlogReason
instance (r : String) : Decidable (AuditReason r) := by unfold AuditReason; infer_instance

structure Counters where
  source : Int
  unassigned : Int
  pending : Int
  verified : Int
  inconsistent : Int
  orphaned : Int
  inconsistentBatches : Int
  deriving FromJson

def CountsBounded (c : Counters) : Prop :=
  [c.source, c.unassigned, c.pending, c.verified, c.inconsistent, c.orphaned, c.inconsistentBatches].all
    (fun n => decide (0 ≤ n ∧ n ≤ 9223372036854775807)) = true
instance (c : Counters) : Decidable (CountsBounded c) := by unfold CountsBounded; infer_instance

def HasAnomaly (c : Counters) : Prop := c.inconsistent ≠ 0 ∨ c.orphaned ≠ 0 ∨ c.inconsistentBatches ≠ 0
instance (c : Counters) : Decidable (HasAnomaly c) := by unfold HasAnomaly; infer_instance

structure Observation where
  version : Int
  counts : Counters
  observedAt : Int
  asOf : Int
  oldest : Option Int
  backlogLimit : Nat
  deriving FromJson

def matchingTotal (x : Observation) : Prop :=
  x.counts.source = x.counts.unassigned + x.counts.pending + x.counts.verified + x.counts.inconsistent
instance (x : Observation) : Decidable (matchingTotal x) := by unfold matchingTotal; infer_instance

def matchingBacklog (x : Observation) : Prop :=
  x.oldest.isSome = decide (x.counts.verified < x.counts.source)
instance (x : Observation) : Decidable (matchingBacklog x) := by unfold matchingBacklog; infer_instance

def BacklogOrder (x : Observation) : Prop :=
  match x.oldest with
  | none => True
  | some t => t ≤ x.observedAt
instance (x : Observation) : Decidable (BacklogOrder x) := by unfold BacklogOrder; split <;> infer_instance

def BacklogOverdue (x : Observation) : Prop :=
  ∃ oldest, x.oldest = some oldest ∧ oldest + x.backlogLimit < x.asOf

private def overdue (x : Observation) : Bool :=
  x.oldest.any (fun t => decide (t + x.backlogLimit < x.asOf))

private theorem overdue_iff (x : Observation) : overdue x = true ↔ BacklogOverdue x := by
  cases h : x.oldest with
  | none =>
    rw [overdue, BacklogOverdue, h]
    exact ⟨(fun impossible => by cases impossible), fun ⟨_, impossible, _⟩ => by cases impossible⟩
  | some t =>
    rw [overdue, BacklogOverdue, h]
    exact ⟨fun hit => ⟨t, rfl, of_decide_eq_true hit⟩,
      fun ⟨oldest, eq, bound⟩ => decide_eq_true (Option.some.inj eq ▸ bound)⟩

def ObservationAdmitted (x : Observation) : Prop :=
  x.version = 1 ∧ CountsBounded x.counts ∧ matchingTotal x ∧ matchingBacklog x ∧
    x.observedAt ≤ x.asOf ∧ x.asOf ≤ x.observedAt + 300000000 ∧ BacklogOrder x

private def optionGuard (p : Prop) [Decidable p] (reason : String) (tail : Unit → Option String) :
    Option String := if p then tail () else some reason

def observationError (x : Observation) : Option String :=
  optionGuard (x.version = 1) "invalid_schema_version" fun _ =>
  optionGuard (CountsBounded x.counts) "invalid_counts" fun _ =>
  optionGuard (matchingTotal x) "mismatched_totals" fun _ =>
  optionGuard (matchingBacklog x) "invalid_backlog_time" fun _ =>
  optionGuard (x.observedAt ≤ x.asOf) "future_observation" fun _ =>
  optionGuard (x.asOf ≤ x.observedAt + 300000000) "stale_observation" fun _ =>
  optionGuard (BacklogOrder x) "future_backlog_time" fun _ =>
  none

private theorem option_guard (p : Prop) [Decidable p] (reason : String) (tail : Unit → Option String) :
    optionGuard p reason tail = none ↔ p ∧ tail () = none := by
  by_cases hp : p
  · rw [optionGuard, if_pos hp]
    exact ⟨fun h => ⟨hp, h⟩, And.right⟩
  · rw [optionGuard, if_neg hp]
    exact ⟨(fun h => by cases h), fun h => False.elim (hp h.1)⟩

private theorem iffAnd {p q r s : Prop} (hp : p ↔ r) (hq : q ↔ s) : p ∧ q ↔ r ∧ s :=
  ⟨fun h => ⟨hp.mp h.1, hq.mp h.2⟩, fun h => ⟨hp.mpr h.1, hq.mpr h.2⟩⟩

theorem reconciliation_observation_admitted_iff (x : Observation) :
    observationError x = none ↔ ObservationAdmitted x := by
  refine (option_guard _ _ _).trans (iffAnd Iff.rfl ?_)
  refine (option_guard _ _ _).trans (iffAnd Iff.rfl ?_)
  refine (option_guard _ _ _).trans (iffAnd Iff.rfl ?_)
  refine (option_guard _ _ _).trans (iffAnd Iff.rfl ?_)
  refine (option_guard _ _ _).trans (iffAnd Iff.rfl ?_)
  refine (option_guard _ _ _).trans (iffAnd Iff.rfl ?_)
  exact (option_guard _ _ _).trans ⟨And.left, fun h => ⟨h, rfl⟩⟩

inductive Evaluation where
  | invalid (reason : String)
  | anomaly
  | overdue
  | healthy
  deriving DecidableEq

def evaluate (x : Observation) : Evaluation :=
  match observationError x with
  | some reason => .invalid reason
  | none => if HasAnomaly x.counts then .anomaly else if overdue x then .overdue else .healthy

theorem reconciliation_anomaly_alert_iff (x : Observation) :
    evaluate x = .anomaly ↔ ObservationAdmitted x ∧ HasAnomaly x.counts := by
  refine Iff.trans ?_ (iffAnd (reconciliation_observation_admitted_iff _) Iff.rfl)
  rw [evaluate]
  cases h : observationError x with
  | some reason => exact ⟨(fun h => by cases h), fun h => by cases h.1⟩
  | none =>
    by_cases ha : HasAnomaly x.counts
    · exact ⟨fun _ => ⟨rfl, ha⟩, fun _ => if_pos ha⟩
    · change (if HasAnomaly x.counts then _ else _) = _ ↔ _
      rw [if_neg ha]
      cases overdue x <;> exact ⟨(fun h => by cases h), fun h => False.elim (ha h.2)⟩

theorem reconciliation_backlog_alert_iff (x : Observation) :
    evaluate x = .overdue ↔ ObservationAdmitted x ∧ ¬ HasAnomaly x.counts ∧ BacklogOverdue x := by
  refine Iff.trans ?_ (iffAnd (reconciliation_observation_admitted_iff _) (iffAnd Iff.rfl (overdue_iff _)))
  rw [evaluate]
  cases h : observationError x with
  | some reason => exact ⟨(fun h => by cases h), fun h => by cases h.1⟩
  | none =>
    change (if HasAnomaly x.counts then _ else _) = _ ↔ _
    by_cases ha : HasAnomaly x.counts
    · rw [if_pos ha]
      exact ⟨(fun h => by cases h), fun h => False.elim (h.2.1 ha)⟩
    · rw [if_neg ha]
      cases overdue x
      · exact ⟨(fun h => by cases h), fun h => by cases h.2.2⟩
      · exact ⟨fun _ => ⟨rfl, ha, rfl⟩, fun _ => rfl⟩

theorem reconciliation_healthy_iff (x : Observation) :
    evaluate x = .healthy ↔ ObservationAdmitted x ∧ ¬ HasAnomaly x.counts ∧ ¬ BacklogOverdue x := by
  have notOverdue : (¬ overdue x = true) ↔ ¬ BacklogOverdue x :=
    ⟨fun no yes => no ((overdue_iff x).mpr yes), fun no yes => no ((overdue_iff x).mp yes)⟩
  refine Iff.trans ?_ (iffAnd (reconciliation_observation_admitted_iff _) (iffAnd Iff.rfl notOverdue))
  rw [evaluate]
  cases h : observationError x with
  | some reason => exact ⟨(fun h => by cases h), fun h => by cases h.1⟩
  | none =>
    change (if HasAnomaly x.counts then _ else _) = _ ↔ _
    by_cases ha : HasAnomaly x.counts
    · rw [if_pos ha]
      exact ⟨(fun h => by cases h), fun h => False.elim (h.2.1 ha)⟩
    · rw [if_neg ha]
      cases overdue x
      · exact ⟨fun _ => ⟨rfl, ha, fun h => by cases h⟩, fun _ => rfl⟩
      · exact ⟨(fun h => by cases h), fun h => False.elim (h.2.2 rfl)⟩

structure Notice where
  id : String
  reason : String
  opened : Int
  closed : Option Int
  deriving FromJson, ToJson

structure StageState where
  lastSample : Option Int
  notices : List Notice
  deriving FromJson, ToJson

structure Sample where
  status : String
  reason : String
  started : Int
  freshId : String
  deriving FromJson

def closeNotices (rows : List Notice) (s : Sample) : List Notice :=
  rows.map fun n =>
    if n.closed = none ∧ s.status ≠ "invalid" ∧
        (n.reason = collectorReason ∨ (s.status = "healthy" ∧ AuditReason n.reason)) then
      { n with closed := some s.started }
    else n

private def SampleOrdered (state : StageState) (s : Sample) : Prop :=
  match state.lastSample with
  | none => True
  | some t => t < s.started

private instance (state : StageState) (s : Sample) : Decidable (SampleOrdered state s) := by
  unfold SampleOrdered; split <;> infer_instance

def stage (state : StageState) (s : Sample) : Except String StageState :=
  if s.status = "healthy" ∨ s.status = "invalid" ∨ (s.status = "alert" ∧ AuditReason s.reason) then
    if SampleOrdered state s then
      let rows := closeNotices state.notices s
      if s.status = "healthy" then .ok ⟨some s.started, rows⟩
      else
        let reason := if s.status = "invalid" then collectorReason else s.reason
        if rows.any (fun n => decide (n.reason = reason ∧ n.closed = none)) then
          .ok ⟨some s.started, rows⟩
        else if rows.any (fun n => n.id == s.freshId) then .error "notice_state_unavailable"
        else .ok ⟨some s.started, rows ++ [⟨s.freshId, reason, s.started, none⟩]⟩
    else .error "notice_sample_out_of_order"
  else .error "invalid_notice_status"

private theorem mem_map_fixed {α : Type} (f : α → α) {n : α} {rows : List α}
    (mem : n ∈ rows) (fixed : f n = n) : n ∈ rows.map f := by
  induction mem with
  | head as =>
    change n ∈ f n :: as.map f
    rw [fixed]
    exact .head _
  | tail _ _ ih => exact .tail _ ih

private theorem any_of_mem {α : Type} {f : α → Bool} {n : α} {rows : List α}
    (mem : n ∈ rows) (hit : f n = true) : rows.any f = true := by
  induction mem with
  | head as =>
    change (f n || as.any f) = true
    rw [hit]
    rfl
  | tail a _ ih =>
    change (f a || _) = true
    cases f a
    · exact ih
    · rfl

theorem stage_repeated_alert_preserves_identity (state : StageState) (s : Sample) (n : Notice)
    (alert : s.status = "alert") (admitted : AuditReason s.reason)
    (later : ∀ t, state.lastSample = some t → t < s.started)
    (existing : n ∈ state.notices) (sameReason : n.reason = s.reason) (stillOpen : n.closed = none) :
    stage state s = .ok ⟨some s.started, closeNotices state.notices s⟩ ∧
      n ∈ closeNotices state.notices s := by
  have notHealthy : s.status ≠ "healthy" := fun h => (by decide : "alert" ≠ "healthy") (alert.symm.trans h)
  have notInvalid : s.status ≠ "invalid" := fun h => (by decide : "alert" ≠ "invalid") (alert.symm.trans h)
  have notCollector : n.reason ≠ collectorReason := by
    rw [sameReason]
    rcases admitted with h | h <;> rw [h] <;> decide
  have noClosing : ¬ (n.closed = none ∧ s.status ≠ "invalid" ∧
      (n.reason = collectorReason ∨ (s.status = "healthy" ∧ AuditReason n.reason))) :=
    fun h => h.2.2.elim notCollector (fun h => notHealthy h.1)
  have mem : n ∈ closeNotices state.notices s := by
    unfold closeNotices
    apply mem_map_fixed _ existing
    exact if_neg noClosing
  have openNotice : (closeNotices state.notices s).any
      (fun row => decide (row.reason = s.reason ∧ row.closed = none)) = true :=
    any_of_mem mem (decide_eq_true ⟨sameReason, stillOpen⟩)
  have ordered : SampleOrdered state s := by
    unfold SampleOrdered
    cases h : state.lastSample with
    | none => exact True.intro
    | some t => exact later t h
  refine ⟨?_, mem⟩
  rw [stage, if_pos (Or.inr (Or.inr ⟨alert, admitted⟩)), if_pos ordered, if_neg notHealthy, if_neg notInvalid,
    if_pos openNotice]

structure Receipt where
  id : String
  reason : String
  receivedAt : Int
  deriving FromJson, ToJson, DecidableEq

structure Inbox where
  scope : Option String
  rows : List Receipt
  deriving FromJson, ToJson

structure Delivery where
  scope : String
  receipt : Receipt
  utc : Bool
  deriving FromJson

private def hex (c : Char) : Bool := ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

private def splitId : List Char → List Char → List (List Char)
  | [], acc => [acc.reverse]
  | c :: cs, acc => if c == '-' then acc.reverse :: splitId cs [] else splitId cs (c :: acc)

def validNoticeId (value : String) : Bool :=
  match splitId value.toList [] with
  | [a, b, '4' :: c, variant :: d, e] =>
    a.length == 8 && b.length == 4 && c.length == 3 && d.length == 3 && e.length == 12 &&
      ['8', '9', 'a', 'b'].contains variant && (a ++ b ++ c ++ d ++ e).all hex
  | _ => false

def deliveryAdmitted (d : Delivery) : Bool :=
  validNoticeId d.receipt.id && decide (AuditReason d.receipt.reason ∨ d.receipt.reason = collectorReason)

def settle (inbox : Inbox) (d : Delivery) : Except String (String × Inbox) :=
  if deliveryAdmitted d then
    if d.utc then
      if inbox.scope = none ∨ inbox.scope = some d.scope then
        match inbox.rows.find? (fun r => r.id == d.receipt.id) with
        | some prior =>
          if prior.reason = d.receipt.reason then .ok ("duplicate", inbox)
          else .error "broker_notice_conflict"
        | none => .ok ("stored", ⟨some d.scope, inbox.rows ++ [d.receipt]⟩)
      else .error "broker_inbox_binding_mismatch"
    else .error "invalid_broker_receipt_time"
  else .error "invalid_broker_notice"

theorem settle_replay_preserves_receipt (inbox : Inbox) (d : Delivery) (prior : Receipt)
    (valid : deliveryAdmitted d = true) (utc : d.utc = true) (scope : inbox.scope = some d.scope)
    (found : inbox.rows.find? (fun r => r.id == d.receipt.id) = some prior)
    (sameReason : prior.reason = d.receipt.reason) :
    settle inbox d = .ok ("duplicate", inbox) := by
  rw [settle, if_pos valid, if_pos utc, if_pos (Or.inr scope), found]
  exact if_pos sameReason

theorem settle_conflicting_content_rejected (inbox : Inbox) (d : Delivery) (prior : Receipt)
    (valid : deliveryAdmitted d = true) (utc : d.utc = true) (scope : inbox.scope = some d.scope)
    (found : inbox.rows.find? (fun r => r.id == d.receipt.id) = some prior)
    (differentReason : prior.reason ≠ d.receipt.reason) :
    settle inbox d = .error "broker_notice_conflict" := by
  rw [settle, if_pos valid, if_pos utc, if_pos (Or.inr scope), found]
  exact if_neg differentReason

theorem settle_fresh_stores_exact_receipt (inbox : Inbox) (d : Delivery)
    (valid : deliveryAdmitted d = true) (utc : d.utc = true)
    (scope : inbox.scope = none ∨ inbox.scope = some d.scope)
    (missing : inbox.rows.find? (fun r => r.id == d.receipt.id) = none) :
    settle inbox d = .ok ("stored", ⟨some d.scope, inbox.rows ++ [d.receipt]⟩) := by
  rw [settle, if_pos valid, if_pos utc, if_pos scope, missing]

structure MonitorBinding where
  stream : String
  monitor : String
  deriving FromJson, DecidableEq

structure MonitorInbox where
  available : Bool
  expected : MonitorBinding
  actual : Option MonitorBinding
  rows : List Receipt
  deriving FromJson

structure QueueReceipt where
  version : Int
  queue : String
  receipt : Receipt
  deriving FromJson, DecidableEq

structure SqlReceipt where
  bytes : Nat
  expectedDigest : String
  actualDigest : String
  expectedQueue : String
  actual : QueueReceipt
  deriving FromJson

private def exceptGuard (p : Prop) [Decidable p] (reason : String) (tail : Unit → Except String Unit) :
    Except String Unit := if p then tail () else .error reason

def checkMonitorReceipt (inbox : MonitorInbox) (expected : Receipt) : Except String Unit :=
  exceptGuard (inbox.available = true) "oncall_ack_inbox_unavailable" fun _ =>
  exceptGuard (inbox.actual = some inbox.expected) "oncall_ack_inbox_scope_mismatch" fun _ =>
  exceptGuard (inbox.rows.filter (fun r => r.id == expected.id) = [expected]) "oncall_ack_receipt_mismatch" fun _ =>
  .ok ()

private def sqlPinned (sql : SqlReceipt) : Prop :=
  0 < sql.bytes ∧ sql.bytes ≤ 4096 ∧ sql.actualDigest = sql.expectedDigest
private instance (sql : SqlReceipt) : Decidable (sqlPinned sql) := by unfold sqlPinned; infer_instance

def checkSqlReceipt (sql : SqlReceipt) (expected : Receipt) : Except String Unit :=
  exceptGuard (sqlPinned sql) "oncall_ack_receipt_digest_mismatch" fun _ =>
  exceptGuard (sql.actual = ⟨1, sql.expectedQueue, expected⟩) "oncall_ack_receipt_mismatch" fun _ =>
  .ok ()

private theorem except_guard (p : Prop) [Decidable p] (reason : String) (tail : Unit → Except String Unit) :
    exceptGuard p reason tail = .ok () ↔ p ∧ tail () = .ok () := by
  by_cases hp : p
  · rw [exceptGuard, if_pos hp]
    exact ⟨fun h => ⟨hp, h⟩, And.right⟩
  · rw [exceptGuard, if_neg hp]
    exact ⟨(fun h => by cases h), fun h => False.elim (hp h.1)⟩

theorem monitor_receipt_binding_iff (inbox : MonitorInbox) (expected : Receipt) :
    checkMonitorReceipt inbox expected = .ok () ↔
      inbox.available = true ∧ inbox.actual = some inbox.expected ∧
        inbox.rows.filter (fun r => r.id == expected.id) = [expected] := by
  refine (except_guard _ _ _).trans (iffAnd Iff.rfl ?_)
  refine (except_guard _ _ _).trans (iffAnd Iff.rfl ?_)
  exact (except_guard _ _ _).trans ⟨And.left, fun h => ⟨h, rfl⟩⟩

theorem sql_receipt_binding_iff (sql : SqlReceipt) (expected : Receipt) :
    checkSqlReceipt sql expected = .ok () ↔
      0 < sql.bytes ∧ sql.bytes ≤ 4096 ∧ sql.actualDigest = sql.expectedDigest ∧
        sql.actual = ⟨1, sql.expectedQueue, expected⟩ := by
  refine (except_guard _ _ _).trans ?_
  have finish := (except_guard (sql.actual = ⟨1, sql.expectedQueue, expected⟩)
    "oncall_ack_receipt_mismatch" (fun _ => .ok ()))
  exact ⟨fun h => ⟨h.1.1, h.1.2.1, h.1.2.2, (finish.mp h.2).1⟩,
    fun h => ⟨⟨h.1, h.2.1, h.2.2.1⟩, finish.mpr ⟨h.2.2.2, rfl⟩⟩⟩

structure AckInput where
  notBefore : Int
  expires : Int
  approvalDigest : String
  notificationId : String
  reason : String
  signer : String
  ackDigest : String
  receipt : Receipt
  acknowledgedAt : Int
  observed : Int
  confirmed : Int
  checked : Int
  signatureAccepted : Bool
  monitor : Option MonitorInbox
  sql : Option SqlReceipt
  deriving FromJson

def checkReceipt (x : AckInput) : Except String Unit :=
  match x.sql, x.monitor with
  | some sql, _ => checkSqlReceipt sql x.receipt
  | none, some inbox => checkMonitorReceipt inbox x.receipt
  | none, none => .error "oncall_ack_inbox_unavailable"

def IndependentSigner (x : AckInput) : Prop :=
  match x.sql, x.monitor with
  | none, some inbox => x.signer ≠ inbox.expected.monitor
  | _, _ => True
instance (x : AckInput) : Decidable (IndependentSigner x) := by unfold IndependentSigner; split <;> infer_instance

def AckIdentity (x : AckInput) : Prop :=
  x.ackDigest = x.approvalDigest ∧ x.receipt.id = x.notificationId ∧ x.receipt.reason = x.reason
instance (x : AckInput) : Decidable (AckIdentity x) := by unfold AckIdentity; infer_instance

def ActiveAt (x : AckInput) (t : Int) : Prop := x.notBefore ≤ t ∧ t < x.expires
instance (x : AckInput) (t : Int) : Decidable (ActiveAt x t) := by unfold ActiveAt; infer_instance

def ReceiptOrder (x : AckInput) : Prop :=
  x.notBefore ≤ x.receipt.receivedAt ∧ x.receipt.receivedAt ≤ x.acknowledgedAt ∧ x.acknowledgedAt ≤ x.observed
instance (x : AckInput) : Decidable (ReceiptOrder x) := by unfold ReceiptOrder; infer_instance

private def earlyAck (x : AckInput) : Except String Unit :=
  exceptGuard (IndependentSigner x) "invalid_oncall_ack_signer" fun _ =>
  exceptGuard (x.notBefore < x.expires) "invalid_oncall_ack_approval" fun _ =>
  exceptGuard (ActiveAt x x.observed) "oncall_ack_out_of_window" fun _ =>
  exceptGuard (AckIdentity x) "invalid_oncall_ack" fun _ =>
  exceptGuard (ReceiptOrder x) "invalid_oncall_ack_time" fun _ =>
  .ok ()

private def lateAck (x : AckInput) : Except String Unit :=
  exceptGuard (ActiveAt x x.confirmed) "oncall_ack_out_of_window" fun _ =>
  exceptGuard (x.observed ≤ x.confirmed) "oncall_ack_clock_regressed" fun _ =>
  exceptGuard (x.signatureAccepted = true) "invalid_oncall_ack_signature" fun _ =>
  exceptGuard (ActiveAt x x.checked) "oncall_ack_out_of_window" fun _ =>
  exceptGuard (x.confirmed ≤ x.checked) "oncall_ack_clock_regressed" fun _ =>
  .ok ()

def verifyAck (x : AckInput) : Except String Unit := do
  earlyAck x
  checkReceipt x
  lateAck x

private theorem except_unit_bind (a b : Except String Unit) :
    (a >>= fun _ => b) = .ok () ↔ a = .ok () ∧ b = .ok () := by
  cases a with
  | error e => exact ⟨(fun h => by cases h), fun h => by cases h.1⟩
  | ok u => cases u; exact ⟨fun h => ⟨rfl, h⟩, And.right⟩

def AckTimeline (x : AckInput) : Prop :=
  x.notBefore < x.expires ∧ ActiveAt x x.observed ∧ ReceiptOrder x ∧
    ActiveAt x x.confirmed ∧ x.observed ≤ x.confirmed ∧ ActiveAt x x.checked ∧ x.confirmed ≤ x.checked

theorem verified_ack_requires_exact_receipt (x : AckInput) :
    verifyAck x = .ok () ↔
      IndependentSigner x ∧ AckIdentity x ∧ checkReceipt x = .ok () ∧ x.signatureAccepted = true ∧ AckTimeline x := by
  have early : earlyAck x = .ok () ↔ IndependentSigner x ∧ x.notBefore < x.expires ∧
      ActiveAt x x.observed ∧ AckIdentity x ∧ ReceiptOrder x := by
    refine (except_guard _ _ _).trans (iffAnd Iff.rfl ?_)
    refine (except_guard _ _ _).trans (iffAnd Iff.rfl ?_)
    refine (except_guard _ _ _).trans (iffAnd Iff.rfl ?_)
    refine (except_guard _ _ _).trans (iffAnd Iff.rfl ?_)
    exact (except_guard _ _ _).trans ⟨And.left, fun h => ⟨h, rfl⟩⟩
  have late : lateAck x = .ok () ↔ ActiveAt x x.confirmed ∧ x.observed ≤ x.confirmed ∧
      x.signatureAccepted = true ∧ ActiveAt x x.checked ∧ x.confirmed ≤ x.checked := by
    refine (except_guard _ _ _).trans (iffAnd Iff.rfl ?_)
    refine (except_guard _ _ _).trans (iffAnd Iff.rfl ?_)
    refine (except_guard _ _ _).trans (iffAnd Iff.rfl ?_)
    refine (except_guard _ _ _).trans (iffAnd Iff.rfl ?_)
    exact (except_guard _ _ _).trans ⟨And.left, fun h => ⟨h, rfl⟩⟩
  refine (except_unit_bind _ _).trans (iffAnd early (except_unit_bind _ _)) |>.trans
    ((iffAnd Iff.rfl (iffAnd Iff.rfl late)).trans ?_)
  constructor
  · rintro ⟨⟨signer, start, observed, identity, order⟩, receipt, confirmed, first, signature, checked, last⟩
    exact ⟨signer, identity, receipt, signature, start, observed, order, confirmed, first, checked, last⟩
  · rintro ⟨signer, identity, receipt, signature, start, observed, order, confirmed, first, checked, last⟩
    exact ⟨⟨signer, start, observed, identity, order⟩, receipt, confirmed, first, signature, checked, last⟩

private def evaluatedOutput (result : Evaluation) : Json :=
  let fields := match result with
    | .invalid reason => ("invalid", reason)
    | .anomaly => ("alert", anomalyReason)
    | .overdue => ("alert", backlogReason)
    | .healthy => ("healthy", "within_limits")
  Json.mkObj [("status", toJson fields.1), ("reason", toJson fields.2)]

structure StageQuery where
  state : StageState
  sample : Sample
  deriving FromJson

structure SettleQuery where
  state : Inbox
  delivery : Delivery
  deriving FromJson

private def respond (input : Json) : Except String Json := do
  let mode : String ← input.getObjValAs? String "mode"
  let payload ← input.getObjVal? "input"
  match mode with
  | "evaluate" => return evaluatedOutput (evaluate (← fromJson? payload))
  | "stage" =>
    let q : StageQuery ← fromJson? payload
    let (status, state) := match stage q.state q.sample with
      | .ok state => ("recorded", state)
      | .error reason => (reason, q.state)
    return Json.mkObj [("status", toJson status), ("state", toJson state)]
  | "settle" =>
    let q : SettleQuery ← fromJson? payload
    let (status, state, complete) := match settle q.state q.delivery with
      | .ok (status, state) => (status, state, true)
      | .error reason => (reason, q.state, false)
    return Json.mkObj [("status", toJson status), ("state", toJson state), ("complete", toJson complete)]
  | "ack" =>
    let x : AckInput ← fromJson? payload
    let status := match verifyAck x with
      | .ok () => "verified"
      | .error reason => reason
    return toJson status
  | _ => throw "unknown audit notice vector"

def run : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    match Json.parse line >>= respond with
    | .ok answer => stdout.putStrLn answer.compress
    | .error error => throw (IO.userError error)

end LocalAuditNotices

def main : IO Unit := LocalAuditNotices.run
