import Std

namespace LocalGovernance

-- One entity in one graph partition. Events are supplied by the committed ledger.
structure Projection where
  sequence : Nat
  version : Nat
  document : Nat

inductive Ingest where
  | applied | ignored | parked | stale
  deriving DecidableEq

def classify (head event : Projection) : Ingest :=
  if event.sequence = head.sequence + 1 ∧ event.version = head.version + 1 then .applied
  else if event.version = 0 then .stale
  else if event.sequence ≤ head.sequence then .ignored
  else if event.sequence > head.sequence + 1 then .parked
  else if event.version ≤ head.version then .stale
  else .parked

def project (head event : Projection) : Projection :=
  if classify head event = .applied then event else head

theorem projection_applies_iff (head event : Projection) :
    classify head event = .applied ↔
      event.sequence = head.sequence + 1 ∧ event.version = head.version + 1 := by
  unfold classify
  by_cases next : event.sequence = head.sequence + 1 ∧ event.version = head.version + 1
  · rw [if_pos next]
    exact ⟨fun _ => next, fun _ => rfl⟩
  · rw [if_neg next]
    refine ⟨?_, fun valid => False.elim (next valid)⟩
    repeat first | split | intro impossible; cases impossible

theorem projection_retains_or_installs_provenance (head event : Projection) :
    (classify head event = .applied → project head event = event) ∧
    (classify head event ≠ .applied → project head event = head) := by
  exact ⟨fun applied => if_pos applied, fun notApplied => if_neg notApplied⟩

def mayRead (own tombstoned granted revoked : Bool) : Bool :=
  !tombstoned && (own || (granted && !revoked))

theorem revoked_foreign_denied (tombstoned granted : Bool) :
    mayRead false tombstoned granted true = false := by
  cases tombstoned <;> cases granted <;> rfl

theorem tombstoned_denied (own granted revoked : Bool) :
    mayRead own true granted revoked = false := rfl

def approve (current expected : Nat) (reviewer validated pending : Bool) : Option Nat :=
  if reviewer = true ∧ validated = true ∧ pending = true ∧ expected = current then some (current + 1)
  else none

theorem approval_changes_version_iff (current expected version : Nat)
    (reviewer validated pending : Bool) :
    approve current expected reviewer validated pending = some version ↔
      (reviewer = true ∧ validated = true ∧ pending = true ∧ expected = current) ∧
        version = current + 1 := by
  unfold approve
  by_cases allowed : reviewer = true ∧ validated = true ∧ pending = true ∧ expected = current
  · rw [if_pos allowed]
    exact ⟨fun h => ⟨allowed, (Option.some.inj h).symm⟩, fun h => congrArg some h.2.symm⟩
  · rw [if_neg allowed]
    exact ⟨(fun impossible => by cases impossible), fun h => False.elim (allowed h.1)⟩

inductive Tool where
  | graph | runbooks | propose | mutate | route | send

def toolAllowed : Tool → Bool
  | .graph | .runbooks | .propose => true
  | .mutate | .route | .send => false

theorem copilot_writes_denied :
    toolAllowed .mutate = false ∧ toolAllowed .route = false ∧ toolAllowed .send = false := by
  decide

def advisory (owner enabled openCircuit enoughBudget : Bool) : String :=
  if !owner then "denied"
  else if !enabled then "disabled"
  else if openCircuit || !enoughBudget then "unavailable"
  else "candidate"

theorem unavailable_advisory_skips (openCircuit enoughBudget : Bool)
    (unavailable : openCircuit = true ∨ enoughBudget = false) :
    advisory true true openCircuit enoughBudget = "unavailable" := by
  rcases unavailable with h | h
  · subst openCircuit
    rfl
  · subst enoughBudget
    cases openCircuit <;> rfl

private def parseBool : String → Option Bool
  | "0" => some false
  | "1" => some true
  | _ => none

private def parseTool : String → Option Tool
  | "graph" => some .graph
  | "runbooks" => some .runbooks
  | "propose" => some .propose
  | "mutate" => some .mutate
  | "route" => some .route
  | "send" => some .send
  | _ => none

private def ingestLabel : Ingest → String
  | .applied => "applied"
  | .ignored => "ignored"
  | .parked => "parked"
  | .stale => "stale"

private def snapshot (head : Projection) (gaps : Nat) : String :=
  s!"{head.sequence},{head.document},{gaps}"

def evaluate (input : String) : Option String := do
  let head : Projection := ⟨1, 1, 1⟩
  match input.splitOn ":" with
  | ["event", seq, ver] =>
    let sequence ← seq.toNat?
    let event : Projection := ⟨sequence, ← ver.toNat?, sequence⟩
    let action := classify head event
    return s!"{ingestLabel action},{snapshot (project head event) (if action = .parked then 1 else 0)}"
  | ["drain", ver] =>
    let pending : Projection := ⟨3, ← ver.toNat?, 3⟩
    let intermediate := project head ⟨2, 2, 2⟩
    let action := classify intermediate pending
    return s!"{snapshot (project intermediate pending) (if action = .parked then 1 else 0)}"
  | ["read", own, tombstoned, granted, revoked] =>
    return toString (mayRead (← parseBool own) (← parseBool tombstoned)
      (← parseBool granted) (← parseBool revoked))
  | ["approve", current, expected, reviewer, validated, pending] =>
    let currentVersion ← current.toNat?
    match approve currentVersion (← expected.toNat?) (← parseBool reviewer)
      (← parseBool validated) (← parseBool pending) with
    | some version => return s!"approved,{version}"
    | none => return s!"denied,{currentVersion}"
  | ["advisory", owner, enabled, openCircuit, enoughBudget] =>
    return advisory (← parseBool owner) (← parseBool enabled)
      (← parseBool openCircuit) (← parseBool enoughBudget)
  | ["tool", tool] => return toString (toolAllowed (← parseTool tool))
  | _ => none

end LocalGovernance

def main (args : List String) : IO UInt32 := do
  let some outputs := args.mapM LocalGovernance.evaluate
    | IO.eprintln "invalid governance vector"; return 2
  for output in outputs do
    IO.println output
  return 0
