import Std

namespace LocalCapacity

def maxCount : Nat := 2^64 - 1

def offerCount (seconds lowest total : Nat) : Option Nat :=
  if 3600 ≤ seconds ∧ 2000 ≤ lowest ∧ total ≤ maxCount then some total else none

theorem offered_cohort_iff (seconds lowest total : Nat) :
    offerCount seconds lowest total = some total ↔
      3600 ≤ seconds ∧ 2000 ≤ lowest ∧ total ≤ maxCount := by
  unfold offerCount
  split
  · exact ⟨fun _ => by assumption, fun _ => rfl⟩
  · rename_i unmet
    exact ⟨(fun invalid => by cases invalid), fun valid => False.elim (unmet valid)⟩

def cellWithinBalance (total cells count : Nat) : Bool :=
  let scaled := count * cells
  decide (((scaled - total) + (total - scaled)) * 100 ≤ total * 15)

def cellsBalance (total : Nat) (namesValid : Bool) (counts : List Nat) : Bool :=
  decide (2 ≤ counts.length ∧ namesValid = true ∧ counts.sum = total) &&
    counts.all (cellWithinBalance total counts.length)

theorem imbalanced_cell_rejected {total : Nat} {namesValid : Bool} {counts : List Nat}
    (before after : List Nat) (count : Nat)
    (present : counts = before ++ count :: after)
    (exceeds : cellWithinBalance total counts.length count = false) :
    cellsBalance total namesValid counts = false := by
  subst counts
  unfold cellsBalance
  have rejects : ∀ (check : Nat → Bool) (earlier : List Nat),
      check count = false → (earlier ++ count :: after).all check = false := by
    intro check earlier failed
    induction earlier with
    | nil =>
      change (check count && after.all check) = false
      exact congrArg (· && after.all check) failed
    | cons entry earlier ih =>
      change (check entry && (earlier ++ count :: after).all check) = false
      rw [ih]
      cases check entry <;> rfl
  rw [rejects _ before exceeds]
  exact Bool.and_false _

def nearestRank (rank : Nat) : List (Nat × Nat) → Option Nat
  | [] => none
  | (value, count) :: rest =>
      if rank ≤ count then some value else nearestRank (rank - count) rest

def histogramP99 (total : Nat) (histogram : List (Nat × Nat)) : Option Nat :=
  if (histogram.map Prod.snd).sum = total
  then nearestRank ((total * 99 + 99) / 100) histogram
  else none

theorem incomplete_histogram_rejected (total : Nat) (histogram : List (Nat × Nat))
    (incomplete : (histogram.map Prod.snd).sum ≠ total) :
    histogramP99 total histogram = none := if_neg incomplete

def qualify (seconds lowest total : Nat) (payloadOk namesValid : Bool) (cells : List Nat)
    (ingress processing : List (Nat × Nat)) : Option (Nat × Nat) := do
  let cohort ← offerCount seconds lowest total
  if !(payloadOk && cellsBalance cohort namesValid cells) then none else do
    let ingressP99 ← histogramP99 cohort ingress
    let processingP99 ← histogramP99 cohort processing
    if ingressP99 ≤ 500 ∧ processingP99 ≤ 5000
    then some (ingressP99, processingP99) else none

theorem accepted_within_p99_limits (seconds lowest total : Nat) (payloadOk namesValid : Bool)
    (cells : List Nat) (ingress processing : List (Nat × Nat)) (i p : Nat)
    (accepted : qualify seconds lowest total payloadOk namesValid cells ingress processing = some (i, p)) :
    i ≤ 500 ∧ p ≤ 5000 := by
  unfold qualify at accepted
  cases offered : offerCount seconds lowest total with
  | none =>
    rw [offered] at accepted
    cases accepted
  | some cohort =>
    rw [offered] at accepted
    change (if !(payloadOk && cellsBalance cohort namesValid cells) then none else _) =
      some (i, p) at accepted
    split at accepted
    · cases accepted
    · cases fromIngress : histogramP99 cohort ingress with
      | none =>
        rw [fromIngress] at accepted
        cases accepted
      | some ingressP99 =>
        rw [fromIngress] at accepted
        change (histogramP99 cohort processing >>= _) = some (i, p) at accepted
        cases fromProcessing : histogramP99 cohort processing with
        | none =>
          rw [fromProcessing] at accepted
          cases accepted
        | some processingP99 =>
          rw [fromProcessing] at accepted
          change (if ingressP99 ≤ 500 ∧ processingP99 ≤ 5000
            then some (ingressP99, processingP99) else none) = some (i, p) at accepted
          split at accepted
          · cases accepted
            assumption
          · cases accepted

def sizeCells (peak capacity headroom : Nat) : Nat × Nat :=
  let effective := capacity * min headroom 100 / 100
  (effective, if effective = 0 then 0 else (peak + effective - 1) / effective)

theorem size_with_no_effective_capacity (peak capacity headroom : Nat)
    (unavailable : capacity * min headroom 100 / 100 = 0) :
    sizeCells peak capacity headroom = (0, 0) := by
  unfold sizeCells
  dsimp only
  rw [unavailable]
  rfl

def sampleQuantile (samples : List Nat) (pct : Nat) : Nat :=
  let sorted := samples.mergeSort
  sorted.getD (((sorted.length * pct + 99) / 100) - 1) 0

def samplePass (count ingress processing : Nat) : Bool :=
  decide (0 < count ∧ ingress ≤ 500 ∧ processing ≤ 5000)

theorem empty_samples_never_pass (ingress processing : Nat) :
    samplePass 0 ingress processing = false := rfl

def runEnd (start window : Nat) (idsOk uniqueCells uniqueDrivers assigned hasInventory rateOk : Bool) :
    Option Nat :=
  let finish := start + window * 1000000
  if 1 ≤ window ∧ window ≤ 3600 ∧ finish ≤ maxCount ∧
      (idsOk && uniqueCells && uniqueDrivers && assigned && hasInventory && rateOk) = true
  then some finish else none

theorem outside_window_rejected (start window : Nat) (idsOk uniqueCells uniqueDrivers assigned
    hasInventory rateOk : Bool) (outside : ¬ (1 ≤ window ∧ window ≤ 3600)) :
    runEnd start window idsOk uniqueCells uniqueDrivers assigned hasInventory rateOk = none := by
  unfold runEnd
  exact if_neg (fun h => outside ⟨h.1, h.2.1⟩)

private def natList (input : String) : Option (List Nat) :=
  if input.isEmpty then some [] else (input.splitOn ",").mapM String.toNat?

private def buckets (input : String) : Option (List (Nat × Nat)) :=
  if input.isEmpty then some [] else
    (input.splitOn ",").mapM fun entry => do
      match entry.splitOn "=" with
      | [value, count] => return (← value.toNat?, ← count.toNat?)
      | _ => none

private def flags (input : String) : Option (List Bool) :=
  (input.splitOn ",").mapM fun flag =>
    if flag == "1" then some true else if flag == "0" then some false else none

def evaluate (input : String) : Option String := do
  match input.splitOn ":" with
  | ["cohort", seconds, minimum, total, namesValid, cells] =>
    let some offered := offerCount (← seconds.toNat?) (← minimum.toNat?) (← total.toNat?)
      | return "reject"
    return if cellsBalance offered (namesValid == "1") (← natList cells) then "ok" else "reject"
  | ["qualify", seconds, minimum, total, payload, namesValid, cells, ingress, processing] =>
    match qualify (← seconds.toNat?) (← minimum.toNat?) (← total.toNat?)
        (payload == "1") (namesValid == "1") (← natList cells)
        (← buckets ingress) (← buckets processing) with
    | none => return "reject"
    | some (i, p) => return s!"{i},{p}"
  | ["size", peak, capacity, headroom] =>
    let (effective, cells) := sizeCells (← peak.toNat?) (← capacity.toNat?) (← headroom.toNat?)
    return s!"{effective},{cells}"
  | ["sample", sizes, rawIngress, rawProcessing, rawCells] =>
    let bytes ← natList sizes
    let ingress ← natList rawIngress
    let processing ← natList rawProcessing
    let cells ← natList rawCells
    let quantiles := [50, 95, 99]
    let i := quantiles.map (sampleQuantile ingress)
    let p := quantiles.map (sampleQuantile processing)
    let share := (cells.foldl max 0) * 10000 / bytes.length
    let passed := samplePass bytes.length (sampleQuantile ingress 99) (sampleQuantile processing 99)
    return String.intercalate "," (([bytes.length, bytes.sum] ++ i ++ p ++ [share]).map toString ++ [toString passed])
  | ["plan", start, window, conditions] =>
    let [ids, cells, drivers, assigned, inventory, rate] ← flags conditions | none
    match runEnd (← start.toNat?) (← window.toNat?) ids cells drivers assigned inventory rate with
    | none => return "reject"
    | some finish => return toString finish
  | _ => none

end LocalCapacity

def main (args : List String) : IO UInt32 := do
  let some outputs := args.mapM LocalCapacity.evaluate
    | IO.eprintln "invalid capacity vector"; return 2
  for output in outputs do
    IO.println output
  return 0
