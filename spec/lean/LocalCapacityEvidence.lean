import Lean

/-! R12 correlation over decoded rows and already validated plans.
    The executable oracle also models line framing and worker preflight; filesystem facts and
    the manifest digest are supplied by the fixture, not treated as verified operating systems
    or a verified SHA-256 implementation. -/

namespace LocalCapacityEvidence

open Lean

def asciiDigit (c : Char) : Bool := c >= '0' && c <= '9'

private def asciiLower (c : Char) : Bool := c >= 'a' && c <= 'z'

def validKey (value : String) : Bool :=
  !value.isEmpty && value.utf8ByteSize <= 64 &&
    value.toList.all (fun c => asciiDigit c || asciiLower c ||
      (c >= 'A' && c <= 'Z') || c == '-' || c == '_')

def validHash (value : String) : Bool :=
  value.utf8ByteSize == 64 && value.toList.all (fun c => asciiDigit c || (c >= 'a' && c <= 'f'))

def driverPrefix (runId driverId : String) : Option String :=
  let keyPrefix := runId ++ "-" ++ driverId ++ "-"
  if validKey runId && validKey driverId && !driverId.toList.contains '-' &&
      validKey (keyPrefix ++ "0000000")
  then some keyPrefix else none

structure Message where
  run_id : String
  tenant_id : String
  message_key : String
  raw_sha256 : String
  deriving DecidableEq, FromJson

def Message.validFor (message : Message) (runId : String) : Bool :=
  message.run_id == runId && validKey message.tenant_id &&
    validKey message.message_key && validHash message.raw_sha256

def Message.orderedAfter (message : Message) (previous : Option Message) : Bool :=
  match previous with
  | none => true
  | some prior =>
    compare (prior.tenant_id, prior.message_key) (message.tenant_id, message.message_key) == .lt

structure Offer where
  message : Message
  offered_unix_us : Nat
  http_status : Option Nat
  deriving FromJson

structure Receipt where
  message : Message
  cell : String
  accepted_unix_us : Nat
  durable_unix_us : Nat
  ingress_elapsed_ns : Option Nat
  payload_bytes : Nat
  deriving FromJson

structure Commit where
  message : Message
  committed_unix_us : Nat
  cell : String
  deriving FromJson

structure Driver where
  driver_id : String
  tenant : String
  cell : String
  rate_per_second : Nat
  deriving FromJson

structure Run where
  run_id : String
  start_unix_us : Nat
  window_seconds : Nat
  active_cells : List String
  drivers : List Driver
  deriving FromJson

def Run.driver (run : Run) (id : String) : Option Driver :=
  run.drivers.find? (fun driver => driver.driver_id == id)

def tenantRole (tenant : String) : String := "edi_tenant_" ++ tenant

def secondUs : Nat := 1000000

private def parseDigits (chars : List Char) : Option Nat :=
  match chars with
  | [] => none
  | _ => chars.foldlM (fun acc c =>
      if asciiDigit c then some (10 * acc + (c.toNat - '0'.toNat)) else none) 0

def rustUnsigned (value : String) : Option Nat :=
  match value.toList with
  | '+' :: digits => parseDigits digits
  | digits => parseDigits digits

def sequenceNumber (digits : String) : Option Nat :=
  if digits.utf8ByteSize == 7 then parseDigits digits.toList else none

private def stripKeyPrefix : List Char → List Char → Option (List Char)
  | [], key => some key
  | a :: prefixTail, b :: keyTail =>
    if a == b then stripKeyPrefix prefixTail keyTail else none
  | _, [] => none

def splitKey (runId key : String) : Option (String × String) := do
  let suffix ← stripKeyPrefix (runId.toList ++ ['-']) key.toList
  let id := suffix.takeWhile (· != '-')
  match suffix.drop id.length with
  | '-' :: digits => some (String.mk id, String.mk digits)
  | _ => none

abbrev Seen := String → Nat

structure CheckedRow (run : Run) (previous : Option Message) (seen : Seen)
    (offer : Offer) (receipt : Receipt) (commit : Commit) where
  driver : Driver
  id : String
  digits : String
  ingress : Nat
  valid : offer.message.validFor run.run_id = true
  increasing : offer.message.orderedAfter previous = true
  receiptIdentity : offer.message = receipt.message
  commitIdentity : offer.message = commit.message
  keyParts : splitKey run.run_id offer.message.message_key = some (id, digits)
  planned : run.driver id = some driver
  tenant : offer.message.tenant_id = tenantRole driver.tenant
  receiptCell : receipt.cell = driver.cell
  commitCell : commit.cell = driver.cell
  seq : sequenceNumber digits = some (seen id + 1)
  available : seen id < run.window_seconds * driver.rate_per_second
  second : (offer.offered_unix_us - run.start_unix_us) / secondUs = seen id / driver.rate_per_second

def checkRow (run : Run) (previous : Option Message) (seen : Seen)
    (offer : Offer) (receipt : Receipt) (commit : Commit) :
    Except String (CheckedRow run previous seen offer receipt commit) := do
  let message := offer.message
  if valid : message.validFor run.run_id = true then
    if increasing : message.orderedAfter previous = true then
      if receiptId : message = receipt.message then
        if commitId : message = commit.message then
          if !(run.start_unix_us <= offer.offered_unix_us &&
              offer.offered_unix_us < run.start_unix_us + run.window_seconds * secondUs)
            then throw "window"
          if offer.http_status != some 201 then throw "status"
          if !(offer.offered_unix_us <= receipt.accepted_unix_us &&
              receipt.accepted_unix_us <= receipt.durable_unix_us &&
              receipt.durable_unix_us <= commit.committed_unix_us) then throw "time"
          if receipt.payload_bytes == 0 then throw "payload"
          match parts : splitKey run.run_id message.message_key with
          | none => throw "key"
          | some (id, digits) =>
            match planned : run.driver id with
            | none => throw "driver"
            | some driver =>
              if tenant : message.tenant_id = tenantRole driver.tenant then
                if receiptCell : receipt.cell = driver.cell then
                  if commitCell : commit.cell = driver.cell then
                    if !run.active_cells.contains driver.cell then throw "inventory"
                    if available : seen id < run.window_seconds * driver.rate_per_second then
                      if seq : sequenceNumber digits = some (seen id + 1) then
                        if second : (offer.offered_unix_us - run.start_unix_us) / secondUs =
                            seen id / driver.rate_per_second then
                          let some ingress := receipt.ingress_elapsed_ns | throw "ingress"
                          return ⟨driver, id, digits, ingress, valid, increasing, receiptId,
                            commitId, parts, planned, tenant, receiptCell, commitCell, seq,
                            available, second⟩
                        else throw "second"
                      else throw "sequence"
                    else throw "sequence"
                  else throw "commit-cell"
                else throw "receipt-cell"
              else throw "tenant"
        else throw "correlation"
      else throw "correlation"
    else throw "order"
  else throw "identity"

theorem accepted_row_correlates_exact_identity {run previous seen offer receipt commit}
    {row : CheckedRow run previous seen offer receipt commit}
    (_accepted : checkRow run previous seen offer receipt commit = .ok row) :
    offer.message.validFor run.run_id = true ∧ offer.message.orderedAfter previous = true ∧
      offer.message = receipt.message ∧ offer.message = commit.message :=
  ⟨row.valid, row.increasing, row.receiptIdentity, row.commitIdentity⟩

theorem accepted_row_matches_planned_slot {run previous seen offer receipt commit}
    {row : CheckedRow run previous seen offer receipt commit}
    (_accepted : checkRow run previous seen offer receipt commit = .ok row) :
    run.driver row.id = some row.driver ∧ offer.message.tenant_id = tenantRole row.driver.tenant ∧
      receipt.cell = row.driver.cell ∧ commit.cell = row.driver.cell ∧
      sequenceNumber row.digits = some (seen row.id + 1) ∧
      seen row.id + 1 ≤ run.window_seconds * row.driver.rate_per_second ∧
      (offer.offered_unix_us - run.start_unix_us) / secondUs = seen row.id / row.driver.rate_per_second :=
  ⟨row.planned, row.tenant, row.receiptCell, row.commitCell, row.seq, row.available, row.second⟩

structure Sample where
  cell : String
  second : Nat
  payload : Nat
  ingress : Nat
  processing : Nat
  durable : Nat
  commit : Nat

def ceilDiv (n d : Nat) : Nat := (n + d - 1) / d

def collectRows (run : Run) (previous : Option Message) (seen : Seen) :
    List Offer → List Receipt → List Commit → Except String (List Sample × Seen)
  | [], [], [] => .ok ([], seen)
  | offer :: offers, receipt :: receipts, commit :: commits => do
    let row ← checkRow run previous seen offer receipt commit
    let next id := if id = row.id then seen id + 1 else seen id
    let (rest, final) ← collectRows run (some offer.message) next offers receipts commits
    let sample := ⟨row.driver.cell, (offer.offered_unix_us - run.start_unix_us) / secondUs,
      receipt.payload_bytes, ceilDiv row.ingress 1000000,
      ceilDiv (commit.committed_unix_us - receipt.durable_unix_us) 1000,
      receipt.durable_unix_us, commit.committed_unix_us⟩
    return (sample :: rest, final)
  | _, _, _ => .error "lockstep"

theorem accepted_logs_have_equal_lengths (run : Run) (offers : List Offer)
    (receipts : List Receipt) (commits : List Commit) (previous : Option Message) (seen : Seen)
    (result : List Sample × Seen)
    (accepted : collectRows run previous seen offers receipts commits = .ok result) :
    offers.length = receipts.length ∧ offers.length = commits.length := by
  induction offers generalizing previous seen receipts commits result with
  | nil =>
    cases receipts <;> cases commits
    · exact ⟨rfl, rfl⟩
    · cases accepted
    · cases accepted
    · cases accepted
  | cons offer offers ih =>
    cases receipts with
    | nil => cases commits <;> cases accepted
    | cons receipt receipts =>
      cases commits with
      | nil => cases accepted
      | cons commit commits =>
        unfold collectRows at accepted
        cases checked : checkRow run previous seen offer receipt commit with
        | error => rw [checked] at accepted; cases accepted
        | ok row =>
          rw [checked] at accepted
          let next id := if id = row.id then seen id + 1 else seen id
          change (collectRows run (some offer.message) next offers receipts commits >>= _) =
            .ok result at accepted
          cases rest : collectRows run (some offer.message) next offers receipts commits with
          | error => rw [rest] at accepted; cases accepted
          | ok tail =>
            let lengths := ih receipts commits (some offer.message) next tail rest
            exact ⟨congrArg Nat.succ lengths.1, congrArg Nat.succ lengths.2⟩

def allDriversComplete (run : Run) (seen : Seen) : Bool :=
  run.drivers.all (fun driver => seen driver.driver_id == run.window_seconds * driver.rate_per_second)

def collect (run : Run) (offers : List Offer) (receipts : List Receipt) (commits : List Commit) :
    Except String (List Sample) :=
  match collectRows run none (fun _ => 0) offers receipts commits with
  | .error reason => .error reason
  | .ok (samples, seen) =>
    if allDriversComplete run seen then .ok samples else .error "incomplete"

theorem accepted_cohort_completes_plan {run offers receipts commits samples}
    (accepted : collect run offers receipts commits = .ok samples) :
    ∃ seen, collectRows run none (fun _ => 0) offers receipts commits = .ok (samples, seen) ∧
      allDriversComplete run seen = true := by
  unfold collect at accepted
  cases checked : collectRows run none (fun _ => 0) offers receipts commits with
  | error =>
    rw [checked] at accepted
    cases accepted
  | ok result =>
    rw [checked] at accepted
    obtain ⟨recorded, seen⟩ := result
    dsimp only at accepted
    split at accepted
    · rename_i complete
      cases accepted
      exact ⟨seen, rfl, complete⟩
    · cases accepted

structure OwnedDriver (run : Run) (runId cell tenant id : String) where
  driver : Driver
  sameRun : run.run_id = runId
  declared : run.driver id = some driver
  sameTenant : driver.tenant = tenant
  sameCell : driver.cell = cell

def workerDriver (run : Run) (runId cell tenant id : String) :
    Except String (OwnedDriver run runId cell tenant id) := do
  if sameRun : run.run_id = runId then
    match declared : run.driver id with
    | none => throw "driver"
    | some driver =>
      if sameTenant : driver.tenant = tenant then
        if sameCell : driver.cell = cell then
          return ⟨driver, sameRun, declared, sameTenant, sameCell⟩
        else throw "cell"
      else throw "tenant"
  else throw "run"

theorem accepted_worker_owns_declared_driver {run runId cell tenant id}
    {owned : OwnedDriver run runId cell tenant id}
    (_accepted : workerDriver run runId cell tenant id = .ok owned) :
    run.run_id = runId ∧ run.driver id = some owned.driver ∧
      owned.driver.tenant = tenant ∧ owned.driver.cell = cell :=
  ⟨owned.sameRun, owned.declared, owned.sameTenant, owned.sameCell⟩

def pad7 (number : Nat) : String :=
  let digits := toString number
  String.mk (List.replicate (7 - digits.length) '0') ++ digits

def workerBounds (run : Run) (runId cell tenant id : String) : Except String (String × String) := do
  let owned ← workerDriver run runId cell tenant id
  let keyPrefix := run.run_id ++ "-" ++ id ++ "-"
  return (keyPrefix ++ "0000001", keyPrefix ++ pad7 (run.window_seconds * owned.driver.rate_per_second))

theorem accepted_worker_bounds_match_declared_driver {run runId cell tenant id owned bounds}
    (owner : workerDriver run runId cell tenant id = .ok owned)
    (accepted : workerBounds run runId cell tenant id = .ok bounds) :
    bounds = (run.run_id ++ "-" ++ id ++ "-" ++ "0000001",
      run.run_id ++ "-" ++ id ++ "-" ++ pad7 (run.window_seconds * owned.driver.rate_per_second)) := by
  unfold workerBounds at accepted
  rw [owner] at accepted
  cases accepted
  rfl

structure WorkerCandidate where
  tenant : String
  key : String
  raw_sha256 : String
  state : String
  locked : Bool
  deriving FromJson

def claimAllowed (runId tenant id : String) (count : Nat) (candidate : WorkerCandidate) : Bool :=
  if candidate.tenant != tenant || candidate.locked ||
      (candidate.state != "pending" && candidate.state != "expired") then false
  else
    match splitKey runId candidate.key with
    | some (driver, digits) =>
      match sequenceNumber digits with
      | some seq => if driver = id ∧ 1 ≤ seq ∧ seq ≤ count then true else false
      | none => false
    | none => false

theorem allowed_claim_uses_planned_key_range {runId tenant id count candidate}
    (accepted : claimAllowed runId tenant id count candidate = true) :
    ∃ digits seq, splitKey runId candidate.key = some (id, digits) ∧
      sequenceNumber digits = some seq ∧ 1 ≤ seq ∧ seq ≤ count := by
  unfold claimAllowed at accepted
  split at accepted
  · cases accepted
  · cases key : splitKey runId candidate.key with
    | none => rw [key] at accepted; cases accepted
    | some parts =>
      obtain ⟨driver, digits⟩ := parts
      rw [key] at accepted
      change (match sequenceNumber digits with
        | some seq => if driver = id ∧ 1 ≤ seq ∧ seq ≤ count then true else false
        | none => false) = true at accepted
      cases sequence : sequenceNumber digits with
      | none => rw [sequence] at accepted; cases accepted
      | some seq =>
        rw [sequence] at accepted
        change (if driver = id ∧ 1 ≤ seq ∧ seq ≤ count then true else false) = true at accepted
        split at accepted
        · rename_i allowed
          exact ⟨digits, seq, congrArg (fun d => some (d, digits)) allowed.1, sequence, allowed.2⟩
        · cases accepted

def workerClaims (run : Run) (runId cell tenant id : String)
    (candidates : List WorkerCandidate) : Except String String := do
  let owned ← workerDriver run runId cell tenant id
  let count := run.window_seconds * owned.driver.rate_per_second
  let eligible := candidates.filter (claimAllowed runId tenant id count)
  let items := eligible.map (fun c => s!"{runId},{cell},{tenantRole tenant},{c.key},{c.raw_sha256}")
  return String.intercalate "/" items.mergeSort

def durationAllowed (seconds : String) : Bool :=
  match rustUnsigned seconds with
  | some n => if 1 ≤ n ∧ n ≤ 3900 then true else false
  | none => false

theorem accepted_worker_duration_in_bounds {seconds}
    (accepted : durationAllowed seconds = true) :
    ∃ n, rustUnsigned seconds = some n ∧ 1 ≤ n ∧ n ≤ 3900 := by
  unfold durationAllowed at accepted
  cases parsed : rustUnsigned seconds with
  | none => rw [parsed] at accepted; cases accepted
  | some n =>
    rw [parsed] at accepted
    change (if 1 ≤ n ∧ n ≤ 3900 then true else false) = true at accepted
    split at accepted
    · exact ⟨n, rfl, by assumption⟩
    · cases accepted

def pinAccepted (pin : Option String) (actualHash : String) : Except String Unit :=
  match pin with
  | none => .error "pin"
  | some expected =>
    if validHash expected then
      if expected = actualHash then .ok () else .error "digest"
    else .error "pin"

theorem accepted_pin_matches_actual_hash {pin actualHash}
    (accepted : pinAccepted pin actualHash = .ok ()) :
    pin = some actualHash := by
  cases pin with
  | none => cases accepted
  | some expected =>
    unfold pinAccepted at accepted
    dsimp only at accepted
    split at accepted
    · split at accepted
      · rename_i equal
        exact congrArg some equal
      · cases accepted
    · cases accepted

structure WorkerRequest where
  run_id : Option String
  cell : Option String
  directory : Option String
  pin : Option String
  actual_hash : String
  tenant : String
  driver : String
  seconds : String
  deriving FromJson

-- Filesystem facts are observations, not a model of path resolution or stat/open races.
def workerInputs (run : Run) (input : WorkerRequest) : Except String Unit := do
  if input.tenant != "a" && input.tenant != "b" then throw "tenant-arg"
  if !durationAllowed input.seconds then throw "duration"
  pinAccepted input.pin input.actual_hash
  match input.run_id, input.cell, input.directory with
  | none, none, none => throw "settings"
  | some runId, some cell, some dir =>
    let _ ← workerDriver run runId cell input.tenant input.driver
    if !validKey runId || runId.utf8ByteSize > 62 || !validKey cell then throw "config"
    if dir == "missing" then throw "missing"
    if dir != "private" then throw "config"
  | _, _, _ => throw "config"

private def countBy [BEq α] (value : α) (key : Sample → α) (samples : List Sample) : Nat :=
  samples.countP (fun sample => key sample == value)

private def histogram (key : Sample → Nat) (samples : List Sample) : List (Nat × Nat) :=
  let values := (samples.map key).mergeSort.eraseDups
  values.map (fun value => (value, countBy value key samples))

private def counts [ToString α] (entries : List (α × Nat)) : String :=
  String.intercalate "," (entries.map (fun (key, count) => s!"{key}={count}"))

def observation (run : Run) (samples : List Sample) : String :=
  let offers := (List.range run.window_seconds).map (fun second => countBy second Sample.second samples)
  let byCell := run.active_cells.mergeSort.map (fun cell => (cell, countBy cell Sample.cell samples))
  String.intercalate "/" [String.intercalate "," (offers.map toString),
    counts (histogram Sample.payload samples), counts (histogram Sample.ingress samples),
    counts (histogram Sample.processing samples), counts byCell]

def pendingAt (atUs : Nat) (sample : Sample) : Bool :=
  if sample.durable ≤ atUs ∧ atUs < sample.commit then true else false

theorem pending_snapshot_half_open {atUs sample} (pending : pendingAt atUs sample = true) :
    sample.durable ≤ atUs ∧ atUs < sample.commit := by
  unfold pendingAt at pending
  split at pending
  · assumption
  · cases pending

def queueReport (run : Run) (samples : List Sample) : String :=
  let last := samples.foldl (fun latest (sample : Sample) => max latest sample.commit) 0
  let rows := (List.range (run.window_seconds + 1)).map fun second =>
    let atUs := run.start_unix_us + second * secondUs
    let pending := samples.filter (pendingAt atUs)
    let age := match pending with
      | [] => "-"
      | first :: rest =>
        toString (atUs - rest.foldl (fun oldest (sample : Sample) =>
          min oldest sample.durable) first.durable)
    s!"{atUs}={pending.length},{age}"
  String.intercalate "/" (run.run_id :: toString last :: rows)

-- Framing applies to the bounded line read, before the typed JSON decoder.
def frame (bytes : Nat) (utf8 objectStart : Bool) : Except String Bool :=
  if !utf8 then .error "utf8"
  else if bytes = 0 then .ok false
  else if bytes ≤ 4096 ∧ objectStart = true then .ok true
  else .error "frame"

theorem accepted_frame_is_bounded_object {bytes utf8 objectStart}
    (accepted : frame bytes utf8 objectStart = .ok true) :
    bytes ≤ 4096 ∧ objectStart = true := by
  unfold frame at accepted
  split at accepted
  · cases accepted
  · split at accepted
    · cases accepted
    · split at accepted
      · assumption
      · cases accepted

private def render : Except String String → String
  | .ok value => value
  | .error reason => "reject:" ++ reason

def evaluate (input : String) : Except String String := do
  let json ← Json.parse input
  let kind ← json.getObjValAs? String "kind"
  match kind with
    | "collector" | "queue" => do
      let run ← json.getObjValAs? Run "run"
      let offers ← json.getObjValAs? (List Offer) "offers"
      let receipts ← json.getObjValAs? (List Receipt) "receipts"
      let commits ← json.getObjValAs? (List Commit) "commits"
      let report := if kind == "queue" then queueReport run else observation run
      return render ((collect run offers receipts commits).map report)
    | "worker" => do
      let run ← json.getObjValAs? Run "run"
      let request ← json.getObjValAs? WorkerRequest "request"
      return render ((workerInputs run request).map (fun _ => "ok"))
    | "bounds" => do
      let run ← json.getObjValAs? Run "run"
      let runId ← json.getObjValAs? String "run_id"
      let cell ← json.getObjValAs? String "cell"
      let tenant ← json.getObjValAs? String "tenant"
      let driver ← json.getObjValAs? String "driver"
      return render ((workerBounds run runId cell tenant driver).map (fun (low, high) => s!"{low},{high}"))
    | "claims" => do
      let run ← json.getObjValAs? Run "run"
      let runId ← json.getObjValAs? String "run_id"
      let cell ← json.getObjValAs? String "cell"
      let tenant ← json.getObjValAs? String "tenant"
      let driver ← json.getObjValAs? String "driver"
      let candidates ← json.getObjValAs? (List WorkerCandidate) "candidates"
      return render (workerClaims run runId cell tenant driver candidates)
    | "frame" => do
      let size ← json.getObjValAs? Nat "bytes"
      let utf8 ← json.getObjValAs? Bool "utf8"
      let object ← json.getObjValAs? Bool "object"
      return render ((frame size utf8 object).map (fun present => if present then "ok" else "reject:lockstep"))
    | "prefix" => do
      let runId ← json.getObjValAs? String "run_id"
      let driver ← json.getObjValAs? String "driver"
      return (driverPrefix runId driver).getD "reject:prefix"
    | kind => throw s!"unknown capacity evidence vector: {kind}"

end LocalCapacityEvidence

def main (args : List String) : IO UInt32 := do
  match args.mapM LocalCapacityEvidence.evaluate with
  | .error message => IO.eprintln message; return 2
  | .ok outputs =>
    for output in outputs do
      IO.println output
    return 0
