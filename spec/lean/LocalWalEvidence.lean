import Lean

namespace LocalWalEvidence

open Lean

/- Offline decisions over decoded R12 queue reports and writer observations. This does not
   authenticate the report, writer label, clocks, or sampling process, or measure capacity. -/

structure Queue where
  runId : String
  lastCommit : Nat
  times : List Nat

structure Window where
  runId : String
  start : Nat
  finish : Nat
  lastCommit : Nat

structure Generation where
  runId : String
  writerId : String
  timeline : String
  postmasterStart : Nat
  statsReset : Option Nat
  deriving DecidableEq

structure WalCounters where
  bytes : Nat
  records : Nat
  fpi : Nat
  lsn : Nat

structure Sample where
  generation : Generation
  sampledAt : Nat
  inRecovery : Bool
  counts : WalCounters

structure Report where
  generation : Generation
  window : Window
  firstAt : Nat
  lastAt : Nat
  sampleCount : Nat
  withinCount : Nat
  delta : WalCounters

structure Frame where
  bytes : Nat
  newline : Bool

def acceptsFraming (queueBytes : Nat) (frames : List Frame) : Bool :=
  decide (queueBytes ≤ 1048576 ∧ ∀ f ∈ frames, f.bytes ≤ 4096 ∧ f.newline = true)

theorem accepted_framing_iff (queueBytes : Nat) (frames : List Frame) :
    acceptsFraming queueBytes frames = true ↔
      queueBytes ≤ 1048576 ∧ ∀ f ∈ frames, f.bytes ≤ 4096 ∧ f.newline = true :=
  ⟨of_decide_eq_true, decide_eq_true⟩

private def whitespace (c : Char) : Bool :=
  let n := c.toNat
  (9 ≤ n && n ≤ 13) || (28 ≤ n && n ≤ 32) ||
    [0x85, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000].contains n ||
    (0x2000 ≤ n && n ≤ 0x200A)

private def nonblank (s : String) : Bool :=
  s.toList.any (fun c => !whitespace c)

private def between (lo hi c : Char) : Bool :=
  lo.toNat ≤ c.toNat && c.toNat ≤ hi.toNat

private def validTimeline (s : String) : Bool :=
  let cs := s.toList
  cs.length == 8 && cs.any (fun c => c.toNat != '0'.toNat) &&
    cs.all (fun c => between '0' '9' c || between 'A' 'F' c)

def windowOf (q : Queue) : Window :=
  ⟨q.runId, q.times.headD 0, q.times.getLastD 0, q.lastCommit⟩

def QueueValid (q : Queue) : Prop :=
  nonblank q.runId = true ∧ 2 ≤ q.times.length ∧ q.times.length ≤ 3601 ∧
    (windowOf q).start ≤ q.lastCommit ∧
    ∀ ti ∈ q.times.zipIdx, ti.1 = (windowOf q).start + ti.2 * 1000000

private instance (q : Queue) : Decidable (QueueValid q) := by
  unfold QueueValid
  infer_instance

private def ResetValid (sampled : Nat) : Option Nat → Prop
  | none => True
  | some reset => 0 < reset ∧ reset ≤ sampled

private instance (sampled : Nat) (reset : Option Nat) : Decidable (ResetValid sampled reset) := by
  cases reset <;> unfold ResetValid <;> infer_instance

def Observed (w : Window) (s : Sample) : Prop :=
  s.generation.runId = w.runId ∧ s.inRecovery = false ∧
    nonblank s.generation.writerId = true ∧ validTimeline s.generation.timeline = true ∧
    0 < s.generation.postmasterStart ∧ s.generation.postmasterStart ≤ s.sampledAt ∧
    ResetValid s.sampledAt s.generation.statsReset ∧ s.counts.lsn < 2^64

private instance (w : Window) (s : Sample) : Decidable (Observed w s) := by
  unfold Observed
  infer_instance

def CountsLE (a b : WalCounters) : Prop :=
  a.bytes ≤ b.bytes ∧ a.records ≤ b.records ∧ a.fpi ≤ b.fpi ∧ a.lsn ≤ b.lsn

def Advances (a b : Sample) : Prop :=
  b.generation = a.generation ∧ a.sampledAt < b.sampledAt ∧ CountsLE a.counts b.counts

private instance (a b : Sample) : Decidable (Advances a b) := by
  unfold Advances CountsLE
  infer_instance

def Continuous (previous : Sample) : List Sample → Prop
  | [] => True
  | current :: rest => Advances previous current ∧ Continuous current rest

private def decContinuous (previous : Sample) : (rest : List Sample) → Decidable (Continuous previous rest)
  | [] => isTrue True.intro
  | current :: rest => @instDecidableAnd _ _ (inferInstanceAs (Decidable (Advances previous current)))
      (decContinuous current rest)

private instance (previous : Sample) (rest : List Sample) : Decidable (Continuous previous rest) :=
  decContinuous previous rest

def inWindow (w : Window) (s : Sample) : Bool :=
  decide (w.start ≤ s.sampledAt ∧ s.sampledAt < w.finish)

def withinCount (w : Window) : List Sample → Nat
  | [] => 0
  | s :: rest =>
    match inWindow w s with
    | false => withinCount w rest
    | true => (withinCount w rest).succ

def EvidenceValid (w : Window) (first : Sample) (rest : List Sample) : Prop :=
  let last := rest.getLastD first
  (∀ s ∈ first :: rest, Observed w s) ∧ Continuous first rest ∧ first.sampledAt < w.start ∧
    0 < withinCount w (first :: rest) ∧ w.finish ≤ last.sampledAt ∧ w.lastCommit ≤ last.sampledAt

private instance (w : Window) (first : Sample) (rest : List Sample) :
    Decidable (EvidenceValid w first rest) := by
  unfold EvidenceValid
  infer_instance

def buildReport (w : Window) (first : Sample) (rest : List Sample) : Report :=
  let last := rest.getLastD first
  let a := first.counts
  let b := last.counts
  ⟨first.generation, w, first.sampledAt, last.sampledAt, (first :: rest).length,
    withinCount w (first :: rest),
    ⟨b.bytes - a.bytes, b.records - a.records, b.fpi - a.fpi, b.lsn - a.lsn⟩⟩

def summarize (q : Queue) (rows : List Sample) : Option Report :=
  match rows with
  | [] => none
  | first :: rest =>
    if QueueValid q ∧ EvidenceValid (windowOf q) first rest then
      some (buildReport (windowOf q) first rest)
    else none

theorem summarize_iff (q : Queue) (rows : List Sample) (out : Report) :
    summarize q rows = some out ↔
      ∃ first rest, rows = first :: rest ∧ QueueValid q ∧ EvidenceValid (windowOf q) first rest ∧
        out = buildReport (windowOf q) first rest := by
  constructor
  · intro h
    cases rows with
    | nil => cases h
    | cons first rest =>
      change (if QueueValid q ∧ EvidenceValid (windowOf q) first rest then _ else none) = _ at h
      split at h
      next valid => exact ⟨first, rest, rfl, valid.1, valid.2, (Option.some.inj h).symm⟩
      next _ => cases h
  · rintro ⟨first, rest, rfl, queue, evidence, rfl⟩
    rw [summarize, if_pos ⟨queue, evidence⟩]

private theorem CountsLE.trans {a b c : WalCounters} (ab : CountsLE a b) (bc : CountsLE b c) :
    CountsLE a c :=
  ⟨Nat.le_trans ab.1 bc.1, Nat.le_trans ab.2.1 bc.2.1,
    Nat.le_trans ab.2.2.1 bc.2.2.1, Nat.le_trans ab.2.2.2 bc.2.2.2⟩

private theorem Advances.trans {a b c : Sample} (ab : Advances a b) (bc : Advances b c) :
    Advances a c :=
  ⟨bc.1.trans ab.1, Nat.lt_trans ab.2.1 bc.2.1, ab.2.2.trans bc.2.2⟩

private theorem pairwise {first : Sample} {rest : List Sample} (h : Continuous first rest) :
    (first :: rest).Pairwise Advances := by
  induction rest generalizing first with
  | nil => exact .cons (fun _ mem => nomatch mem) .nil
  | cons next rest ih =>
    obtain ⟨step, tail⟩ := h
    have later := ih tail
    refine .cons (fun s mem => ?_) later
    cases mem with
    | head => exact step
    | tail _ hs => exact step.trans ((List.pairwise_cons.mp later).1 s hs)

theorem accepted_writer_continuity {q : Queue} {rows : List Sample} {out : Report}
    (h : summarize q rows = some out) :
    (∀ s ∈ rows, s.generation.runId = q.runId ∧ s.inRecovery = false ∧
      s.generation = out.generation) ∧ rows.Pairwise Advances := by
  obtain ⟨first, rest, rfl, _, evidence, rfl⟩ := (summarize_iff _ _ _).mp h
  have chain := pairwise evidence.2.1
  refine ⟨fun s mem => ⟨(evidence.1 s mem).1, (evidence.1 s mem).2.1, ?_⟩, chain⟩
  cases mem with
  | head => rfl
  | tail _ hs => exact ((List.pairwise_cons.mp chain).1 s hs).1

private theorem in_window_witness (w : Window) (rows : List Sample)
    (h : 0 < withinCount w rows) :
    ∃ s ∈ rows, w.start ≤ s.sampledAt ∧ s.sampledAt < w.finish := by
  induction rows with
  | nil => exact False.elim (Nat.not_lt_zero _ h)
  | cons s rest ih =>
    cases hit : inWindow w s with
    | false =>
      rw [withinCount, hit] at h
      obtain ⟨found, mem, inside⟩ := ih h
      exact ⟨found, .tail s mem, inside⟩
    | true => exact ⟨s, .head rest, of_decide_eq_true hit⟩

theorem accepted_brackets_final_commit {q : Queue} {rows : List Sample} {out : Report}
    (h : summarize q rows = some out) :
    out.firstAt < (windowOf q).start ∧
      (∃ s ∈ rows, (windowOf q).start ≤ s.sampledAt ∧ s.sampledAt < (windowOf q).finish) ∧
      (windowOf q).finish ≤ out.lastAt ∧ q.lastCommit ≤ out.lastAt := by
  obtain ⟨first, rest, rfl, _, evidence, rfl⟩ := (summarize_iff _ _ _).mp h
  obtain ⟨_, _, before, within, finish, commit⟩ := evidence
  exact ⟨before, in_window_witness _ _ within, finish, commit⟩

private theorem last_counts {first : Sample} {rest : List Sample} (h : Continuous first rest) :
    CountsLE first.counts (rest.getLastD first).counts := by
  induction rest generalizing first with
  | nil => exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | cons current rest ih =>
    obtain ⟨step, tail⟩ := h
    rw [List.getLastD_cons]
    exact step.2.2.trans (ih tail)

private theorem add_exact_difference (a b : Nat) (h : a ≤ b) : a + (b - a) = b := by
  induction a generalizing b with
  | zero => rw [Nat.sub_zero, Nat.zero_add]
  | succ a ih =>
    cases b with
    | zero => exact False.elim (Nat.not_succ_le_zero _ h)
    | succ b => rw [Nat.succ_sub_succ_eq_sub, Nat.succ_add, ih b (Nat.le_of_succ_le_succ h)]

theorem accepted_exact_deltas {q : Queue} {rows : List Sample} {out : Report}
    (h : summarize q rows = some out) :
    ∃ first rest, rows = first :: rest ∧
      let last := rest.getLastD first
      out.firstAt = first.sampledAt ∧ out.lastAt = last.sampledAt ∧ out.sampleCount = rows.length ∧
        out.withinCount = withinCount (windowOf q) rows ∧
        first.counts.bytes + out.delta.bytes = last.counts.bytes ∧
        first.counts.records + out.delta.records = last.counts.records ∧
        first.counts.fpi + out.delta.fpi = last.counts.fpi ∧
        first.counts.lsn + out.delta.lsn = last.counts.lsn := by
  obtain ⟨first, rest, rfl, _, evidence, rfl⟩ := (summarize_iff _ _ _).mp h
  obtain ⟨bytes, records, fpi, lsn⟩ := last_counts evidence.2.1
  exact ⟨first, rest, rfl, rfl, rfl, rfl, rfl, add_exact_difference _ _ bytes,
    add_exact_difference _ _ records, add_exact_difference _ _ fpi, add_exact_difference _ _ lsn⟩

private def hexDigit (c : Char) : Option Nat :=
  if between '0' '9' c then some (c.toNat - '0'.toNat)
  else if between 'A' 'F' c then some (c.toNat - 'A'.toNat + 10)
  else if between 'a' 'f' c then some (c.toNat - 'a'.toNat + 10)
  else none

private def lsnPart (cs : List Char) : Option Nat := do
  if cs.isEmpty || cs.length > 8 then none
  else cs.foldlM (fun n c => (hexDigit c).map (fun d => n * 16 + d)) 0

def parseLsn (s : String) : Option Nat := do
  let (hi, suffix) := s.toList.span (fun c => c.toNat != '/'.toNat)
  match suffix with
  | [] => none
  | _ :: lo => return (← lsnPart hi) * 2^32 + (← lsnPart lo)

-- The comparison supplies measured byte counts and decoded values, not a model of strict JSON decoding.
private def expectFields (j : Json) (names : List String) : Except String Unit := do
  let obj ← j.getObj?
  unless obj.fold (init := 0) (fun n _ _ => n + 1) == names.length do throw "wrong fields"
  for name in names do
    let _ ← j.getObjVal? name

private def nat (j : Json) (name : String) : Except String Nat :=
  (j.getObjVal? name).bind Json.getNat?

private def str (j : Json) (name : String) : Except String String :=
  (j.getObjVal? name).bind Json.getStr?

private def parseQueue (q : Json) : Except String Queue := do
  expectFields q ["run_id", "last_commit_unix_us", "samples"]
  let samples ← (← q.getObjVal? "samples").getArr?
  return ⟨← str q "run_id", ← nat q "last_commit_unix_us",
    ← samples.toList.mapM (fun s => nat s "sampled_unix_us")⟩

private def parseSample (s : Json) : Except String Sample := do
  expectFields s ["run_id", "writer_id", "wal_timeline", "sampled_unix_us", "postmaster_started_unix_us",
    "stats_reset_unix_us", "in_recovery", "wal_lsn", "wal_bytes", "wal_records", "wal_fpi"]
  let reset ← s.getObjVal? "stats_reset_unix_us"
  let reset ← match reset with
    | .null => pure none
    | _ => some <$> reset.getNat?
  let some lsn := parseLsn (← str s "wal_lsn") | throw "invalid WAL LSN"
  return ⟨⟨← str s "run_id", ← str s "writer_id", ← str s "wal_timeline",
      ← nat s "postmaster_started_unix_us", reset⟩,
    ← nat s "sampled_unix_us", ← (← s.getObjVal? "in_recovery").getBool?,
    ⟨← nat s "wal_bytes", ← nat s "wal_records", ← nat s "wal_fpi", lsn⟩⟩

private def reportJson (r : Report) : Json :=
  Json.mkObj [
    ("run_id", toJson r.generation.runId),
    ("writer_id", toJson r.generation.writerId),
    ("wal_timeline", toJson r.generation.timeline),
    ("postmaster_started_unix_us", toJson r.generation.postmasterStart),
    ("stats_reset_unix_us", toJson r.generation.statsReset),
    ("window_start_unix_us", toJson r.window.start),
    ("window_end_unix_us", toJson r.window.finish),
    ("last_commit_unix_us", toJson r.window.lastCommit),
    ("first_sampled_unix_us", toJson r.firstAt),
    ("last_sampled_unix_us", toJson r.lastAt),
    ("sample_count", toJson r.sampleCount),
    ("in_window_sample_count", toJson r.withinCount),
    ("wal_bytes_delta", toJson r.delta.bytes),
    ("wal_records_delta", toJson r.delta.records),
    ("wal_fpi_delta", toJson r.delta.fpi),
    ("wal_lsn_advance_bytes", toJson r.delta.lsn)]

def runCase (j : Json) : Except String (Option Json) := do
  let frames ← (← j.getObjVal? "frames").getArr?
  let frames ← frames.toList.mapM fun f =>
    return ⟨← nat f "bytes", ← (← f.getObjVal? "newline").getBool?⟩
  unless acceptsFraming (← nat j "queue_bytes") frames do return none
  let queue ← parseQueue (← j.getObjVal? "queue")
  let rows ← (← j.getObjVal? "samples").getArr?
  unless rows.size == frames.length do throw "mismatched sample frames"
  return (summarize queue (← rows.toList.mapM parseSample)).map reportJson

end LocalWalEvidence

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    let result := (Lean.Json.parse line >>= LocalWalEvidence.runCase).toOption.bind id
    stdout.putStrLn (result.getD Lean.Json.null).compress
