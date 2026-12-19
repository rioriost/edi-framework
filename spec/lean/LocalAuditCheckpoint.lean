import Lean

namespace LocalAuditCheckpoint

open Lean

/- Offline v1 checkpoint issuance from decoded seal and SQL observation values.
   Hashes are supplied at the exact reconstructed bytes; neither the hash function, the
   authenticity of the seal and observation, nor persistence of the freeze is established here. -/

structure Target where
  account : String
  ledgerId : String
  deriving DecidableEq

structure EventKey where
  tenant : String
  agreement : String
  message : String
  event : String
  deriving DecidableEq

structure SourceRow where
  key : EventKey
  actor : String
  digest : String
  stamp : String

structure Membership where
  key : EventKey
  batchId : Int

structure Attestation where
  batchId : Int
  verifiedSha256 : Option String
  recordsMatch : Bool

structure Seal where
  target : Target
  profile : String
  batchIds : List Int
  sourceEvents : Nat

structure Observation where
  targets : List Target
  batches : List Attestation
  source : List SourceRow
  memberships : List Membership

structure BatchMetadata where
  batchId : Int
  size : Nat
  sha256 : String

structure Checkpoint where
  target : Target
  batches : List BatchMetadata

abbrev Digest := String → Option String

private def between (lo hi c : Char) : Bool := lo.toNat ≤ c.toNat && c.toNat ≤ hi.toNat
private def digit := between '0' '9'
private def lower := between 'a' 'z'
private def lowerHex (c : Char) : Bool := digit c || between 'a' 'f' c

private def fixedHex (n : Nat) (s : String) : Bool :=
  s.utf8ByteSize == n && s.toList.all lowerHex

private def targetValid (t : Target) : Bool :=
  3 ≤ t.account.utf8ByteSize && t.account.utf8ByteSize ≤ 24 &&
    t.account.toList.all (fun c => digit c || lower c) &&
    fixedHex 32 t.ledgerId && t.ledgerId.toList.any (· != '0')

private def tenants (profile : String) : List String :=
  if profile == "stock" then ["edi_tenant_a", "edi_tenant_b"]
  else if profile == "managed-audit-ddl" then
    ["id-edi-horizondb-p3-audit-ddl-tenant-a", "id-edi-horizondb-p3-audit-ddl-tenant-b"]
  else []

private def keyValid (profile : String) (key : EventKey) : Bool :=
  (tenants profile).contains key.tenant && key.agreement == "order-v1" &&
    ["applied", "received", "rejected"].contains key.event &&
    1 ≤ key.message.utf8ByteSize && key.message.utf8ByteSize ≤ 64 &&
    key.message.toList.all (fun c => digit c || lower c || between 'A' 'Z' c || c == '-' || c == '_')

private def decimal (cs : List Char) : Nat :=
  cs.foldl (fun n c => n * 10 + (c.toNat - '0'.toNat)) 0

private def daysInMonth (year month : Nat) : Nat :=
  if month == 2 then
    if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) then 29 else 28
  else if [4, 6, 9, 11].contains month then 30 else 31

private def stampValid (s : String) : Bool :=
  match s.toList with
  | [y1, y2, y3, y4, '-', m1, m2, '-', d1, d2, 'T', h1, h2, ':', n1, n2, ':', s1, s2,
      '.', f1, f2, f3, f4, f5, f6, 'Z'] =>
    let y := decimal [y1, y2, y3, y4]
    let m := decimal [m1, m2]
    let d := decimal [d1, d2]
    [y1, y2, y3, y4, m1, m2, d1, d2, h1, h2, n1, n2, s1, s2, f1, f2, f3, f4, f5, f6].all digit &&
      1 ≤ y && 1 ≤ m && m ≤ 12 && 1 ≤ d && d ≤ daysInMonth y m &&
      decimal [h1, h2] ≤ 23 && decimal [n1, n2] ≤ 59 && decimal [s1, s2] ≤ 59
  | _ => false

private def sourceValid (profile : String) (r : SourceRow) : Bool :=
  keyValid profile r.key && r.actor == r.key.tenant && fixedHex 64 r.digest && stampValid r.stamp

def SealValid (s : Seal) : Prop :=
  targetValid s.target = true ∧ (tenants s.profile).isEmpty = false ∧ s.batchIds.length ≤ 32 ∧
    s.batchIds.Pairwise (· < ·) ∧ (∀ id ∈ s.batchIds, 0 < id ∧ id < 2^63) ∧
    s.batchIds.length ≤ s.sourceEvents ∧ s.sourceEvents ≤ s.batchIds.length * 100

def BatchSetExact (s : Seal) (o : Observation) : Prop :=
  o.batches.length = s.batchIds.length ∧ (o.batches.map Attestation.batchId).Nodup ∧
    (∀ b ∈ o.batches, b.batchId ∈ s.batchIds) ∧
    (∀ id ∈ s.batchIds, ∃ b ∈ o.batches, b.batchId = id)

def MembershipExact (s : Seal) (o : Observation) : Prop :=
  o.source.length = s.sourceEvents ∧ o.memberships.length = s.sourceEvents ∧
    (o.source.map SourceRow.key).Nodup ∧ (o.memberships.map Membership.key).Nodup ∧
    (∀ m ∈ o.memberships, m.batchId ∈ s.batchIds ∧ ∃ r ∈ o.source, r.key = m.key) ∧
    (∀ r ∈ o.source, ∃ m ∈ o.memberships, m.key = r.key)

def ClosedPrefix (s : Seal) (o : Observation) : Prop :=
  SealValid s ∧ o.targets = [s.target] ∧ BatchSetExact s o ∧ MembershipExact s o ∧
    (∀ r ∈ o.source, sourceValid s.profile r = true) ∧
    (∀ m ∈ o.memberships, keyValid s.profile m.key = true)

private def decMem [DecidableEq α] (a : α) : (xs : List α) → Decidable (a ∈ xs)
  | [] => isFalse fun h => nomatch h
  | b :: bs =>
    match decEq a b with
    | isTrue h => isTrue (h ▸ List.Mem.head bs)
    | isFalse neq =>
      match decMem a bs with
      | isTrue h => isTrue (.tail b h)
      | isFalse absent => isFalse (fun h => by
        cases h with
        | head => exact neq rfl
        | tail _ h => exact absent h)

local instance (priority := high) [DecidableEq α] (a : α) (xs : List α) :
    Decidable (a ∈ xs) := decMem a xs

private instance (s : Seal) (o : Observation) : Decidable (ClosedPrefix s o) := by
  unfold ClosedPrefix SealValid BatchSetExact MembershipExact
  infer_instance

def nativeRows (o : Observation) (id : Int) : List SourceRow :=
  let assigned := o.memberships.filter (fun m => m.batchId == id)
  o.source.filter (fun r => decide (∃ m ∈ assigned, m.key = r.key))

private def quote (s : String) : String := (Json.str s).compress

private def rowBytes (r : SourceRow) : String :=
  "{\"actor_role\":" ++ quote r.actor ++ ",\"agreement_id\":" ++ quote r.key.agreement ++
    ",\"event\":" ++ quote r.key.event ++ ",\"message_key\":" ++ quote r.key.message ++
    ",\"message_sha256\":" ++ quote r.digest ++ ",\"occurred_at\":" ++ quote r.stamp ++
    ",\"tenant_id\":" ++ quote r.key.tenant ++ "}"

private def rowLE (a b : SourceRow) : Bool :=
  let key r := (r.tenant, r.agreement, r.message, r.event)
  compare (key a.key) (key b.key) != .gt

private def insertRow (r : SourceRow) : List SourceRow → List SourceRow
  | [] => [r]
  | s :: ss => if rowLE r s then r :: s :: ss else s :: insertRow r ss

def batchBytes (id : Int) (rows : List SourceRow) : String :=
  "{\"batchId\":" ++ toString id ++ ",\"records\":[" ++
    String.intercalate "," ((rows.foldr insertRow []).map rowBytes) ++ "]}\n"

def BatchEvidence (hash : Digest) (o : Observation) (id : Int) (b : BatchMetadata) : Prop :=
  let rows := nativeRows o id
  let raw := batchBytes id rows
  b.batchId = id ∧ 1 ≤ rows.length ∧ rows.length ≤ 100 ∧
    b.size = raw.utf8ByteSize ∧ b.size < 64 * 1024 ∧ fixedHex 64 b.sha256 = true ∧
    hash raw = some b.sha256 ∧
    ∃ a ∈ o.batches, a.batchId = id ∧ a.recordsMatch = true ∧ a.verifiedSha256 = some b.sha256

private instance (hash : Digest) (o : Observation) (id : Int) (b : BatchMetadata) :
    Decidable (BatchEvidence hash o id b) := by
  unfold BatchEvidence
  infer_instance

private def buildBatch (hash : Digest) (o : Observation) (id : Int) : Option BatchMetadata :=
  let raw := batchBytes id (nativeRows o id)
  match hash raw with
  | none => none
  | some sha =>
    let b : BatchMetadata := ⟨id, raw.utf8ByteSize, sha⟩
    if BatchEvidence hash o id b then some b else none

private def buildBatches (hash : Digest) (o : Observation) : List Int → Option (List BatchMetadata)
  | [] => some []
  | id :: ids => do
    let b ← buildBatch hash o id
    let bs ← buildBatches hash o ids
    pure (b :: bs)

def issue (hash : Digest) (s : Seal) (o : Observation) : Option Checkpoint :=
  if ClosedPrefix s o then
    (buildBatches hash o s.batchIds).map (fun bs => ⟨s.target, bs⟩)
  else none

inductive Rebuilt (hash : Digest) (o : Observation) :
    List Int → List BatchMetadata → Prop where
  | nil : Rebuilt hash o [] []
  | cons {id ids b bs} : BatchEvidence hash o id b → Rebuilt hash o ids bs →
      Rebuilt hash o (id :: ids) (b :: bs)

private theorem buildBatch_iff (hash : Digest) (o : Observation) (id : Int) (b : BatchMetadata) :
    buildBatch hash o id = some b ↔ BatchEvidence hash o id b := by
  constructor
  · intro h
    unfold buildBatch at h
    dsimp only at h
    split at h
    · cases h
    · split at h
      next ok => cases h; exact ok
      next _ => cases h
  · intro h
    obtain ⟨hid, n, max, size, bytes, hex, digest, attested⟩ := h
    cases b with
    | mk bid len sha =>
      change bid = id at hid
      subst bid
      change len = (batchBytes id (nativeRows o id)).utf8ByteSize at size
      subst len
      unfold buildBatch
      dsimp only
      rw [digest]
      dsimp only
      rw [if_pos]
      exact ⟨rfl, n, max, rfl, bytes, hex, digest, attested⟩

private theorem buildBatches_iff (hash : Digest) (o : Observation) (ids : List Int)
    (bs : List BatchMetadata) :
    buildBatches hash o ids = some bs ↔ Rebuilt hash o ids bs := by
  induction ids generalizing bs with
  | nil =>
    exact ⟨(fun h => by cases h; exact .nil), (fun h => by cases h; rfl)⟩
  | cons id ids ih =>
    constructor
    · intro h
      cases hi : buildBatch hash o id with
      | none => rw [buildBatches, hi] at h; cases h
      | some b =>
        cases ht : buildBatches hash o ids with
        | none =>
          rw [buildBatches, hi] at h
          change (buildBatches hash o ids >>= _) = some bs at h
          rw [ht] at h
          cases h
        | some tail =>
          rw [buildBatches, hi] at h
          change (buildBatches hash o ids >>= _) = some bs at h
          rw [ht] at h
          cases h
          exact .cons ((buildBatch_iff _ _ _ _).mp hi) ((ih _).mp ht)
    · intro h
      cases h with
      | cons head tail =>
        rw [buildBatches, (buildBatch_iff _ _ _ _).mpr head]
        change (buildBatches hash o ids >>= _) = _
        rw [(ih _).mpr tail]
        rfl

theorem issue_iff (hash : Digest) (s : Seal) (o : Observation) (out : Checkpoint) :
    issue hash s o = some out ↔
      ClosedPrefix s o ∧ out.target = s.target ∧ Rebuilt hash o s.batchIds out.batches := by
  constructor
  · intro h
    unfold issue at h
    split at h
    next closed =>
      cases built : buildBatches hash o s.batchIds with
      | none => rw [built] at h; cases h
      | some batches =>
        rw [built] at h
        cases h
        exact ⟨closed, rfl, (buildBatches_iff _ _ _ _).mp built⟩
    next _ => cases h
  · intro ⟨closed, target, batches⟩
    cases out with
    | mk actual outBatches =>
      change actual = s.target at target
      subst actual
      rw [issue, if_pos closed, (buildBatches_iff _ _ _ _).mpr batches]
      rfl

private theorem Rebuilt.ids {hash : Digest} {o : Observation} {ids : List Int} {bs : List BatchMetadata}
    (h : Rebuilt hash o ids bs) : bs.map BatchMetadata.batchId = ids := by
  induction h with
  | nil => rfl
  | cons hb _ ih =>
    change _ :: _ = _
    rw [hb.1, ih]

theorem issued_exact_scope (hash : Digest) (s : Seal) (o : Observation) (out : Checkpoint)
    (h : issue hash s o = some out) :
    o.targets = [s.target] ∧ out.target = s.target ∧ out.batches.map BatchMetadata.batchId = s.batchIds ∧
      (o.batches.map Attestation.batchId).Nodup ∧
      (∀ id, id ∈ s.batchIds ↔ ∃ b ∈ o.batches, b.batchId = id) := by
  obtain ⟨⟨_, target, rows, _⟩, bound, rebuilt⟩ := (issue_iff _ _ _ _).mp h
  exact ⟨target, bound, rebuilt.ids, rows.2.1, fun id =>
    ⟨rows.2.2.2 id, fun ⟨b, mem, eq⟩ => eq ▸ rows.2.2.1 b mem⟩⟩

theorem issued_exact_membership (hash : Digest) (s : Seal) (o : Observation) (out : Checkpoint)
    (h : issue hash s o = some out) :
    o.source.length = s.sourceEvents ∧ o.memberships.length = s.sourceEvents ∧
      (o.source.map SourceRow.key).Nodup ∧ (o.memberships.map Membership.key).Nodup ∧
      (∀ m ∈ o.memberships, m.batchId ∈ s.batchIds) ∧
      (∀ k, (∃ r ∈ o.source, r.key = k) ↔ ∃ m ∈ o.memberships, m.key = k) := by
  obtain ⟨sourceCount, memberCount, uniqueSource, uniqueMember, fromMember, fromSource⟩ :=
    ((issue_iff _ _ _ _).mp h).1.2.2.2.1
  refine ⟨sourceCount, memberCount, uniqueSource, uniqueMember, fun m hm => (fromMember m hm).1, ?_⟩
  intro k
  constructor
  · intro ⟨r, hr, key⟩
    obtain ⟨m, hm, same⟩ := fromSource r hr
    exact ⟨m, hm, same.trans key⟩
  · intro ⟨m, hm, key⟩
    obtain ⟨r, hr, same⟩ := (fromMember m hm).2
    exact ⟨r, hr, same.trans key⟩

private theorem Rebuilt.evidence {hash : Digest} {o : Observation} {ids : List Int}
    {bs : List BatchMetadata} (h : Rebuilt hash o ids bs) :
    ∀ b ∈ bs, BatchEvidence hash o b.batchId b := by
  induction h with
  | nil => intro _ hb; cases hb
  | cons head _ ih =>
    intro _ hm
    cases hm with
    | head => exact head.1 ▸ head
    | tail _ h => exact ih _ h

theorem issued_batch_evidence (hash : Digest) (s : Seal) (o : Observation) (out : Checkpoint)
    (h : issue hash s o = some out) :
    ∀ b ∈ out.batches,
      let rows := nativeRows o b.batchId
      let raw := batchBytes b.batchId rows
      1 ≤ rows.length ∧ rows.length ≤ 100 ∧ b.size = raw.utf8ByteSize ∧ b.size < 64 * 1024 ∧
        hash raw = some b.sha256 ∧
        ∃ a ∈ o.batches, a.batchId = b.batchId ∧ a.recordsMatch = true ∧ a.verifiedSha256 = some b.sha256 := by
  intro b hb
  obtain ⟨_, lo, hi, size, bound, _, digest, attested⟩ :=
    ((issue_iff _ _ _ _).mp h).2.2.evidence b hb
  exact ⟨lo, hi, size, bound, digest, attested⟩

private theorem emptyAppend {α : Type} (xs ys : List α)
    (same : (xs ++ ys).length = xs.length) : ys = [] := by
  induction xs with
  | nil => exact List.length_eq_zero_iff.mp same
  | cons x xs ih => exact ih (Nat.succ.inj same)

theorem issue_rejects_extended_prefix (hash : Digest) (s : Seal) (o : Observation) (out : Checkpoint)
    (batches : List Attestation) (source : List SourceRow) (members : List Membership)
    (h : issue hash s o = some out) (later : batches ≠ [] ∨ source ≠ [] ∨ members ≠ []) :
    issue hash s { o with
      batches := o.batches ++ batches
      source := o.source ++ source
      memberships := o.memberships ++ members } = none := by
  have old := ((issue_iff _ _ _ _).mp h).1
  generalize hx : issue hash s { o with
    batches := o.batches ++ batches
    source := o.source ++ source
    memberships := o.memberships ++ members } = result
  cases result with
  | none => rfl
  | some newOut =>
    have new := ((issue_iff _ _ _ _).mp hx).1
    have noAppend {α : Type} (xs ys : List α) (n : Nat)
        (hl : xs.length = n) (he : (xs ++ ys).length = n) : ys = [] := by
      exact emptyAppend xs ys (he.trans hl.symm)
    cases later with
    | inl appended =>
      exact False.elim (appended (noAppend _ _ _ old.2.2.1.1 new.2.2.1.1))
    | inr nw =>
      cases nw with
      | inl appended =>
        exact False.elim (appended (noAppend _ _ _ old.2.2.2.1.1 new.2.2.2.1.1))
      | inr appended =>
        exact False.elim (appended (noAppend _ _ _ old.2.2.2.1.2.1 new.2.2.2.1.2.1))

def checkpointBytes (checkpoint : Checkpoint) : String :=
  let entry b := "{\"batchId\":" ++ toString b.batchId ++ ",\"sha256\":" ++ quote b.sha256 ++
    ",\"size\":" ++ toString b.size ++ "}"
  "{\"batches\":[" ++ String.intercalate "," (checkpoint.batches.map entry) ++
    "],\"schemaVersion\":1,\"target\":{\"account\":" ++ quote checkpoint.target.account ++
    ",\"ledgerId\":" ++ quote checkpoint.target.ledgerId ++ "}}\n"

private def expectFields (j : Json) (names : List String) : Except String Unit := do
  let object ← j.getObj?
  unless object.fold (init := 0) (fun n _ _ => n + 1) == names.length do throw "wrong fields"
  for name in names do
    let _ ← j.getObjVal? name

private def version1 (j : Json) (fields : List String) : Except String Unit := do
  expectFields j ("schemaVersion" :: fields)
  unless (← (← j.getObjVal? "schemaVersion").getInt?) == 1 do throw "wrong version"

private def field (j : Json) (name : String) : Except String String :=
  (j.getObjVal? name).bind Json.getStr?

private def listField (j : Json) (name : String) (parse : Json → Except String α) :
    Except String (List α) := do
  (← (← j.getObjVal? name).getArr?).toList.mapM parse

private def parseTarget (j : Json) : Except String Target := do
  expectFields j ["account", "ledgerId"]
  return ⟨← field j "account", ← field j "ledgerId"⟩

private def parseSeal (j : Json) : Except String Seal := do
  version1 j ["target", "profile", "batchIds", "sourceEvents"]
  return ⟨← parseTarget (← j.getObjVal? "target"), ← field j "profile",
    ← listField j "batchIds" Json.getInt?, ← (← j.getObjVal? "sourceEvents").getNat?⟩

private def keyFields := ["tenant_id", "agreement_id", "message_key", "event"]

private def parseKey (j : Json) : Except String EventKey := do
  return ⟨← field j "tenant_id", ← field j "agreement_id", ← field j "message_key", ← field j "event"⟩

private def parseSource (j : Json) : Except String SourceRow := do
  expectFields j (keyFields ++ ["actor_role", "message_sha256", "occurred_at"])
  return ⟨← parseKey j, ← field j "actor_role", ← field j "message_sha256", ← field j "occurred_at"⟩

private def parseMember (j : Json) : Except String Membership := do
  expectFields j (keyFields ++ ["batchId"])
  return ⟨← parseKey j, ← (← j.getObjVal? "batchId").getInt?⟩

private def parseAttestation (j : Json) : Except String Attestation := do
  expectFields j ["batchId", "verifiedSha256", "recordsMatch"]
  let sha ← j.getObjVal? "verifiedSha256"
  let digest ← match sha with
    | .null => pure none
    | _ => some <$> sha.getStr?
  return ⟨← (← j.getObjVal? "batchId").getInt?, digest, ← (← j.getObjVal? "recordsMatch").getBool?⟩

private def parseObservation (j : Json) : Except String Observation := do
  version1 j ["targets", "batches", "source", "memberships"]
  return ⟨← listField j "targets" parseTarget, ← listField j "batches" parseAttestation,
    ← listField j "source" parseSource, ← listField j "memberships" parseMember⟩

private def runCase (j : Json) : Except String (Option String) := do
  let s ← parseSeal (← j.getObjVal? "seal")
  let o ← parseObservation (← j.getObjVal? "observation")
  let hashes ← (← j.getObjVal? "digests").getObj?
  let hash raw := (hashes.find compare raw).bind (fun j => j.getStr?.toOption)
  return (issue hash s o).map checkpointBytes

end LocalAuditCheckpoint

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    let answer := (Lean.Json.parse line >>= LocalAuditCheckpoint.runCase).toOption.bind id
    stdout.putStrLn (Lean.toJson answer).compress
