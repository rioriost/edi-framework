import Lean

namespace LocalCredentialExpiry

open Lean

/- Offline decision in labs/p3/secret-rotation/scripts/check_certificate_expiry.py.
   Timestamps are parsed UTC seconds. DER length, SHA-256 and the public leaf/date
   extraction result are inputs, not a proof of parsing, hashing, trusted time,
   TLS presentation, CA authenticity, revocation or live Key Vault state. -/

structure ExpiryRequest where
  expectedPin : String
  observedAt : Int
  asOf : Int
  warnDays : Int
  maxAgeHours : Int
  deriving FromJson

structure LeafDates where
  notBefore : Int
  notAfter : Int
  deriving FromJson

inductive LeafDetails where
  | malformed
  | notLeaf
  | opensslUnavailable
  | dates (value : LeafDates)
  deriving FromJson

structure CapturedDer where
  byteCount : Nat
  digest : String
  details : LeafDetails
  deriving FromJson

inductive Intake where
  | unreadable
  | malformed
  | der (data : CapturedDer)
  deriving FromJson

inductive Rejection where
  | invalidArguments
  | invalidPin
  | futureObservation
  | staleObservation
  | unreadableCertificate
  | malformedCertificate
  | pinMismatch
  | notLeaf
  | opensslUnavailable
  | unusableValidity

private def asciiHex (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f') || ('A' ≤ c && c ≤ 'F')

def pinSyntax (pin : String) : Bool := pin.utf8ByteSize == 64 && pin.toList.all asciiHex

def pinChars (pin : String) : List Char := pin.toList.map Char.toLower

def RequestBounds (x : ExpiryRequest) : Prop :=
  (1 ≤ x.warnDays ∧ 1 ≤ x.maxAgeHours) ∧ pinSyntax x.expectedPin = true ∧
    x.observedAt ≤ x.asOf ∧ x.asOf - x.observedAt ≤ x.maxAgeHours * 3600

def checkRequest (x : ExpiryRequest) : Except Rejection Unit :=
  if 1 ≤ x.warnDays ∧ 1 ≤ x.maxAgeHours then
    if pinSyntax x.expectedPin = true then
      if x.observedAt ≤ x.asOf then
        if x.asOf - x.observedAt ≤ x.maxAgeHours * 3600 then .ok ()
        else .error .staleObservation
      else .error .futureObservation
    else .error .invalidPin
  else .error .invalidArguments

private theorem guard_iff (p : Prop) [Decidable p] (reason : Rejection)
    (next : Except Rejection α) (v : α) :
    (if p then next else .error reason) = .ok v ↔ p ∧ next = .ok v := by
  by_cases h : p
  · rw [if_pos h]
    exact ⟨fun accepted => ⟨h, accepted⟩, And.right⟩
  · rw [if_neg h]
    exact ⟨(fun invalid => by cases invalid), fun impossible => False.elim (h impossible.1)⟩

private theorem and_right_iff {p q r : Prop} (h : q ↔ r) : p ∧ q ↔ p ∧ r :=
  ⟨fun a => ⟨a.1, h.mp a.2⟩, fun a => ⟨a.1, h.mpr a.2⟩⟩

private theorem check_request_iff (x : ExpiryRequest) :
    checkRequest x = .ok () ↔ RequestBounds x := by
  unfold checkRequest RequestBounds
  refine (guard_iff _ _ _ _).trans (and_right_iff ?_)
  refine (guard_iff _ _ _ _).trans (and_right_iff ?_)
  refine (guard_iff _ _ _ _).trans (and_right_iff ?_)
  exact (guard_iff _ _ _ _).trans ⟨And.left, fun h => ⟨h, rfl⟩⟩

theorem stale_observation_iff (x : ExpiryRequest) :
    checkRequest x = .error .staleObservation ↔
      (1 ≤ x.warnDays ∧ 1 ≤ x.maxAgeHours) ∧ pinSyntax x.expectedPin = true ∧
      x.observedAt ≤ x.asOf ∧ ¬ x.asOf - x.observedAt ≤ x.maxAgeHours * 3600 := by
  unfold checkRequest
  split
  next options =>
    split
    next pin =>
      split
      next clock =>
        split
        next age => exact ⟨(fun h => by cases h), fun h => False.elim (h.2.2.2 age)⟩
        next age => exact ⟨fun _ => ⟨options, pin, clock, age⟩, fun _ => rfl⟩
      next clock => exact ⟨(fun h => by cases h), fun h => False.elim (clock h.2.2.1)⟩
    next pin => exact ⟨(fun h => by cases h), fun h => False.elim (pin h.2.1)⟩
  next options => exact ⟨(fun h => by cases h), fun h => False.elim (options h.1)⟩

private def extractDates : LeafDetails → Except Rejection LeafDates
  | .malformed => .error .malformedCertificate
  | .notLeaf => .error .notLeaf
  | .opensslUnavailable => .error .opensslUnavailable
  | .dates dates => .ok dates

def pinnedDates (pin : String) : Intake → Except Rejection LeafDates
  | .unreadable => .error .unreadableCertificate
  | .malformed => .error .malformedCertificate
  | .der der =>
    if 0 < der.byteCount ∧ der.byteCount ≤ 32768 then
      if der.digest.toList = pinChars pin then extractDates der.details
      else .error .pinMismatch
    else .error .malformedCertificate

def PinnedLeaf (pin : String) (evidence : Intake) (dates : LeafDates) : Prop :=
  ∃ der : CapturedDer, evidence = .der der ∧ (0 < der.byteCount ∧ der.byteCount ≤ 32768) ∧
    der.digest.toList = pinChars pin ∧ der.details = .dates dates

private theorem extract_dates_iff (details : LeafDetails) (dates : LeafDates) :
    extractDates details = .ok dates ↔ details = .dates dates := by
  cases details with
  | dates value =>
    exact ⟨fun h => congrArg LeafDetails.dates (Except.ok.inj h),
      fun h => congrArg (Except.ok (ε := Rejection)) (LeafDetails.dates.inj h)⟩
  | _ => exact ⟨(fun h => by cases h), (fun h => by cases h)⟩

theorem pinned_dates_iff (pin : String) (evidence : Intake) (dates : LeafDates) :
    pinnedDates pin evidence = .ok dates ↔ PinnedLeaf pin evidence dates := by
  cases evidence with
  | der der =>
    have guards : pinnedDates pin (.der der) = .ok dates ↔
        (0 < der.byteCount ∧ der.byteCount ≤ 32768) ∧ der.digest.toList = pinChars pin ∧
          der.details = .dates dates :=
      (guard_iff _ _ _ _).trans (and_right_iff ((guard_iff _ _ _ _).trans
        (and_right_iff (extract_dates_iff _ _))))
    exact guards.trans ⟨fun h => ⟨der, rfl, h⟩, fun ⟨_, eq, h⟩ => by cases eq; exact h⟩
  | _ => exact ⟨(fun h => by cases h), (fun ⟨_, h, _⟩ => by cases h)⟩

def expiryDates (x : ExpiryRequest) (evidence : Intake) : Except Rejection LeafDates := do
  checkRequest x
  let dates ← pinnedDates x.expectedPin evidence
  if dates.notBefore < dates.notAfter ∧ dates.notBefore ≤ x.observedAt then .ok dates
  else .error .unusableValidity

private theorem bind_iff (input : Except Rejection α) (f : α → Except Rejection β) (out : β) :
    (input >>= f) = .ok out ↔ ∃ a, input = .ok a ∧ f a = .ok out := by
  cases input with
  | error _ => exact ⟨(fun h => by cases h), (fun ⟨_, h, _⟩ => by cases h)⟩
  | ok a => exact ⟨fun h => ⟨a, rfl, h⟩, fun ⟨_, h, out⟩ => by cases h; exact out⟩

theorem expiry_admissible_iff (x : ExpiryRequest) (evidence : Intake) (dates : LeafDates) :
    expiryDates x evidence = .ok dates ↔
      RequestBounds x ∧ PinnedLeaf x.expectedPin evidence dates ∧
        dates.notBefore < dates.notAfter ∧ dates.notBefore ≤ x.observedAt := by
  constructor
  · intro accepted
    have ⟨_, req, checked⟩ := (bind_iff _ _ _).mp accepted
    have ⟨leaf, pinned, checked⟩ := (bind_iff _ _ _).mp checked
    have ⟨period, eq⟩ := (guard_iff _ _ _ _).mp checked
    cases Except.ok.inj eq
    exact ⟨(check_request_iff x).mp req, (pinned_dates_iff _ _ _).mp pinned, period⟩
  · intro ⟨req, pinned, period⟩
    exact (bind_iff _ _ _).mpr ⟨(), (check_request_iff x).mpr req,
      (bind_iff _ _ _).mpr ⟨dates, (pinned_dates_iff _ _ _).mpr pinned,
        (guard_iff _ _ _ _).mpr ⟨period, rfl⟩⟩⟩

inductive ExpiryStatus where
  | ok
  | near
  | overdue

structure ExpiryDecision where
  status : ExpiryStatus
  notAfter : Int

def ExpiryWindow (x : ExpiryRequest) (notAfter : Int) : ExpiryStatus → Prop
  | .ok => ¬ notAfter ≤ x.asOf ∧ ¬ notAfter ≤ x.asOf + x.warnDays * 86400
  | .near => ¬ notAfter ≤ x.asOf ∧ notAfter ≤ x.asOf + x.warnDays * 86400
  | .overdue => notAfter ≤ x.asOf

private def classify (x : ExpiryRequest) (notAfter : Int) : ExpiryStatus :=
  if notAfter ≤ x.asOf then .overdue
  else if notAfter ≤ x.asOf + x.warnDays * 86400 then .near
  else .ok

private theorem classify_iff (x : ExpiryRequest) (notAfter : Int) (s : ExpiryStatus) :
    classify x notAfter = s ↔ ExpiryWindow x notAfter s := by
  cases s with
  | ok =>
    unfold classify ExpiryWindow
    split
    next expired => exact ⟨(fun h => by cases h), fun h => False.elim (h.1 expired)⟩
    next openPeriod =>
      split
      next near => exact ⟨(fun h => by cases h), fun h => False.elim (h.2 near)⟩
      next far => exact ⟨fun _ => ⟨openPeriod, far⟩, fun _ => rfl⟩
  | near =>
    unfold classify ExpiryWindow
    split
    next expired => exact ⟨(fun h => by cases h), fun h => False.elim (h.1 expired)⟩
    next openPeriod =>
      split
      next near => exact ⟨fun _ => ⟨openPeriod, near⟩, fun _ => rfl⟩
      next far => exact ⟨(fun h => by cases h), fun h => False.elim (far h.2)⟩
  | overdue =>
    unfold classify ExpiryWindow
    split
    next expired => exact ⟨fun _ => expired, fun _ => rfl⟩
    next openPeriod =>
      refine ⟨?_, fun h => False.elim (openPeriod h)⟩
      split <;> intro h <;> cases h

def decideExpiry (x : ExpiryRequest) (evidence : Intake) : Except Rejection ExpiryDecision := do
  let dates ← expiryDates x evidence
  return ⟨classify x dates.notAfter, dates.notAfter⟩

theorem expiry_decision_iff (x : ExpiryRequest) (evidence : Intake) (result : ExpiryDecision) :
    decideExpiry x evidence = .ok result ↔
      ∃ dates : LeafDates, RequestBounds x ∧ PinnedLeaf x.expectedPin evidence dates ∧
        dates.notBefore < dates.notAfter ∧ dates.notBefore ≤ x.observedAt ∧
        result.notAfter = dates.notAfter ∧ ExpiryWindow x result.notAfter result.status := by
  constructor
  · intro accepted
    have ⟨dates, usable, eq⟩ := (bind_iff _ _ _).mp accepted
    have ⟨req, pinned, before, observed⟩ := (expiry_admissible_iff _ _ _).mp usable
    cases Except.ok.inj eq
    exact ⟨dates, req, pinned, before, observed, rfl, (classify_iff _ _ _).mp rfl⟩
  · intro ⟨dates, req, pinned, before, observed, deadline, window⟩
    have usable := (expiry_admissible_iff _ _ _).mpr ⟨req, pinned, before, observed⟩
    have status := (classify_iff _ _ _).mpr window
    refine (bind_iff _ _ _).mpr ⟨dates, usable, ?_⟩
    cases result with
    | mk s notAfter =>
      change notAfter = dates.notAfter at deadline
      change classify x notAfter = s at status
      cases deadline
      cases status
      rfl

private def Rejection.reason : Rejection → String
  | .invalidArguments => "invalid_arguments"
  | .invalidPin => "invalid_pin"
  | .futureObservation => "future_observation"
  | .staleObservation => "stale_observation"
  | .unreadableCertificate => "unreadable_certificate"
  | .malformedCertificate => "malformed_certificate"
  | .pinMismatch => "pin_mismatch"
  | .notLeaf => "not_a_leaf"
  | .opensslUnavailable => "openssl_unavailable"
  | .unusableValidity => "unusable_validity"

private def ExpiryStatus.codeAndMarker : ExpiryStatus → Nat × String
  | .ok => (0, "OK")
  | .near => (1, "NEAR")
  | .overdue => (2, "OVERDUE")

private structure Input where
  request : ExpiryRequest
  intake : Intake
  deriving FromJson

private structure Output where
  code : Nat
  marker : String
  reason : Option String
  notAfter : Option Int
  deriving ToJson

private def execute (query : Json) : Except String Json := do
  let input : Input ← fromJson? query
  let output : Output := match decideExpiry input.request input.intake with
    | .error failure => ⟨3, "P3_CERTIFICATE_EXPIRY_INVALID", some failure.reason, none⟩
    | .ok r =>
      let (code, marker) := r.status.codeAndMarker
      ⟨code, "P3_CERTIFICATE_EXPIRY_" ++ marker, none, some r.notAfter⟩
  return toJson output

end LocalCredentialExpiry

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat
    let line ← stdin.getLine
    if line.isEmpty then break
    match Lean.Json.parse line >>= LocalCredentialExpiry.execute with
    | .ok result => stdout.putStrLn result.compress
    | .error reason => throw (IO.userError reason)
