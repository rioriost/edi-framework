import Std

/- Deterministic P4 API contracts. Agreement authentication, network and database fences,
   and ledger/hash computation are inputs, not simulated effects. Route numbers and parked
   counts use Nat with checked u64 and configurable usize bounds, respectively.
   The trace adapter assigns finite labels to otherwise opaque identities and digests. -/
namespace LocalProtocol

inductive Failure where
  | staleAttempt | ackConflict | unsafeResend
  | unknownAgreement | unavailable | staleEpoch | invalidPhase | inFlight | incompleteFence
  | alreadyRegistered | epochExhausted | parkedOverflow
  | deltaMismatch | envelopeTooLarge | rateLimited
  deriving DecidableEq

private def maxU64 : Nat := 18446744073709551615

def maxTransportAttempt : Nat := maxU64
def maxRoutingEpoch : Nat := maxU64

inductive DeliveryPhase where
  | queued | sending | confirmed | unknown | retryable | deadLetter
  deriving DecidableEq

structure Delivery where
  idempotent : Bool
  attempt : Nat := 1
  phase : DeliveryPhase := .sending
  mdn : Option Bool := none
  functional : Option Bool := none
  business : Option Bool := none

inductive DeliveryCommand where
  | uncertain | resend (authorized : Bool) | start
  | mdn (attempt : Nat) (accepted : Bool)
  | contrl (accepted : Bool) | x12Functional (accepted : Bool)
  | ordrsp (accepted : Bool) | x12Business (accepted : Bool)

def downstreamPending (s : Delivery) : Prop :=
  s.functional = none ∧ s.business = none

instance (s : Delivery) : Decidable (downstreamPending s) :=
  inferInstanceAs (Decidable (s.functional = none ∧ s.business = none))

def resendAllowed (s : Delivery) (authorized : Bool) : Prop :=
  downstreamPending s ∧
    (s.phase = .retryable ∨ (s.phase = .unknown ∧ (s.idempotent || authorized) = true))

instance (s : Delivery) (authorized : Bool) : Decidable (resendAllowed s authorized) :=
  inferInstanceAs (Decidable
    (downstreamPending s ∧
      (s.phase = .retryable ∨ (s.phase = .unknown ∧ (s.idempotent || authorized) = true))))

private def confirmFromDownstream : DeliveryPhase → DeliveryPhase
  | .deadLetter => .deadLetter
  | _ => .confirmed

private def conflicting (recorded : Option Bool) (arriving : Bool) : Bool :=
  match recorded with
  | none => false
  | some previous => previous != arriving

-- A successful retry start returns its new attempt; other successful operations return none.
def deliveryStep (s : Delivery) : DeliveryCommand → Except Failure (Option Nat) × Delivery
  | .uncertain =>
    (.ok none, if s.phase = .sending ∧ downstreamPending s then { s with phase := .unknown } else s)
  | .resend authorized =>
    if resendAllowed s authorized then (.ok none, { s with phase := .queued })
    else (.error .unsafeResend, s)
  | .start =>
    if s.phase = .queued ∧ downstreamPending s ∧ s.attempt < maxTransportAttempt then
      (.ok (some (s.attempt + 1)), { s with
        phase := .sending, attempt := s.attempt + 1, mdn := none })
    else (.error .unsafeResend, s)
  | .mdn attempt accepted =>
    if attempt = s.attempt then
      match s.mdn with
      | some previous => (if previous = accepted then .ok none else .error .ackConflict, s)
      | none =>
        if accepted then (.ok none, { s with mdn := some true, phase := .confirmed })
        else if downstreamPending s then
          (.ok none, { s with
            mdn := some false
            phase := if s.phase = .queued then .queued else .retryable })
        else (.error .ackConflict, s)
    else (.error .staleAttempt, s)
  | .contrl accepted | .x12Functional accepted =>
    if conflicting s.functional accepted then (.error .ackConflict, s)
    else (.ok none, { s with functional := some accepted, phase := confirmFromDownstream s.phase })
  | .ordrsp accepted | .x12Business accepted =>
    if conflicting s.business accepted then (.error .ackConflict, s)
    else (.ok none, { s with business := some accepted, phase := confirmFromDownstream s.phase })

theorem unknown_resend_requires_authority (s : Delivery) (authorized : Bool)
    (unknown : s.phase = .unknown) :
    (deliveryStep s (.resend authorized)).1 = .ok none ↔
      downstreamPending s ∧ (s.idempotent || authorized) = true := by
  have allowed : resendAllowed s authorized ↔
      downstreamPending s ∧ (s.idempotent || authorized) = true := by
    refine ⟨?_, ?_⟩
    · rintro ⟨pending, retryable | ⟨_, proof⟩⟩
      · have impossible : DeliveryPhase.unknown = .retryable := unknown.symm.trans retryable
        cases impossible
      · exact ⟨pending, proof⟩
    · rintro ⟨pending, proof⟩
      exact ⟨pending, Or.inr ⟨unknown, proof⟩⟩
  dsimp only [deliveryStep]
  split
  · rename_i h
    exact ⟨fun _ => allowed.mp h, fun _ => rfl⟩
  · rename_i h
    exact ⟨(fun impossible => by cases impossible), fun proof => False.elim (h (allowed.mpr proof))⟩

theorem downstream_ack_blocks_resend (s : Delivery) (authorized : Bool)
    (acknowledged : ¬ downstreamPending s) :
    deliveryStep s (.resend authorized) = (.error .unsafeResend, s) := by
  dsimp only [deliveryStep]
  exact if_neg (fun h => acknowledged h.1)

theorem stale_mdn_preserves_delivery (s : Delivery) (attempt : Nat) (accepted : Bool)
    (stale : attempt ≠ s.attempt) :
    deliveryStep s (.mdn attempt accepted) = (.error .staleAttempt, s) := by
  dsimp only [deliveryStep]
  exact if_neg stale

theorem retry_start_advances_attempt (s : Delivery) (issued : Nat)
    (started : (deliveryStep s .start).1 = .ok (some issued)) :
    s.phase = .queued ∧ downstreamPending s ∧ s.attempt < maxTransportAttempt ∧
      issued = s.attempt + 1 ∧
      (deliveryStep s .start).2 =
        { s with phase := .sending, attempt := issued, mdn := none } := by
  dsimp only [deliveryStep] at started ⊢
  by_cases h : s.phase = .queued ∧ downstreamPending s ∧ s.attempt < maxTransportAttempt
  · rw [if_pos h] at started ⊢
    have issuedEq := Option.some.inj (Except.ok.inj started)
    subst issued
    exact ⟨h.1, h.2.1, h.2.2, rfl, rfl⟩
  · rw [if_neg h] at started
    cases started

theorem downstream_ack_preserves_other_axes (s : Delivery) (accepted : Bool) :
    let f := (deliveryStep s (.contrl accepted)).2
    let b := (deliveryStep s (.ordrsp accepted)).2
    (f.business = s.business ∧ f.mdn = s.mdn ∧ f.attempt = s.attempt) ∧
      (b.functional = s.functional ∧ b.mdn = s.mdn ∧ b.attempt = s.attempt) := by
  refine ⟨?_, ?_⟩
  · dsimp only [deliveryStep]
    split <;> exact ⟨rfl, rfl, rfl⟩
  · dsimp only [deliveryStep]
    split <;> exact ⟨rfl, rfl, rfl⟩

theorem downstream_ack_confirms_and_blocks_retry (s : Delivery) (command : DeliveryCommand)
    (accepted : Bool)
    (downstream : command = .contrl accepted ∨ command = .x12Functional accepted ∨
      command = .ordrsp accepted ∨ command = .x12Business accepted)
    (live : s.phase ≠ .deadLetter) (ack : (deliveryStep s command).1 = .ok none) :
    let next := (deliveryStep s command).2
    next.phase = .confirmed ∧
      ∀ authorized, deliveryStep next (.resend authorized) = (.error .unsafeResend, next) := by
  suffices post : (deliveryStep s command).2.phase = .confirmed ∧
      ¬ downstreamPending (deliveryStep s command).2 from
    ⟨post.1, fun authorized => downstream_ack_blocks_resend _ authorized post.2⟩
  have confirmed : confirmFromDownstream s.phase = .confirmed := by
    cases phase : s.phase <;> first | rfl | exact False.elim (live phase)
  rcases downstream with eq | eq | eq | eq <;> subst command <;>
    dsimp only [deliveryStep] at ack ⊢ <;> split
  all_goals
    first
    | rename_i conflict
      rw [if_pos conflict] at ack
      cases ack
    | refine ⟨confirmed, ?_⟩
      intro pending
      first | exact Option.noConfusion pending.1 | exact Option.noConfusion pending.2

inductive Tenant where
  | a | b
  deriving DecidableEq

inductive MigrationPhase where
  | active | ingressStopped | drained | sourceFenced | deltaVerified | cutOver
  deriving DecidableEq

structure Route where
  active : Nat
  epoch : Nat
  target : Option Nat := none
  phase : MigrationPhase := .active
  inFlight : Nat := 0
  parked : Nat := 0
  dbFence : Bool := false
  egressFence : Bool := false
  digest : Option Nat := none

structure RouteSlot where
  entry : Option Route := none
  cache : Option (Nat × Nat) := none
  parkedLimit : Nat := maxU64

structure ControlPlane where
  a : RouteSlot := {}
  b : RouteSlot := {}
  online : Bool := true

def ControlPlane.slot (p : ControlPlane) : Tenant → RouteSlot
  | .a => p.a
  | .b => p.b

private def ControlPlane.put (p : ControlPlane) (slot : RouteSlot) : Tenant → ControlPlane
  | .a => { p with a := slot }
  | .b => { p with b := slot }

def serving (r : Route) : Prop := r.phase = .active ∨ r.phase = .cutOver

instance (r : Route) : Decidable (serving r) :=
  inferInstanceAs (Decidable (r.phase = .active ∨ r.phase = .cutOver))

def matchesWorker (r : Route) (cell epoch : Nat) : Prop :=
  serving r ∧ cell = r.active ∧ epoch = r.epoch

instance (r : Route) (cell epoch : Nat) : Decidable (matchesWorker r cell epoch) :=
  inferInstanceAs (Decidable (serving r ∧ cell = r.active ∧ epoch = r.epoch))

def verifyWorker (slot : RouteSlot) (cell epoch : Nat) : Except Failure Unit :=
  match slot.entry with
  | none => .error .unknownAgreement
  | some r => if matchesWorker r cell epoch then .ok () else .error .staleEpoch

def resolveSlot (slot : RouteSlot) (online : Bool) : Except Failure (Nat × Nat) :=
  if online then
    match slot.entry with
    | none => .error .unknownAgreement
    | some r => if serving r then .ok (r.active, r.epoch) else .error .staleEpoch
  else
    match slot.cache with
    | none => .error .unavailable
    | some cached => .ok cached

inductive RouteWrite where
  | register (cell epoch : Nat) | begin (target inFlight : Nat) | drain
  | fence (db egress : Bool) (digest : Nat) | verify (digest : Nat) | cutover

-- Only register, begin and cutover require the coordinator to be online.
private def needsOnline : RouteWrite → Bool
  | .register .. | .begin .. | .cutover => true
  | _ => false

private def writeRoute (slot : RouteSlot) (r : Route) (command : RouteWrite) :
    Except Failure (Option Nat) × RouteSlot :=
  let err e := (.error e, slot)
  let update entry := (.ok none, { slot with entry := some entry })
  match command with
  | .register .. => err .invalidPhase
  | .begin target inFlight =>
    if serving r then
      (.ok none, { slot with
        entry := some { r with
          target := some target, phase := .ingressStopped, inFlight := inFlight,
          dbFence := false, egressFence := false, digest := none }
        cache := none })
    else err .invalidPhase
  | .drain =>
    if r.phase = .ingressStopped then
      if r.parked + r.inFlight ≤ slot.parkedLimit then
        (.ok (some r.inFlight), { slot with entry := some { r with
          phase := .drained, parked := r.parked + r.inFlight, inFlight := 0 } })
      else err .parkedOverflow
    else err .invalidPhase
  | .fence db egress digest =>
    if r.phase = .drained then
      if r.inFlight = 0 then
        let latest := { r with dbFence := db, egressFence := egress }
        if db && egress then update { latest with digest := some digest, phase := .sourceFenced }
        else (.error .incompleteFence, { slot with entry := some latest })
      else err .inFlight
    else err .invalidPhase
  | .verify targetDigest =>
    if r.phase = .sourceFenced then
      if r.digest = some targetDigest then update { r with phase := .deltaVerified }
      else err .deltaMismatch
    else err .invalidPhase
  | .cutover =>
    if r.phase = .deltaVerified then
      if r.dbFence && r.egressFence then
        if r.epoch < maxRoutingEpoch then
          match r.target with
          | none => err .invalidPhase
          | some cell =>
            let epoch := r.epoch + 1
            (.ok (some epoch), { slot with
              entry := some { r with active := cell, epoch := epoch, phase := .cutOver, target := none }
              cache := some (cell, epoch) })
        else err .epochExhausted
      else err .incompleteFence
    else err .invalidPhase

def routeWrite (slot : RouteSlot) (online : Bool) (command : RouteWrite) :
    Except Failure (Option Nat) × RouteSlot :=
  if !online && needsOnline command then (.error .unavailable, slot)
  else
    match command with
    | .register cell epoch =>
      match slot.entry with
      | some _ => (.error .alreadyRegistered, slot)
      | none => (.ok none, { slot with entry := some { active := cell, epoch }, cache := some (cell, epoch) })
    | _ =>
      match slot.entry with
      | none => (.error .unknownAgreement, slot)
      | some r => writeRoute slot r command

def planeWrite (p : ControlPlane) (tenant : Tenant) (command : RouteWrite) :
    Except Failure (Option Nat) × ControlPlane :=
  let (outcome, slot) := routeWrite (p.slot tenant) p.online command
  (outcome, p.put slot tenant)

theorem route_write_preserves_other_tenant (p : ControlPlane) (tenant other : Tenant)
    (command : RouteWrite) (different : tenant ≠ other) :
    (planeWrite p tenant command).2.slot other = p.slot other := by
  cases tenant <;> cases other <;> first
  | exact False.elim (different rfl)
  | rfl

theorem registered_route_rejects_replacement (slot : RouteSlot) (r : Route)
    (cell epoch : Nat) (entry : slot.entry = some r) :
    routeWrite slot true (.register cell epoch) = (.error .alreadyRegistered, slot) := by
  dsimp only [routeWrite, needsOnline]
  change (match slot.entry with
    | some _ => (Except.error Failure.alreadyRegistered, slot)
    | none => (.ok none, { slot with entry := some { active := cell, epoch }, cache := some (cell, epoch) })) = _
  rw [entry]

theorem worker_requires_current_serving_route (slot : RouteSlot) (r : Route)
    (cell epoch : Nat) (entry : slot.entry = some r) :
    verifyWorker slot cell epoch = .ok () ↔ serving r ∧ cell = r.active ∧ epoch = r.epoch := by
  unfold verifyWorker
  rw [entry]
  change (if matchesWorker r cell epoch then Except.ok () else Except.error Failure.staleEpoch)
    = .ok () ↔ matchesWorker r cell epoch
  split
  · rename_i matched
    exact ⟨fun _ => matched, fun _ => rfl⟩
  · exact ⟨(fun denied => by cases denied), fun matched => False.elim (‹¬ matchesWorker r cell epoch› matched)⟩

theorem begin_revokes_cached_and_worker_routes (slot : RouteSlot) (r : Route) (target n : Nat)
    (entry : slot.entry = some r) (active : serving r) :
    let next := (routeWrite slot true (.begin target n)).2
    resolveSlot next false = .error .unavailable ∧
      verifyWorker next r.active r.epoch = .error .staleEpoch := by
  unfold routeWrite
  change let next := (match slot.entry with
    | none => (Except.error Failure.unknownAgreement, slot)
    | some route => writeRoute slot route (.begin target n)).2
    resolveSlot next false = .error .unavailable ∧
      verifyWorker next r.active r.epoch = .error .staleEpoch
  rw [entry]
  dsimp only [writeRoute]
  rw [if_pos active]
  exact ⟨rfl, rfl⟩

theorem drain_parks_inflight (slot : RouteSlot) (r : Route)
    (entry : slot.entry = some r) (stopped : r.phase = .ingressStopped)
    (representable : r.parked + r.inFlight ≤ slot.parkedLimit) :
    routeWrite slot true .drain =
      (.ok (some r.inFlight), { slot with entry := some { r with
        phase := .drained, parked := r.parked + r.inFlight, inFlight := 0 } }) := by
  unfold routeWrite
  change (match slot.entry with
    | none => (Except.error Failure.unknownAgreement, slot)
    | some route => writeRoute slot route .drain) = _
  rw [entry]
  dsimp only [writeRoute]
  rw [if_pos stopped, if_pos representable]

theorem drain_overflow_preserves_route (slot : RouteSlot) (r : Route)
    (entry : slot.entry = some r) (stopped : r.phase = .ingressStopped)
    (overflow : slot.parkedLimit < r.parked + r.inFlight) :
    routeWrite slot true .drain = (.error .parkedOverflow, slot) := by
  unfold routeWrite
  change (match slot.entry with
    | none => (Except.error Failure.unknownAgreement, slot)
    | some route => writeRoute slot route .drain) = _
  rw [entry]
  dsimp only [writeRoute]
  rw [if_pos stopped, if_neg (Nat.not_le_of_gt overflow)]

theorem source_fences_require_both (slot : RouteSlot) (online : Bool) (r : Route)
    (db egress : Bool) (digest : Nat)
    (entry : slot.entry = some r) (drained : r.phase = .drained) (empty : r.inFlight = 0) :
    (routeWrite slot online (.fence db egress digest)).1 = .ok none ↔ db = true ∧ egress = true := by
  have localWrite : routeWrite slot online (.fence db egress digest) =
      writeRoute slot r (.fence db egress digest) := by
    cases online <;> unfold routeWrite <;>
      change (match slot.entry with
        | none => (Except.error Failure.unknownAgreement, slot)
        | some route => writeRoute slot route (.fence db egress digest)) = _ <;> rw [entry]
  rw [localWrite]
  dsimp only [writeRoute]
  rw [if_pos drained, if_pos empty]
  cases db <;> cases egress
  · exact ⟨(fun h => by cases h), (fun h => by cases h.1)⟩
  · exact ⟨(fun h => by cases h), (fun h => by cases h.1)⟩
  · exact ⟨(fun h => by cases h), (fun h => by cases h.2)⟩
  · exact ⟨fun _ => ⟨rfl, rfl⟩, fun _ => rfl⟩

theorem verify_delta_requires_source_digest (slot : RouteSlot) (r : Route) (digest : Nat)
    (entry : slot.entry = some r) (fenced : r.phase = .sourceFenced) :
    (routeWrite slot true (.verify digest)).1 = .ok none ↔ r.digest = some digest := by
  unfold routeWrite
  change (match slot.entry with
    | none => (Except.error Failure.unknownAgreement, slot)
    | some route => writeRoute slot route (.verify digest)).1 = _ ↔ _
  rw [entry]
  dsimp only [writeRoute]
  rw [if_pos fenced]
  split
  · rename_i h
    exact ⟨fun _ => h, fun _ => rfl⟩
  · rename_i h
    exact ⟨(fun denied => by cases denied), fun equal => False.elim (h equal)⟩

private theorem bothTrue (a b : Bool) (both : (a && b) = true) :
    a = true ∧ b = true := by
  cases a
  · cases both
  · exact ⟨rfl, both⟩

theorem cutover_exhausted_epoch_preserves_route (slot : RouteSlot) (r : Route)
    (entry : slot.entry = some r) (verified : r.phase = .deltaVerified)
    (db : r.dbFence = true) (egress : r.egressFence = true)
    (exhausted : maxRoutingEpoch ≤ r.epoch) :
    routeWrite slot true .cutover = (.error .epochExhausted, slot) := by
  unfold routeWrite
  change (match slot.entry with
    | none => (Except.error Failure.unknownAgreement, slot)
    | some route => writeRoute slot route .cutover) = _
  rw [entry]
  dsimp only [writeRoute]
  have fences : (r.dbFence && r.egressFence) = true := by
    rw [db, egress]
    rfl
  rw [if_pos verified, if_pos fences, if_neg (Nat.not_lt_of_ge exhausted)]

theorem cutover_requires_verified_dual_fences (slot : RouteSlot) (online : Bool)
    (r : Route) (epoch : Nat) (entry : slot.entry = some r)
    (success : (routeWrite slot online .cutover).1 = .ok (some epoch)) :
    online = true ∧ r.phase = .deltaVerified ∧ r.dbFence = true ∧ r.egressFence = true ∧
      r.epoch < maxRoutingEpoch ∧
      epoch = r.epoch + 1 ∧
      ∃ cell, r.target = some cell ∧
        resolveSlot (routeWrite slot online .cutover).2 false = .ok (cell, epoch) ∧
        verifyWorker (routeWrite slot online .cutover).2 cell epoch = .ok () ∧
        verifyWorker (routeWrite slot online .cutover).2 r.active r.epoch = .error .staleEpoch := by
  cases online
  · cases success
  · have localWrite : routeWrite slot true .cutover = writeRoute slot r .cutover := by
      unfold routeWrite
      change (match slot.entry with
        | none => (Except.error Failure.unknownAgreement, slot)
        | some route => writeRoute slot route .cutover) = _
      rw [entry]
    rw [localWrite] at success ⊢
    dsimp only [writeRoute] at success ⊢
    by_cases verified : r.phase = .deltaVerified
    · rw [if_pos verified] at success ⊢
      by_cases fences : (r.dbFence && r.egressFence) = true
      · rw [if_pos fences] at success ⊢
        by_cases room : r.epoch < maxRoutingEpoch
        · rw [if_pos room] at success ⊢
          cases target : r.target
          · rw [target] at success
            cases success
          · rename_i cell
            rw [target] at success
            have eqEpoch := Option.some.inj (Except.ok.inj success)
            subst epoch
            have flags := bothTrue r.dbFence r.egressFence fences
            refine ⟨rfl, verified, flags.1, flags.2, room, rfl, cell, rfl, rfl, ?_, ?_⟩
            · dsimp only [verifyWorker]
              exact if_pos ⟨Or.inr rfl, rfl, rfl⟩
            · dsimp only [verifyWorker]
              exact if_neg (fun h => Nat.ne_of_lt (Nat.lt_succ_self r.epoch) h.2.2)
        · rw [if_neg room] at success
          cases success
      · rw [if_neg fences] at success
        cases success
    · rw [if_neg verified] at success
      cases success

def maxEnvelope : Nat := 20480

structure Scheduler where
  quota : Nat
  count : Nat → Nat := fun _ => 0

def admit (s : Scheduler) (tenant size : Nat) : Except Failure Unit × Scheduler :=
  if maxEnvelope < size then (.error .envelopeTooLarge, s)
  else if s.count tenant < s.quota then
    (.ok (), { s with count := fun key => if key = tenant then s.count key + 1 else s.count key })
  else (.error .rateLimited, s)

def resetWindow (s : Scheduler) : Scheduler := { quota := s.quota }

theorem scheduler_admission_iff (s : Scheduler) (tenant size : Nat) :
    (admit s tenant size).1 = .ok () ↔ size ≤ maxEnvelope ∧ s.count tenant < s.quota := by
  unfold admit
  split
  · rename_i tooLarge
    exact ⟨(fun denied => by cases denied), fun allowed =>
      False.elim (Nat.not_lt_of_ge allowed.1 tooLarge)⟩
  · rename_i fits
    split
    · rename_i room
      exact ⟨fun _ => ⟨Nat.le_of_not_gt fits, room⟩, fun _ => rfl⟩
    · rename_i full
      exact ⟨(fun denied => by cases denied), fun allowed => False.elim (full allowed.2)⟩

theorem scheduler_preserves_other_tenant (s : Scheduler) (tenant other size : Nat)
    (different : other ≠ tenant) :
    (admit s tenant size).2.count other = s.count other := by
  unfold admit
  split
  · rfl
  · split
    · exact if_neg different
    · rfl

theorem scheduler_admission_preserves_quota (s : Scheduler) (tenant size : Nat)
    (within : ∀ key, s.count key ≤ s.quota) :
    ∀ key, (admit s tenant size).2.count key ≤ (admit s tenant size).2.quota := by
  intro key
  unfold admit
  split
  · exact within key
  · split
    · rename_i room
      by_cases same : key = tenant
      · subst key
        dsimp only
        rw [if_pos rfl]
        exact Nat.succ_le_of_lt room
      · dsimp only
        rw [if_neg same]
        exact within key
    · exact within key

theorem scheduler_reset_restores_quota (s : Scheduler) (tenant : Nat) :
    (resetWindow s).quota = s.quota ∧ (resetWindow s).count tenant = 0 :=
  ⟨rfl, rfl⟩

private def parseBool : String → Option Bool
  | "0" => some false
  | "1" => some true
  | _ => none

private def bit (value : Bool) : String := if value then "1" else "0"

private def optional {α : Type} (render : α → String) (item : Option α) : String :=
  (item.map render).getD "-"

private def failureLabel : Failure → String
  | .staleAttempt => "StaleDeliveryAttempt"
  | .ackConflict => "AckConflict"
  | .unsafeResend => "UnsafeAutoResend"
  | .unknownAgreement => "UnknownAgreement"
  | .unavailable => "ControlPlaneUnavailable"
  | .staleEpoch => "StaleRoutingEpoch"
  | .invalidPhase => "InvalidMigrationPhase"
  | .inFlight => "InFlightDeliveriesRemain"
  | .parkedOverflow => "ParkedDeliveryCountOverflow"
  | .alreadyRegistered => "TenantCellAlreadyRegistered"
  | .epochExhausted => "RoutingEpochExhausted"
  | .incompleteFence => "SourceFenceIncomplete"
  | .deltaMismatch => "DeltaVerificationFailed"
  | .envelopeTooLarge => "EnvelopeTooLarge"
  | .rateLimited => "RateLimited"

private def resultLabel {α : Type} (render : α → String) : Except Failure α → String
  | .ok x => render x
  | .error failure => "error:" ++ failureLabel failure

private def optionalNumberLabel : Option Nat → String
  | none => "ok"
  | some number => s!"ok:{number}"

private def deliveryLabel : DeliveryPhase → String
  | .queued => "Queued"
  | .sending => "Sending"
  | .confirmed => "TransportConfirmed"
  | .unknown => "Unknown"
  | .retryable => "Retryable"
  | .deadLetter => "DeadLetter"

private def deliverySnapshot (s : Delivery) : String :=
  String.intercalate "," [deliveryLabel s.phase, toString s.attempt, optional bit s.mdn,
    optional bit s.functional, optional bit s.business]

private def parseDelivery (input : String) : Option DeliveryCommand := do
  match input.splitOn "," with
  | ["uncertain"] => return .uncertain
  | ["resend", allowed] => return .resend (← parseBool allowed)
  | ["start"] => return .start
  | ["mdn", attempt, accepted] => return .mdn (← attempt.toNat?) (← parseBool accepted)
  | ["contrl", accepted] => return .contrl (← parseBool accepted)
  | ["997", accepted] => return .x12Functional (← parseBool accepted)
  | ["ordrsp", accepted] => return .ordrsp (← parseBool accepted)
  | ["855", accepted] => return .x12Business (← parseBool accepted)
  | _ => none

private def deliveryTrace (input : String) : Option String := do
  let head :: commands := input.splitOn ";" | none
  let [idempotent, seed] := head.splitOn "," | none
  let initial : Delivery := { idempotent := ← parseBool idempotent }
  let initial ← match seed with
    | "new" => some initial
    | "near-limit" => some { initial with attempt := maxTransportAttempt - 1 }
    | "dead" => some { initial with phase := .deadLetter }
    | _ => none
  let commands ← commands.mapM parseDelivery
  let (_, rows) := commands.foldl (fun (s, rows) command =>
    let (decision, next) := deliveryStep s command
    (next, (resultLabel optionalNumberLabel decision ++ "/" ++ deliverySnapshot next) :: rows))
    (initial, [deliverySnapshot initial])
  return String.intercalate "|" rows.reverse

inductive PlaneCommand where
  | setOnline (online : Bool)
  | resolve (agreement : String)
  | worker (tenant : Tenant) (cell epoch : Nat)
  | write (tenant : Tenant) (command : RouteWrite)

private def tenantLabel : Tenant → String
  | .a => "edi_tenant_a"
  | .b => "edi_tenant_b"

private def cellLabel (cell : Nat) : String := s!"cell-{cell}"
private def digestLabel (digest : Nat) : String := s!"digest-{digest}"

private def migrationLabel : MigrationPhase → String
  | .active => "Active"
  | .ingressStopped => "IngressStopped"
  | .drained => "Drained"
  | .sourceFenced => "SourceFenced"
  | .deltaVerified => "DeltaVerified"
  | .cutOver => "CutOver"

private def routeSnapshot (p : ControlPlane) (tenant : Tenant) : String :=
  optional (fun r => String.intercalate "," [tenantLabel tenant, cellLabel r.active,
    optional cellLabel r.target, toString r.epoch, migrationLabel r.phase, toString r.inFlight,
    toString r.parked, bit r.dbFence, bit r.egressFence, optional digestLabel r.digest])
    (p.slot tenant).entry

private def planeSnapshot (p : ControlPlane) : String :=
  s!"{routeSnapshot p .a}/{routeSnapshot p .b}"

private def agreementTenant : String → Option Tenant
  | "a" | "a-alias" => some .a
  | "b" => some .b
  | _ => none

private def stepPlane (p : ControlPlane) : PlaneCommand → String × ControlPlane
  | .setOnline online => ("ok", { p with online })
  | .resolve agreement =>
    match agreementTenant agreement with
    | none => ("error:UnknownAgreement", p)
    | some tenant =>
      let decision := resolveSlot (p.slot tenant) p.online
      (resultLabel (fun (cell, epoch) => s!"ok:{tenantLabel tenant},{cellLabel cell},{epoch}") decision, p)
  | .worker tenant cell epoch =>
    (resultLabel (fun _ => "ok") (verifyWorker (p.slot tenant) cell epoch), p)
  | .write tenant command =>
    let (decision, next) := planeWrite p tenant command
    (resultLabel optionalNumberLabel decision, next)

private def parseTenant : String → Option Tenant
  | "a" => some .a
  | "b" => some .b
  | _ => none

private def parsePlane (input : String) : Option PlaneCommand := do
  match input.splitOn "," with
  | ["online", online] => return .setOnline (← parseBool online)
  | ["resolve", agreement] => return .resolve agreement
  | ["worker", tenant, cell, epoch] =>
    return .worker (← parseTenant tenant) (← cell.toNat?) (← epoch.toNat?)
  | ["register", tenant, cell, epoch] =>
    return .write (← parseTenant tenant) (.register (← cell.toNat?) (← epoch.toNat?))
  | ["begin", tenant, cell, count] =>
    return .write (← parseTenant tenant) (.begin (← cell.toNat?) (← count.toNat?))
  | ["drain", tenant] => return .write (← parseTenant tenant) .drain
  | ["fence", tenant, db, egress, digest] =>
    return .write (← parseTenant tenant) (.fence (← parseBool db) (← parseBool egress) (← digest.toNat?))
  | ["verify", tenant, digest] => return .write (← parseTenant tenant) (.verify (← digest.toNat?))
  | ["cutover", tenant] => return .write (← parseTenant tenant) .cutover
  | _ => none

private def routingTrace (input : String) : Option String := do
  let limit :: commands := input.splitOn ";" | none
  let parkedLimit ← limit.toNat?
  let commands ← commands.mapM parsePlane
  let initial : ControlPlane := { a := { parkedLimit }, b := { parkedLimit } }
  let (_, rows) := commands.foldl (fun (p, rows) command =>
    let (decision, next) := stepPlane p command
    (next, (decision ++ "/" ++ planeSnapshot next) :: rows)) (initial, [planeSnapshot initial])
  return String.intercalate "|" rows.reverse

inductive SchedulerCommand where
  | admit (tenant size : Nat)
  | reset

private def parseScheduler (input : String) : Option SchedulerCommand := do
  match input.splitOn "," with
  | ["admit", tenant, size] => return .admit (← tenant.toNat?) (← size.toNat?)
  | ["reset"] => return .reset
  | _ => none

private def schedulerTrace (input : String) : Option String := do
  let quota :: commands := input.splitOn ";" | none
  let initial : Scheduler := { quota := ← quota.toNat? }
  let commands ← commands.mapM parseScheduler
  let (_, rows) := commands.foldl (fun (s, rows) command =>
    match command with
    | .reset => (resetWindow s, "ok" :: rows)
    | .admit tenant size =>
      let (decision, next) := admit s tenant size
      (next, resultLabel (fun _ => "ok") decision :: rows)) (initial, [])
  return String.intercalate "|" rows.reverse

def evaluate : String → Option (String → Option String)
  | "delivery" => some deliveryTrace
  | "routing" => some routingTrace
  | "scheduler" => some schedulerTrace
  | _ => none

end LocalProtocol

def main (args : List String) : IO UInt32 := do
  let some outputs := do
      let mode :: traces := args | none
      (← LocalProtocol.evaluate mode) |> traces.mapM
    | IO.eprintln "invalid protocol trace"; return 2
  for output in outputs do
    IO.println output
  return 0
