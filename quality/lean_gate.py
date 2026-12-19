"""Check named Lean contracts and their executed Rust/PostgreSQL conformance evidence."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys

PROOFS = {
    "LocalOrder.lean": {
        "amountOracle_eq_some_iff": """∀ q p amount : Int,
            amountOracle q p = some amount ↔ AmountBounds q p ∧ amount = q * p""",
        "amountOracle_total_bounds": """∀ q p amount : Int,
            amountOracle q p = some amount → 0 ≤ amount ∧ amount ≤ maxAmount""",
    },
    "LocalLedger.lean": {
        "put_preserves_other_tenant": """∀ (ledger : Ledger) (receipt : Receipt)
            (tenant other : Tenant) (message otherMessage : Message),
            tenant ≠ other →
            (put ledger receipt tenant message).get other otherMessage = ledger.get other otherMessage""",
        "duplicate_receive_preserves_state": """∀ (ledger : Ledger) tenant message (receipt : Receipt),
            ledger.get tenant message = some receipt →
            step ledger (.receive tenant message receipt.tag) = (.duplicate, ledger)""",
        "foreign_consume_preserves_state": """∀ (ledger : Ledger) tenant source message,
            tenant ≠ source → step ledger (.consume tenant message source) = (.wrongTenant, ledger)""",
        "offer_requires_applied": """∀ (ledger : Ledger) tenant message,
            isApplied (ledger.get tenant message) = false →
            step ledger (.offer tenant message) = (.noEvent, ledger)""",
        "occupied_business_key_rejects_apply": """∀ (ledger : Ledger) tenant message fence receipt,
            liveReceipt ledger tenant message fence = some receipt →
            isApplied (ledger.get tenant (sibling message)) = true →
            (step ledger (.applyClaim tenant message fence)).1 = .rejected ∧
            (step ledger (.applyClaim tenant message fence)).2.get tenant message =
                some { receipt with phase := .rejected fence }""",
        "live_apply_commits_bundle": """∀ (ledger : Ledger) tenant message fence receipt,
            liveReceipt ledger tenant message fence = some receipt →
            isApplied (ledger.get tenant (sibling message)) = false →
            (step ledger (.applyClaim tenant message fence)).1 = .applied ∧
            commitRows ((step ledger (.applyClaim tenant message fence)).2.get tenant message) =
                (1, 1, 1, 1)""",
        "abort_apply_preserves_state": """∀ (ledger : Ledger) tenant message fence,
            step ledger (.abortApply tenant message fence) = (.aborted, ledger)""",
        "no_live_fence_rejects_apply": """∀ (ledger : Ledger) tenant message fence,
            liveReceipt ledger tenant message fence = none →
            step ledger (.applyClaim tenant message fence) = (.stale, ledger)""",
        "unknown_delivery_cannot_restart": """∀ (ledger : Ledger) tenant message (receipt : Receipt),
            ledger.get tenant message = some receipt → receipt.delivery = .unknown →
            step ledger (.start tenant message) = (.noAttempt, ledger)""",
        "queued_delivery_settles": """∀ (ledger : Ledger) tenant message (receipt : Receipt)
            (outcome : TransportOutcome),
            ledger.get tenant message = some receipt → receipt.delivery = .queued →
            let started := (step ledger (.start tenant message)).2
            let settled := (step started (.finish tenant message outcome)).2
            (settled.get tenant message).map Receipt.delivery = some (settlementState outcome)""",
        "interrupted_sender_reaches_manual": """∀ (ledger : Ledger) tenant message (receipt : Receipt),
            ledger.get tenant message = some receipt → receipt.delivery = .sending →
            ((step ledger (.interrupt tenant message)).2.get tenant message).map Receipt.delivery =
                some .unknown""",
    },
    "LocalGovernance.lean": {
        "projection_applies_iff": """∀ (head event : Projection), classify head event = .applied ↔
            event.sequence = head.sequence + 1 ∧ event.version = head.version + 1""",
        "projection_retains_or_installs_provenance": """∀ (head event : Projection),
            (classify head event = .applied → project head event = event) ∧
            (classify head event ≠ .applied → project head event = head)""",
        "revoked_foreign_denied": """∀ (tombstoned granted : Bool),
            mayRead false tombstoned granted true = false""",
        "tombstoned_denied": """∀ (own granted revoked : Bool), mayRead own true granted revoked = false""",
        "approval_changes_version_iff": """∀ (current expected version : Nat)
            (reviewer validated pending : Bool),
            approve current expected reviewer validated pending = some version ↔
                (reviewer = true ∧ validated = true ∧ pending = true ∧ expected = current) ∧
                version = current + 1""",
        "copilot_writes_denied": """toolAllowed .mutate = false ∧ toolAllowed .route = false ∧
            toolAllowed .send = false""",
        "unavailable_advisory_skips": """∀ (openCircuit enoughBudget : Bool),
            (openCircuit = true ∨ enoughBudget = false) →
            advisory true true openCircuit enoughBudget = "unavailable" """,
    },
    "LocalCapacity.lean": {
        "offered_cohort_iff": """∀ seconds lowest total : Nat,
            offerCount seconds lowest total = some total ↔
                3600 ≤ seconds ∧ 2000 ≤ lowest ∧ total ≤ maxCount""",
        "imbalanced_cell_rejected": """∀ (total : Nat) (namesValid : Bool) (counts before after : List Nat)
            (count : Nat), counts = before ++ count :: after →
            cellWithinBalance total counts.length count = false →
            cellsBalance total namesValid counts = false""",
        "incomplete_histogram_rejected": """∀ (total : Nat) (histogram : List (Nat × Nat)),
            (histogram.map Prod.snd).sum ≠ total → histogramP99 total histogram = none""",
        "accepted_within_p99_limits": """∀ (seconds lowest total : Nat) (payloadOk namesValid : Bool)
            (cells : List Nat) (ingress processing : List (Nat × Nat)) (i p : Nat),
            qualify seconds lowest total payloadOk namesValid cells ingress processing = some (i, p) →
            i ≤ 500 ∧ p ≤ 5000""",
        "size_with_no_effective_capacity": """∀ peak capacity headroom : Nat,
            capacity * min headroom 100 / 100 = 0 → sizeCells peak capacity headroom = (0, 0)""",
        "empty_samples_never_pass": """∀ ingress processing : Nat, samplePass 0 ingress processing = false""",
        "outside_window_rejected": """∀ (start window : Nat)
            (idsOk uniqueCells uniqueDrivers assigned hasInventory rateOk : Bool),
            ¬ (1 ≤ window ∧ window ≤ 3600) →
            runEnd start window idsOk uniqueCells uniqueDrivers assigned hasInventory rateOk = none""",
    },
    "LocalGovernanceOps.lean": {
        "switch_requires_complete_projection": """∀ generation expected replayed gaps next : Nat,
            switchProjection generation expected replayed gaps = some next ↔
                (expected = replayed ∧ gaps = 0) ∧ next = generation + 1""",
        "out_of_range_depth_rejected": """∀ depth now committed : Nat,
            ¬ (1 ≤ depth ∧ depth ≤ 8) → graphRead depth now committed = none""",
        "clock_before_commit_is_not_stale": """∀ depth now committed : Nat,
            1 ≤ depth ∧ depth ≤ 8 → now ≤ committed → graphRead depth now committed = some (0, false)""",
        "invisible_edge_blocks_chain": """∀ (depth : Nat) (rest : List Bool),
            walkChain depth (false :: rest) = 0""",
        "chain_depth_bound": "∀ (depth : Nat) (edges : List Bool), walkChain depth edges ≤ depth",
        "mismatched_dimension_rejected": """∀ idOk versionOk promptOk : Bool,
            allowsIndex idOk versionOk false promptOk = false""",
        "zero_search_limit_returns_nothing": """∀ (tenant : String) (chunks : List Chunk),
            search tenant 0 chunks = []""",
        "first_unknown_citation_rejected": """∀ (authorized rest : List String) (id : String),
            authorized.contains id = false → citationsAllowed authorized (id :: rest) = false""",
        "forbidden_marker_denied": """∀ (containsFragment : String → Bool) (fragment : String),
            fragment ∈ forbiddenPrompt → containsFragment fragment = true → promptAllowed containsFragment = false""",
    },
    "LocalConfig.lean": {
        "implicit_profile_is_not_managed": "managedAllowed none = false",
        "implicit_tenancy_shares_database": """∀ caller other : Bool,
            (tenancy none).map (fun mode => tenantDatabase mode caller) =
            (tenancy none).map (fun mode => tenantDatabase mode other)""",
        "dedicated_tenants_get_different_databases": """tenantDatabase .dedicated true ≠ tenantDatabase .dedicated false""",
    },
    "LocalWire.lean": {
        "normalize_eq_ok_iff": """∀ (f : Fields) (order : Order),
            normalize f = .ok order ↔ CoreValid f ∧ order = canonical f""",
        "enforceSize_over_limit": """∀ (α : Type) (size : Nat) (action : Unit → Except Rejection α),
            maxBytes < size → enforceSize size action = .error .tooLarge""",
        "trailer_eq_true_iff": """∀ (element : Char) (tag count reference last : String),
            trailer element tag count reference last = true ↔ split element last = [tag, count, reference]""",
        "exactMinor_eq_some_iff": """∀ scale units fractionalDigits fraction result : Nat,
            exactMinor scale units fractionalDigits fraction = some result ↔ fractionalDigits ≤ scale ∧
              (result : Int) ≤ maxAmount ∧
              result = units * 10 ^ scale + fraction * 10 ^ (scale - fractionalDigits)""",
        "parseEdifact_refines_order": """∀ (text : String) (order : Order),
            parseEdifactText text = .ok order → ∃ segments f,
              splitFrame text '\\'' 8 = .ok segments ∧ edifactFields segments = .ok f ∧
              CoreValid f ∧ order = canonical f""",
        "parseX12_refines_order": """∀ (text : String) (order : Order),
            parseX12Text text = .ok order → ∃ segments f,
              splitFrame text '~' 10 = .ok segments ∧ x12Fields segments = .ok f ∧
              CoreValid f ∧ order = canonical f""",
        "padWire_eq_ok_iff": """∀ (body wire : String) (target : Nat),
            padWire body target = .ok wire ↔ body.utf8ByteSize ≤ target ∧ target ≤ maxBytes ∧
              wire = body ++ spaces (target - body.utf8ByteSize)""",
        "checkOutbound_eq_ok_iff": """∀ (f : Fields) (total : Int),
            checkOutbound f total = .ok () ↔ CoreValid f ∧ total = f.quantity * f.unit_price_minor""",
    },
    "LocalRaw.lean": {
        "tenant_paths_separate": """∀ (sharded : Bool) (codes : List Nat),
            location true sharded codes ≠ location false sharded codes""",
        "invalid_length_rejects_hash": "∀ codes : List Nat, codes.length ≠ 64 → ¬ validHash codes",
        "mismatched_content_rejected": """∀ (size : Nat) (expected computed : String),
            expected ≠ computed → ¬ contentMatches size expected computed""",
    },
    "LocalProtocol.lean": {
        "unknown_resend_requires_authority": """∀ (s : Delivery) (authorized : Bool),
            s.phase = .unknown → ((deliveryStep s (.resend authorized)).1 = .ok none ↔
              downstreamPending s ∧ (s.idempotent || authorized) = true)""",
        "downstream_ack_blocks_resend": """∀ (s : Delivery) (authorized : Bool),
            ¬ downstreamPending s → deliveryStep s (.resend authorized) = (.error .unsafeResend, s)""",
        "stale_mdn_preserves_delivery": """∀ (s : Delivery) (attempt : Nat) (accepted : Bool),
            attempt ≠ s.attempt → deliveryStep s (.mdn attempt accepted) = (.error .staleAttempt, s)""",
        "retry_start_advances_attempt": """∀ (s : Delivery) (issued : Nat),
            (deliveryStep s .start).1 = .ok (some issued) →
              s.phase = .queued ∧ downstreamPending s ∧ s.attempt < maxTransportAttempt ∧
              issued = s.attempt + 1 ∧ (deliveryStep s .start).2 =
                { s with phase := .sending, attempt := issued, mdn := none }""",
        "downstream_ack_preserves_other_axes": """∀ (s : Delivery) (accepted : Bool),
            let f := (deliveryStep s (.contrl accepted)).2
            let b := (deliveryStep s (.ordrsp accepted)).2
            (f.business = s.business ∧ f.mdn = s.mdn ∧ f.attempt = s.attempt) ∧
              (b.functional = s.functional ∧ b.mdn = s.mdn ∧ b.attempt = s.attempt)""",
        "downstream_ack_confirms_and_blocks_retry": """∀ (s : Delivery) (command : DeliveryCommand)
            (accepted : Bool), (command = .contrl accepted ∨ command = .x12Functional accepted ∨
              command = .ordrsp accepted ∨ command = .x12Business accepted) →
            s.phase ≠ .deadLetter → (deliveryStep s command).1 = .ok none →
            let next := (deliveryStep s command).2
            next.phase = .confirmed ∧
              ∀ authorized, deliveryStep next (.resend authorized) = (.error .unsafeResend, next)""",
        "route_write_preserves_other_tenant": """∀ (p : ControlPlane) (tenant other : Tenant)
            (command : RouteWrite), tenant ≠ other → (planeWrite p tenant command).2.slot other = p.slot other""",
        "registered_route_rejects_replacement": """∀ (slot : RouteSlot) (r : Route) (cell epoch : Nat),
            slot.entry = some r →
            routeWrite slot true (.register cell epoch) = (.error .alreadyRegistered, slot)""",
        "worker_requires_current_serving_route": """∀ (slot : RouteSlot) (r : Route) (cell epoch : Nat),
            slot.entry = some r →
            (verifyWorker slot cell epoch = .ok () ↔ serving r ∧ cell = r.active ∧ epoch = r.epoch)""",
        "begin_revokes_cached_and_worker_routes": """∀ (slot : RouteSlot) (r : Route) (target n : Nat),
            slot.entry = some r → serving r →
            let next := (routeWrite slot true (.begin target n)).2
            resolveSlot next false = .error .unavailable ∧
              verifyWorker next r.active r.epoch = .error .staleEpoch""",
        "drain_parks_inflight": """∀ (slot : RouteSlot) (r : Route),
            slot.entry = some r → r.phase = .ingressStopped → r.parked + r.inFlight ≤ slot.parkedLimit →
            routeWrite slot true .drain =
              (.ok (some r.inFlight), { slot with entry := some { r with
                phase := .drained, parked := r.parked + r.inFlight, inFlight := 0 } })""",
        "drain_overflow_preserves_route": """∀ (slot : RouteSlot) (r : Route),
            slot.entry = some r → r.phase = .ingressStopped → slot.parkedLimit < r.parked + r.inFlight →
            routeWrite slot true .drain = (.error .parkedOverflow, slot)""",
        "source_fences_require_both": """∀ (slot : RouteSlot) (online : Bool) (r : Route)
            (db egress : Bool) (digest : Nat),
            slot.entry = some r → r.phase = .drained → r.inFlight = 0 →
            ((routeWrite slot online (.fence db egress digest)).1 = .ok none ↔ db = true ∧ egress = true)""",
        "verify_delta_requires_source_digest": """∀ (slot : RouteSlot) (r : Route) (digest : Nat),
            slot.entry = some r → r.phase = .sourceFenced →
            ((routeWrite slot true (.verify digest)).1 = .ok none ↔ r.digest = some digest)""",
        "cutover_exhausted_epoch_preserves_route": """∀ (slot : RouteSlot) (r : Route),
            slot.entry = some r → r.phase = .deltaVerified → r.dbFence = true → r.egressFence = true →
            maxRoutingEpoch ≤ r.epoch → routeWrite slot true .cutover = (.error .epochExhausted, slot)""",
        "cutover_requires_verified_dual_fences": """∀ (slot : RouteSlot) (online : Bool) (r : Route) (epoch : Nat),
            slot.entry = some r → (routeWrite slot online .cutover).1 = .ok (some epoch) →
            online = true ∧ r.phase = .deltaVerified ∧ r.dbFence = true ∧ r.egressFence = true ∧
              r.epoch < maxRoutingEpoch ∧ epoch = r.epoch + 1 ∧
              ∃ cell, r.target = some cell ∧
                resolveSlot (routeWrite slot online .cutover).2 false = .ok (cell, epoch) ∧
                verifyWorker (routeWrite slot online .cutover).2 cell epoch = .ok () ∧
                verifyWorker (routeWrite slot online .cutover).2 r.active r.epoch = .error .staleEpoch""",
        "scheduler_admission_iff": """∀ (s : Scheduler) (tenant size : Nat),
            (admit s tenant size).1 = .ok () ↔ size ≤ maxEnvelope ∧ s.count tenant < s.quota""",
        "scheduler_preserves_other_tenant": """∀ (s : Scheduler) (tenant other size : Nat),
            other ≠ tenant → (admit s tenant size).2.count other = s.count other""",
        "scheduler_admission_preserves_quota": """∀ (s : Scheduler) (tenant size : Nat),
            (∀ key, s.count key ≤ s.quota) →
            ∀ key, (admit s tenant size).2.count key ≤ (admit s tenant size).2.quota""",
        "scheduler_reset_restores_quota": """∀ (s : Scheduler) (tenant : Nat),
            (resetWindow s).quota = s.quota ∧ (resetWindow s).count tenant = 0""",
    },
    "LocalRelease.lean": {
        "mandatory_scope_iff": """∀ (topology : Topology) (p5 : Bool) (id : Requirement),
            mandatory topology p5 id = true ↔
            (scope id = .CoreEdiMandatory ∧ severity id ≠ .P2) ∨
            (scope id = .P5GraphAiOptional ∧ p5 = true ∧ severity id ≠ .P2) ∨
            (scope id = .RegionalDrDependent ∧ topology = .RegionalDrRequired)""",
        "dr_objectives_iff": "∀ (m : Measurement), meetsDr m = true ↔ DrObjectives m",
        "normalized_same_region_rejected": """∀ (m : Measurement),
            normalizedAsciiKey m.primary_region = normalizedAsciiKey m.recovery_region → meetsDr m = false""",
        "latest_evidence_bound": """∀ (evidence : List Evidence) (cutoff : Nat),
            latestEvidence evidence ≤ cutoff ↔ ∀ time ∈ evidenceTimestamps evidence, time ≤ cutoff""",
        "valid_plan_iff": """∀ (p : Plan), validatePlan p = none ↔
            canonicalDigest p.target_sha256 = true ∧ p.cells.contains p.canary_cell = true ∧
            p.cells.all validCell = true ∧ validBundle p.candidate_bundle = true ∧ validBundle p.rollback_bundle = true ∧
            p.candidate_bundle.image_digest ≠ p.rollback_bundle.image_digest ∧
            0 < p.thresholds.min_canary_observation_ms""",
        "required_evidence_iff": """∀ (id : Requirement) (entry : Option Evidence),
            requiredReasons id entry = [] ↔ entry.any usableEvidence = true""",
        "evidence_scope_iff": """∀ (p : Plan) (id : Requirement) (entry : Option Evidence),
            evidenceReasons p id entry = [] ↔
            (mandatory p.topology_scope p.p5_graph_ai_enabled id = true → entry.any usableEvidence = true) ∧
            (id = .R10RegionalDisasterRecovery → p.topology_scope = .RegionalDrRequired →
              entry.isSome = true → drCovered entry = true)""",
        "approval_record_iff": """∀ (manifest : String) (latest : Nat) (role : Role) (entry : Option Approval),
            roleReasons manifest latest role entry = [] ↔
            ∃ a, entry = some a ∧ coversDomains a = true ∧
              a.manifest_sha256 = manifest ∧ latest < a.approved_at_epoch_ms""",
        "approval_collisions_iff": """∀ (approvals : List Approval) (principals : List String) (seen : List Role),
            collisions approvals principals seen = [] ↔ CollisionFree approvals principals seen""",
        "release_readiness_iff": """∀ (p : Plan) (evidence : List Evidence) (manifest : String) (approvals : List Approval),
            ready p evidence manifest approvals = true ↔ validatePlan p = none ∧
            (∀ id ∈ requirements, evidenceReasons p id (evidenceFor evidence id) = []) ∧
            CollisionFree approvals [] [] ∧
            (∀ role ∈ roles, roleReasons manifest (latestEvidence evidence) role (approvalFor approvals role) = [])""",
        "guardrails_clear_iff": """∀ (t : Thresholds) (s : Telemetry), breaches t s = [] ↔
            s.ingress_p99_ms ≤ t.max_ingress_p99_ms ∧ s.processing_p99_ms ≤ t.max_processing_p99_ms ∧
            s.error_budget_burn_rate_milli ≤ t.max_error_budget_burn_rate_milli ∧
            s.duplicate_business_effects = 0 ∧ s.unknown_auto_resends = 0 ∧
            s.audit_gaps_or_secret_leaks = 0 ∧ s.cross_tenant_or_fence_violations = 0""",
        "canary_start_iff": """∀ (p approved : Plan) (isReady : Bool) (s : Stage) (atTime : Nat),
            startCanary p approved isReady s atTime = .ok (.CanarySingleCell p.canary_cell atTime atTime 0) ↔
            isReady = true ∧ approved = p ∧ s = .Blocked""",
        "telemetry_valid_iff": """∀ (s : Stage) (sample : Telemetry) (received : Nat),
            telemetryError s sample received = none ↔
            SampleFromActiveStage s sample ∧ sample.window_start_epoch_ms < sample.window_end_epoch_ms ∧
            sample.window_end_epoch_ms ≤ received""",
        "accepted_breach_rolls_back": """∀ (p : Plan) (s : Stage) (sample : Telemetry) (received : Nat)
            (b : Breach) (bs : List Breach), telemetryError s sample received = none →
            breaches p.thresholds sample = b :: bs →
            ingest p s sample received =
              .ok (.HaltedAndRolledBack (b :: bs) p.rollback_bundle.image_digest (activeCells s))""",
        "healthy_canary_windows": """∀ (cell : String) (started through credit : Nat) (sample : Telemetry),
            (sample.window_start_epoch_ms < through →
              healthyStep (.CanarySingleCell cell started through credit) sample =
                .error (.OverlappingCanaryWindow sample.window_start_epoch_ms through)) ∧
            (sample.window_start_epoch_ms = through →
              healthyStep (.CanarySingleCell cell started through credit) sample =
                .ok (.CanarySingleCell cell started sample.window_end_epoch_ms
                  (credit + (sample.window_end_epoch_ms - through)))) ∧
            (through < sample.window_start_epoch_ms →
              healthyStep (.CanarySingleCell cell started through credit) sample =
                .ok (.CanarySingleCell cell started sample.window_end_epoch_ms
                  (sample.window_end_epoch_ms - sample.window_start_epoch_ms)))""",
        "healthy_credit_bounded": """∀ (through credit start stop : Nat),
            credit ≤ through → through ≤ start → start < stop → healthyCredit through credit start stop ≤ stop""",
        "canary_promotion_iff": """∀ (p : Plan) (cell : String) (started through credit : Nat) (next : List String),
            expand p (.CanarySingleCell cell started through credit) next = .ok (promotionStage p [cell] next) ↔
            validExpansion p next = true ∧ p.thresholds.min_canary_observation_ms ≤ credit ∧
            CanaryPromotionTarget p cell next""",
        "canary_only_multicell_rejected": """∀ (p : Plan) (cell : String) (started through credit : Nat),
            1 < p.cells.length → p.thresholds.min_canary_observation_ms ≤ credit →
            expand p (.CanarySingleCell cell started through credit) [cell] = .error .InvalidStageTransition""",
        "expanded_promotion_iff": """∀ (p : Plan) (active next : List String),
            expand p (.ExpandedMultiCell active) next = .ok (promotionStage p active next) ↔
            validExpansion p next = true""",
        "full_cannot_expand": """∀ (p : Plan) (active next : List String),
            expand p (.FullProduction active) next = .error .InvalidStageTransition""",
        "rollback_terminal": """∀ (p : Plan) (bs : List Breach) (digest : String) (fenced next : List String)
            (sample : Telemetry) (time : Nat), let s := Stage.HaltedAndRolledBack bs digest fenced
            startCanary p p true s time = .error .InvalidStageTransition ∧
            ingest p s sample time = .error .InvalidStageTransition ∧
            expand p s next = .error .InvalidStageTransition ∧ activeDigest p s = p.rollback_bundle.image_digest""",
    },
    "LocalAdmission.lean": {
        "broker_admission_iff": """∀ (tenant : Tenant) (id : String) (e : BrokerEnvelope) (key : String),
            brokerAdmission tenant id e = .ok key ↔ brokerAccepts tenant id e ∧ key = e.key""",
        "broker_parsed_admission_iff": """∀ (tenant : Tenant) (id : String)
            (parsed : Option BrokerEnvelope) (key : String), admitParsedBroker tenant id parsed = .ok key ↔
            ∃ e, parsed = some e ∧ brokerAccepts tenant id e ∧ key = e.key""",
        "broker_overlong_rejected": """∀ (parse : ByteArray → Option BrokerEnvelope)
            (tenant : Tenant) (id : String) (raw : ByteArray), 256 < raw.size →
            admitParsedBroker tenant id (boundedBrokerParse parse raw) = .error .invalid""",
        "broker_foreign_tenant_rejected": """∀ (tenant : Tenant) (id : String) (e : BrokerEnvelope),
            e.tenant ≠ tenant.role → brokerAdmission tenant id e = .error .foreignTenant""",
        "broker_canonical_fields_admitted": """∀ (tenant : Tenant) (key : String), validKey key = true →
            brokerAdmission tenant (brokerId tenant key) ⟨tenant.role, "order-v1", key⟩ = .ok key""",
        "as2_admission_iff": """∀ (route : Route) (headers : Headers) (format : LocalAdmission.Format) (id : String),
            admitAs2 (some route) headers = .ok (format, id) ↔
            authenticated route headers ∧ endpointsMatch route headers ∧ orderFormat headers = some format ∧
              synchronous headers ∧ originalId headers = some id""",
        "as2_unconfigured_is_not_found": "∀ headers : Headers, admitAs2 none headers = .error 404",
        "as2_authentication_precedes_admission": """∀ (route : Route) (headers : Headers),
            ¬ authenticated route headers → admitAs2 (some route) headers = .error 401""",
        "as2_content_encoding_rejected": """∀ headers : Headers,
            (values headers "content-encoding").isEmpty = false → orderFormat headers = none""",
        "as2_async_receipt_rejected": """∀ headers : Headers,
            values headers "receipt-delivery-option" ≠ [] → ¬ synchronous headers""",
        "partner_verified_binds_agreement": """∀ (a : PartnerAgreement) (r : PartnerRequest)
            (hint : Option String) (t : Tenant), admitPartner (some a) r hint = .ok t ↔
            r.size ≤ 20480 ∧ a.id = r.id ∧ partnerTenant a.tenant = some t ∧
            partnerPeer a r ∧ r.claimedMic = r.measuredMic ∧ r.orderValid = true""",
        "partner_hint_has_no_authority": """∀ (agreement : Option PartnerAgreement) (r : PartnerRequest)
            (left right : Option String), admitPartner agreement r left = admitPartner agreement r right""",
        "partner_oversized_rejected": """∀ (agreement : Option PartnerAgreement) (r : PartnerRequest)
            (hint : Option String), 20480 < r.size → admitPartner agreement r hint = .error PartnerError.size""",
        "as2_positive_response_iff": """∀ (result : Except ReceiptFailure (Receipt × Option String)) (mdn : String),
            receiptResponse result = (200, some mdn) ↔
            result = .ok (.stored, some mdn) ∨ result = .ok (.duplicate, some mdn)""",
        "as2_quarantined_no_receipt": """∀ mdn : Option String,
            (receiptResponse (.ok (.quarantined, mdn))).2 = none""",
        "as2_mdn_headers_iff": """∀ (boundTenant tenant : Tenant)
            (boundRecipient sender recipient originalId responseId : String) (headers : List String),
            mdnHeaders boundTenant tenant boundRecipient sender recipient originalId responseId = .ok headers ↔
            tenant = boundTenant ∧ recipient = boundRecipient ∧
              mdnIdentifiers sender originalId responseId ∧
              headers = mdnHeaderValues sender recipient responseId""",
    },
    "LocalAuditCheckpoint.lean": {
        "issue_iff": """∀ (hash : Digest) (s : Seal) (o : Observation) (out : Checkpoint),
            issue hash s o = some out ↔
            ClosedPrefix s o ∧ out.target = s.target ∧ Rebuilt hash o s.batchIds out.batches""",
        "issued_exact_scope": """∀ (hash : Digest) (s : Seal) (o : Observation) (out : Checkpoint),
            issue hash s o = some out →
            o.targets = [s.target] ∧ out.target = s.target ∧
            out.batches.map BatchMetadata.batchId = s.batchIds ∧
            (o.batches.map Attestation.batchId).Nodup ∧
            (∀ id, id ∈ s.batchIds ↔ ∃ b ∈ o.batches, b.batchId = id)""",
        "issued_exact_membership": """∀ (hash : Digest) (s : Seal) (o : Observation) (out : Checkpoint),
            issue hash s o = some out →
            o.source.length = s.sourceEvents ∧ o.memberships.length = s.sourceEvents ∧
            (o.source.map SourceRow.key).Nodup ∧ (o.memberships.map Membership.key).Nodup ∧
            (∀ m ∈ o.memberships, m.batchId ∈ s.batchIds) ∧
            (∀ k, (∃ r ∈ o.source, r.key = k) ↔ ∃ m ∈ o.memberships, m.key = k)""",
        "issued_batch_evidence": """∀ (hash : Digest) (s : Seal) (o : Observation) (out : Checkpoint),
            issue hash s o = some out →
            ∀ b ∈ out.batches,
              let rows := nativeRows o b.batchId
              let raw := batchBytes b.batchId rows
              1 ≤ rows.length ∧ rows.length ≤ 100 ∧ b.size = raw.utf8ByteSize ∧ b.size < 64 * 1024 ∧
                hash raw = some b.sha256 ∧
                ∃ a ∈ o.batches, a.batchId = b.batchId ∧ a.recordsMatch = true ∧ a.verifiedSha256 = some b.sha256""",
        "issue_rejects_extended_prefix": """∀ (hash : Digest) (s : Seal) (o : Observation) (out : Checkpoint)
            (batches : List Attestation) (source : List SourceRow) (members : List Membership),
            issue hash s o = some out → (batches ≠ [] ∨ source ≠ [] ∨ members ≠ []) →
            issue hash s { o with
              batches := o.batches ++ batches
              source := o.source ++ source
              memberships := o.memberships ++ members } = none""",
    },
    "LocalAuditNotices.lean": {
        "reconciliation_observation_admitted_iff": """∀ x : Observation,
            observationError x = none ↔ ObservationAdmitted x""",
        "reconciliation_anomaly_alert_iff": """∀ x : Observation,
            evaluate x = .anomaly ↔ ObservationAdmitted x ∧ HasAnomaly x.counts""",
        "reconciliation_backlog_alert_iff": """∀ x : Observation,
            evaluate x = .overdue ↔ ObservationAdmitted x ∧ ¬ HasAnomaly x.counts ∧ BacklogOverdue x""",
        "reconciliation_healthy_iff": """∀ x : Observation,
            evaluate x = .healthy ↔ ObservationAdmitted x ∧ ¬ HasAnomaly x.counts ∧ ¬ BacklogOverdue x""",
        "stage_repeated_alert_preserves_identity": """∀ (state : StageState) (s : Sample) (n : Notice),
            s.status = "alert" → AuditReason s.reason →
            (∀ t, state.lastSample = some t → t < s.started) →
            n ∈ state.notices → n.reason = s.reason → n.closed = none →
            stage state s = .ok ⟨some s.started, closeNotices state.notices s⟩ ∧
              n ∈ closeNotices state.notices s""",
        "settle_replay_preserves_receipt": """∀ (inbox : Inbox) (d : Delivery) (prior : Receipt),
            deliveryAdmitted d = true → d.utc = true → inbox.scope = some d.scope →
            inbox.rows.find? (fun r => r.id == d.receipt.id) = some prior →
            prior.reason = d.receipt.reason → settle inbox d = .ok ("duplicate", inbox)""",
        "settle_conflicting_content_rejected": """∀ (inbox : Inbox) (d : Delivery) (prior : Receipt),
            deliveryAdmitted d = true → d.utc = true → inbox.scope = some d.scope →
            inbox.rows.find? (fun r => r.id == d.receipt.id) = some prior →
            prior.reason ≠ d.receipt.reason → settle inbox d = .error "broker_notice_conflict" """,
        "settle_fresh_stores_exact_receipt": """∀ (inbox : Inbox) (d : Delivery),
            deliveryAdmitted d = true → d.utc = true → (inbox.scope = none ∨ inbox.scope = some d.scope) →
            inbox.rows.find? (fun r => r.id == d.receipt.id) = none →
            settle inbox d = .ok ("stored", ⟨some d.scope, inbox.rows ++ [d.receipt]⟩)""",
        "monitor_receipt_binding_iff": """∀ (inbox : MonitorInbox) (expected : Receipt),
            checkMonitorReceipt inbox expected = .ok () ↔
            inbox.available = true ∧ inbox.actual = some inbox.expected ∧
            inbox.rows.filter (fun r => r.id == expected.id) = [expected]""",
        "sql_receipt_binding_iff": """∀ (sql : SqlReceipt) (expected : Receipt),
            checkSqlReceipt sql expected = .ok () ↔
            0 < sql.bytes ∧ sql.bytes ≤ 4096 ∧ sql.actualDigest = sql.expectedDigest ∧
            sql.actual = ⟨1, sql.expectedQueue, expected⟩""",
        "verified_ack_requires_exact_receipt": """∀ x : AckInput,
            verifyAck x = .ok () ↔ IndependentSigner x ∧ AckIdentity x ∧ checkReceipt x = .ok () ∧
            x.signatureAccepted = true ∧ AckTimeline x""",
    },
    "LocalCredentialExpiry.lean": {
        "stale_observation_iff": """∀ x : ExpiryRequest, checkRequest x = .error .staleObservation ↔
            (1 ≤ x.warnDays ∧ 1 ≤ x.maxAgeHours) ∧ pinSyntax x.expectedPin = true ∧
            x.observedAt ≤ x.asOf ∧ ¬ x.asOf - x.observedAt ≤ x.maxAgeHours * 3600""",
        "pinned_dates_iff": """∀ (pin : String) (evidence : Intake) (dates : LeafDates),
            pinnedDates pin evidence = .ok dates ↔ PinnedLeaf pin evidence dates""",
        "expiry_admissible_iff": """∀ (x : ExpiryRequest) (evidence : Intake) (dates : LeafDates),
            expiryDates x evidence = .ok dates ↔
            RequestBounds x ∧ PinnedLeaf x.expectedPin evidence dates ∧
            dates.notBefore < dates.notAfter ∧ dates.notBefore ≤ x.observedAt""",
        "expiry_decision_iff": """∀ (x : ExpiryRequest) (evidence : Intake) (result : ExpiryDecision),
            decideExpiry x evidence = .ok result ↔
            ∃ dates : LeafDates, RequestBounds x ∧ PinnedLeaf x.expectedPin evidence dates ∧
            dates.notBefore < dates.notAfter ∧ dates.notBefore ≤ x.observedAt ∧
            result.notAfter = dates.notAfter ∧ ExpiryWindow x result.notAfter result.status""",
    },
    "LocalRecovery.lean": {
        "recovery_targets_iff": """∀ (limits : Limits) (incident commit ack : Int),
            (meetsRpo limits incident commit = true ↔ incident - commit ≤ limits.rpo * second) ∧
            (meetsRto limits incident ack = true ↔ ack - incident ≤ limits.rto * second)""",
        "four_system_prefix_is_shortest": """∀ (counts : Four Nat) (n : Nat),
            n ≤ commonLength counts ↔ n ≤ counts.db ∧ n ≤ counts.blob ∧ n ≤ counts.audit ∧ n ≤ counts.partner""",
        "derived_prefix_requires_nonempty_verified_counts": """∀ (i : ReadbackInput) (n : Nat),
            derivePrefix i = some n →
            ∃ counts, verifiedCounts i = some counts ∧ n = commonLength counts ∧ 0 < n""",
        "approved_objectives_are_bounded": """∀ (input : ApprovedLimits) (report : ReadbackReport),
            approvedObjectives input report = true →
            0 < input.limits.rpo ∧ input.limits.rpo ≤ 2147483647 ∧
            0 < input.limits.rto ∧ input.limits.rto ≤ 2147483647""",
        "reconciliation_requires_fences_and_prefix": """∀ (s : Source) (r : Reconciliation)
            (approved : Option ApprovedLimits) (report : Option ReadbackReport),
            reconcile s r approved report = true → FenceOrder s r ∧ Suppression s r ∧
            0 ≤ s.epoch ∧ r.previous = s.epoch ∧ r.previous < r.epoch ∧ r.rows ≠ [] ∧ r.rows = s.rows.take r.rows.length""",
        "resumption_requires_fresh_dispatch": """∀ (r : Resumption) (reconciled : Int) (suppressed : List String)
            (d : Dispatch), resume r reconciled suppressed = true → d ∈ r.emitted →
            ResumeOrder reconciled r ∧ disjoint suppressed (r.emitted.map Dispatch.id) = true ∧
            (r.emitted.map Dispatch.id).contains r.probe = true ∧ DispatchWindow r d""",
        "cutover_requires_current_epoch_and_past_approval": """∀ (rec : Reconciliation) (approval : Approval)
            (current checkedAt : Int), cutoverOrder rec approval current checkedAt = true ↔
            current = rec.previous ∧ rec.reconciled ≤ approval.approved ∧ approval.approved ≤ checkedAt""",
        "approved_recovery_binds_exact_reconciliation": """∀ (i : ApprovalInput) (v : Verdict),
            approvedRecovery i = some v → review i = true ∧ i.finalRec = some i.expectedRec ∧
            i.finalApprovedText = some i.approval.approvedText""",
        "transient_after_publish_is_rejected": """∀ (key : String) (t : Transient),
            transientSuccessor "publish" key t = none""",
        "bracket_requires_new_post_reversal_order": """∀ (request reversed pre began ack ms : Int),
            ackBracket request reversed pre began ack = some ms →
            BracketEvidence request reversed pre began ack ∧ ms = (ack - pre) / 1000""",
        "paired_arm_observations_bind_roles_request_and_timeline": """∀ (i : ArmJoin), armCorrelated i = true →
            i.observed.before.roles = i.roles ∧ i.observed.after.roles = i.roles.reverse ∧
            i.observed.post.id = i.expectedId ∧ i.observed.postOperation = i.expectedOperation ∧
            i.observed.pollOperation = i.expectedOperation ∧ i.observed.pollId = i.expectedId ∧ ArmTimeline i""",
        "paired_inventory_requires_distinct_fences": """∀ (i : InventoryJoin), inventoryCorrelated i = true →
            i.before.epoch ≠ i.after.epoch ∧ i.lastAck ≤ i.after.fencedFrom""",
        "paired_blob_reads_require_stable_etag_and_window": """∀ (i : BlobPair) (r : BlobRead),
            blobPaired i = true → r ∈ i.reads →
            ∃ entry ∈ i.before.items, entry ∈ i.after.items ∧ BlobLease i r entry""",
        "paired_queue_requires_two_empty_observations": """∀ (i : QueuePair), queuePaired i = true ↔
            queueEmpty i.before ∧ queueEmpty i.after ∧ i.opened ≤ i.before.observedAt ∧
            i.before.observedAt ≤ i.after.observedAt ∧ i.after.observedAt ≤ i.captured""",
        "retain_iff_accepted_transport": """∀ (state : DeliveryState) (attempt : Bool) (transport : Option Bool),
            classifySuppression state attempt transport = some .retain ↔
            state = .transportConfirmed ∧ attempt = true ∧ transport = some true""",
        "hold_iff_unknown_without_transport": """∀ (state : DeliveryState) (attempt : Bool) (transport : Option Bool),
            classifySuppression state attempt transport = some .hold ↔
            state = .unknown ∧ attempt = true ∧ transport = none""",
        "ignore_iff_unattempted_queued": """∀ (state : DeliveryState) (attempt : Bool) (transport : Option Bool),
            classifySuppression state attempt transport = some .ignore ↔
            state = .queued ∧ attempt = false ∧ transport = none""",
        "sql_projection_requires_bounded_unique_join": """∀ (s : SqlSuppressionTables) (frames : SuppressionFrames),
            projectSuppression s = some frames → s.Bound ∧ s.Joined""",
    },
    "LocalCapacityEvidence.lean": {
        "accepted_row_correlates_exact_identity": """∀ (run : Run) (previous : Option Message) (seen : Seen)
            (offer : Offer) (receipt : Receipt) (commit : Commit) (row : CheckedRow run previous seen offer receipt commit),
            checkRow run previous seen offer receipt commit = .ok row →
            offer.message.validFor run.run_id = true ∧ offer.message.orderedAfter previous = true ∧
              offer.message = receipt.message ∧ offer.message = commit.message""",
        "accepted_row_matches_planned_slot": """∀ (run : Run) (previous : Option Message) (seen : Seen)
            (offer : Offer) (receipt : Receipt) (commit : Commit) (row : CheckedRow run previous seen offer receipt commit),
            checkRow run previous seen offer receipt commit = .ok row →
            run.driver row.id = some row.driver ∧ offer.message.tenant_id = tenantRole row.driver.tenant ∧
            receipt.cell = row.driver.cell ∧ commit.cell = row.driver.cell ∧
            sequenceNumber row.digits = some (seen row.id + 1) ∧
            seen row.id + 1 ≤ run.window_seconds * row.driver.rate_per_second ∧
            (offer.offered_unix_us - run.start_unix_us) / secondUs = seen row.id / row.driver.rate_per_second""",
        "accepted_logs_have_equal_lengths": """∀ (run : Run) (offers : List Offer) (receipts : List Receipt)
            (commits : List Commit) (previous : Option Message) (seen : Seen) (result : List Sample × Seen),
            collectRows run previous seen offers receipts commits = .ok result →
            offers.length = receipts.length ∧ offers.length = commits.length""",
        "accepted_cohort_completes_plan": """∀ (run : Run) (offers : List Offer) (receipts : List Receipt)
            (commits : List Commit) (samples : List Sample), collect run offers receipts commits = .ok samples →
            ∃ seen, collectRows run none (fun _ => 0) offers receipts commits = .ok (samples, seen) ∧
              allDriversComplete run seen = true""",
        "accepted_worker_owns_declared_driver": """∀ (run : Run) (runId cell tenant id : String)
            (owned : OwnedDriver run runId cell tenant id), workerDriver run runId cell tenant id = .ok owned →
            run.run_id = runId ∧ run.driver id = some owned.driver ∧
            owned.driver.tenant = tenant ∧ owned.driver.cell = cell""",
        "accepted_worker_bounds_match_declared_driver": """∀ (run : Run) (runId cell tenant id : String)
            (owned : OwnedDriver run runId cell tenant id) (bounds : String × String),
            workerDriver run runId cell tenant id = .ok owned → workerBounds run runId cell tenant id = .ok bounds →
            bounds = (run.run_id ++ "-" ++ id ++ "-" ++ "0000001",
              run.run_id ++ "-" ++ id ++ "-" ++ pad7 (run.window_seconds * owned.driver.rate_per_second))""",
        "allowed_claim_uses_planned_key_range": """∀ (runId tenant id : String) (count : Nat) (candidate : WorkerCandidate),
            claimAllowed runId tenant id count candidate = true →
            ∃ digits seq, splitKey runId candidate.key = some (id, digits) ∧
              sequenceNumber digits = some seq ∧ 1 ≤ seq ∧ seq ≤ count""",
        "accepted_worker_duration_in_bounds": """∀ seconds : String, durationAllowed seconds = true →
            ∃ n, rustUnsigned seconds = some n ∧ 1 ≤ n ∧ n ≤ 3900""",
        "accepted_pin_matches_actual_hash": """∀ (pin : Option String) (actualHash : String),
            pinAccepted pin actualHash = .ok () → pin = some actualHash""",
        "pending_snapshot_half_open": """∀ (atUs : Nat) (sample : Sample), pendingAt atUs sample = true →
            sample.durable ≤ atUs ∧ atUs < sample.commit""",
        "accepted_frame_is_bounded_object": """∀ (bytes : Nat) (utf8 objectStart : Bool),
            frame bytes utf8 objectStart = .ok true → bytes ≤ 4096 ∧ objectStart = true""",
    },
    "LocalAuditEvidence.lean": {
        "audit_accepts_iff": """∀ x : AuditInput, auditAccepts x = true ↔
            AuditBounds x ∧ AuditAligned 1 x.manifest x.evidence""",
        "audit_aligned_same_count": """∀ (position : Int) (ms : List ManifestRow) (es : List EvidenceRow),
            AuditAligned position ms es → ms.length = es.length""",
        "inventory_exact_membership_iff": """∀ x : InventoryInput, inventoryAccepts x = true ↔
            x.pages.length ≤ 33 ∧ x.pages.flatten.Pairwise (fun b c => b.name ≠ c.name) ∧
            (∀ e ∈ x.expected, ∃ b ∈ x.pages.flatten, ListingMatches e b) ∧
            (∀ b ∈ x.pages.flatten, ∃ e ∈ x.expected, ListingMatches e b)""",
        "retention_elapsed_iff": """∀ created now : Int,
            retentionElapsed created now = true ↔ created + 87000 ≤ now""",
        "release_accepts_iff": """∀ x : ReleaseInput,
            releaseAccepts x = true ↔ PlanValid x.plan ∧ RequestApproved x ∧ RequestBound x""",
        "accepted_release_exact_target": """∀ x : ReleaseInput, releaseAccepts x = true →
            targetAndReceipts x.plan x.request.environment = some (x.request.targetSha256, x.request.previousStages)""",
        "attested_accepts_iff": """∀ x : AttestedInput, attestedAccepts x = true ↔
            (PlanValid x.release.plan ∧ RequestApproved x.release ∧ RequestBound x.release) ∧
            PinsBound x ∧ x.intakeSucceeded = true""",
        "attested_preview_binds_selection": """∀ (x : AttestedInput) (r : AttestedPreview),
            attestedPreview x = some r → PinsBound x ∧ r.selection = selection x""",
    },
    "LocalWalEvidence.lean": {
        "summarize_iff": """∀ (q : Queue) (rows : List Sample) (out : Report),
            summarize q rows = some out ↔
            ∃ first rest, rows = first :: rest ∧ QueueValid q ∧ EvidenceValid (windowOf q) first rest ∧
              out = buildReport (windowOf q) first rest""",
        "accepted_writer_continuity": """∀ {q : Queue} {rows : List Sample} {out : Report},
            summarize q rows = some out →
            (∀ s ∈ rows, s.generation.runId = q.runId ∧ s.inRecovery = false ∧
              s.generation = out.generation) ∧ rows.Pairwise Advances""",
        "accepted_brackets_final_commit": """∀ {q : Queue} {rows : List Sample} {out : Report},
            summarize q rows = some out →
            out.firstAt < (windowOf q).start ∧
              (∃ s ∈ rows, (windowOf q).start ≤ s.sampledAt ∧ s.sampledAt < (windowOf q).finish) ∧
              (windowOf q).finish ≤ out.lastAt ∧ q.lastCommit ≤ out.lastAt""",
        "accepted_exact_deltas": """∀ {q : Queue} {rows : List Sample} {out : Report},
            summarize q rows = some out →
            ∃ first rest, rows = first :: rest ∧
              let last := rest.getLastD first
              out.firstAt = first.sampledAt ∧ out.lastAt = last.sampledAt ∧ out.sampleCount = rows.length ∧
                out.withinCount = withinCount (windowOf q) rows ∧
                first.counts.bytes + out.delta.bytes = last.counts.bytes ∧
                first.counts.records + out.delta.records = last.counts.records ∧
                first.counts.fpi + out.delta.fpi = last.counts.fpi ∧
                first.counts.lsn + out.delta.lsn = last.counts.lsn""",
        "accepted_framing_iff": """∀ (queueBytes : Nat) (frames : List Frame),
            acceptsFraming queueBytes frames = true ↔
            queueBytes ≤ 1048576 ∧ ∀ f ∈ frames, f.bytes ≤ 4096 ∧ f.newline = true""",
    },
}

ORDER_TEST = "tests/local_edi.rs::lean_oracle_matches_rust_and_postgres"
LEDGER_TEST = "tests/local_edi/ledger_trace.rs::lean_ledger_trace_matches_postgres"
DELIVERY_TEST = "tests/local_edi/ledger_trace.rs::lean_delivery_trace_matches_postgres"
GRAPH_TEST = "tests/local_edi/governance_trace.rs::lean_graph_trace_matches_rust"
AI_TEST = "tests/local_edi/governance_trace.rs::lean_ai_trace_matches_rust"

CORE_TRACE_CASES = {
    ORDER_TEST: (
        r"Lean/Rust/SQL: ([1-9][0-9]{0,8}) exact persisted totals; ([1-9][0-9]{0,8}) rejected vectors\.", 111,
    ),
    LEDGER_TEST: (
        r"Lean/Rust/SQL: ([1-9][0-9]{0,8}) matched ledger transitions across four traces\.", 116,
    ),
    DELIVERY_TEST: (
        r"Lean/Rust/SQL: ([1-9][0-9]{0,8}) matched delivery transitions across four traces\.", 202,
    ),
    GRAPH_TEST: (r"Lean/Rust: ([1-9][0-9]{0,8}) matched graph vectors\.", 44),
    AI_TEST: (r"Lean/Rust: ([1-9][0-9]{0,8}) matched AI vectors\.", 70),
}

QUALIFICATION_TEST = "tests/lean_capacity.rs::lean_capacity_qualification_matches_rust"
SAMPLE_STATS_TEST = "tests/lean_capacity.rs::lean_capacity_sample_stats_match_rust"
RUN_PLAN_TEST = "tests/lean_capacity.rs::lean_capacity_run_plan_matches_rust"
GRAPH_RUNTIME_TEST = "tests/lean_governance_ops.rs::lean_graph_runtime_matches_rust"
GRAPH_TRAVERSAL_TEST = "tests/lean_governance_ops.rs::lean_graph_traversal_matches_rust"
EVIDENCE_INDEX_TEST = "tests/lean_governance_ops.rs::lean_evidence_index_matches_rust"
CONFIG_TEST = "tests/lean_config.rs::lean_configuration_matches_rust"
WIRE_TEST = "tests/lean_wire.rs::lean_wire_trace_matches_rust"
PROMPT_TEST = "tests/lean_governance_ops.rs::lean_prompt_policy_matches_rust"
RAW_TEST = "tests/lean_raw.rs::lean_raw_placement_matches_rust"
P4_DELIVERY_TEST = "tests/lean_protocol.rs::lean_p4_delivery_trace_matches_rust"
P4_ROUTING_TEST = "tests/lean_protocol.rs::lean_p4_routing_trace_matches_rust"
P4_SCHEDULER_TEST = "tests/lean_protocol.rs::lean_p4_scheduler_trace_matches_rust"
P6_READINESS_TEST = "tests/lean_release.rs::lean_release_readiness_matches_rust"
P6_ROLLOUT_TEST = "tests/lean_release.rs::lean_release_rollout_matches_rust"
BROKER_TEST = "src/broker.rs::broker::tests::lean_broker_envelope_matches"
AS2_MDN_TEST = "src/as2_mdn.rs::as2_mdn::tests::lean_as2_mdn_metadata_matches"
AS2_HEADERS_TEST = "src/bin/edi_local_gateway/as2.rs::as2::tests::lean_as2_gateway_headers_match"
AS2_RECEIPTS_TEST = "src/bin/edi_local_gateway/as2.rs::as2::tests::lean_as2_gateway_receipts_match"
AS2_IDS_TEST = "tests/lean_admission.rs::lean_as2_admission_ids_match"
AS2_AGREEMENT_TEST = "tests/lean_admission.rs::lean_as2_partner_agreement_matches"
RECOVERY_TEST = "tests/lean_recovery.rs::lean_recovery_evidence_matches_python"
SUPPRESSION_TEST = "tests/lean_recovery.rs::lean_sql_suppression_projection_matches_python"
CAPACITY_CLAIM_TEST = "tests/lean_capacity_evidence.rs::lean_capacity_worker_claim_scope_matches_postgres"
CAPACITY_FRAMING_TEST = "tests/lean_capacity_evidence.rs::lean_capacity_collector_framing_matches_rust"
CAPACITY_QUEUE_TEST = "tests/lean_capacity_evidence.rs::lean_capacity_collector_queue_matches_rust"
CAPACITY_RECONCILE_TEST = "tests/lean_capacity_evidence.rs::lean_capacity_collector_reconciliation_matches_rust"
CAPACITY_PREFIX_TEST = "tests/lean_capacity_evidence.rs::lean_capacity_driver_prefix_matches_rust"
CAPACITY_PREFLIGHT_TEST = "tests/lean_capacity_evidence.rs::lean_capacity_worker_inputs_match_rust"
AUDIT_EVIDENCE_TEST = "tests/lean_audit_evidence.rs::lean_audit_evidence_matches_python"
AUDIT_CHECKPOINT_TEST = "tests/lean_audit_checkpoint.rs::lean_audit_checkpoint_matches_python"
AUDIT_NOTICES_TEST = "tests/lean_audit_notices.rs::lean_audit_notices_matches_python"
CREDENTIAL_EXPIRY_TEST = "tests/lean_credential_expiry.rs::lean_credential_expiry_matches_python"
WAL_EVIDENCE_TEST = "tests/lean_wal_evidence.rs::lean_wal_evidence_matches_python"
POSTGRES_EXTRA_TRACES = {
    CAPACITY_CLAIM_TEST: (r"Lean/PostgreSQL: ([1-9][0-9]{0,8}) matched capacity worker claim cohorts\.", 4),
}

RUNTIME_TRACE_CASES = {
    QUALIFICATION_TEST: ("capacity qualification", 282),
    SAMPLE_STATS_TEST: ("capacity sample statistic", 154),
    RUN_PLAN_TEST: ("capacity run plan", 176),
    GRAPH_RUNTIME_TEST: ("graph runtime", 110),
    GRAPH_TRAVERSAL_TEST: ("graph traversal", 96),
    EVIDENCE_INDEX_TEST: ("evidence index", 44),
    CONFIG_TEST: ("configuration", 49),
    WIRE_TEST: ("wire and order", 940),
    PROMPT_TEST: ("prompt policy", 60),
    RAW_TEST: ("raw placement", 80),
    P4_DELIVERY_TEST: ("P4 delivery transition", 1856),
    P4_ROUTING_TEST: ("P4 routing transition", 2102),
    P4_SCHEDULER_TEST: ("P4 scheduler transition", 4200),
    P6_READINESS_TEST: ("release readiness", 544),
    P6_ROLLOUT_TEST: ("release rollout transition", 274),
    BROKER_TEST: ("broker envelope", 68),
    AS2_MDN_TEST: ("AS2 MDN metadata", 24),
    AS2_HEADERS_TEST: ("AS2 admission", 71),
    AS2_RECEIPTS_TEST: ("AS2 receipt", 12),
    AS2_IDS_TEST: ("AS2 IDs", 26),
    AS2_AGREEMENT_TEST: ("AS2 partner agreement", 192),
    RECOVERY_TEST: ("recovery evidence", 129),
    SUPPRESSION_TEST: ("SQL suppression projection", 61),
    CAPACITY_FRAMING_TEST: ("capacity collector row framing", 33),
    CAPACITY_QUEUE_TEST: ("capacity collector queue evidence", 16),
    CAPACITY_RECONCILE_TEST: ("capacity collector reconciliation", 82),
    CAPACITY_PREFIX_TEST: ("capacity driver key prefix", 72),
    CAPACITY_PREFLIGHT_TEST: ("capacity worker input preflight", 70),
    AUDIT_EVIDENCE_TEST: ("audit evidence", 99),
    AUDIT_CHECKPOINT_TEST: ("audit checkpoint", 85),
    AUDIT_NOTICES_TEST: ("audit notice", 80),
    CREDENTIAL_EXPIRY_TEST: ("credential expiry", 78),
    WAL_EVIDENCE_TEST: ("R12 WAL evidence", 65),
}
TRACE_CASES = CORE_TRACE_CASES.keys() | RUNTIME_TRACE_CASES.keys()

INVARIANT_COVERAGE = {
    "INV-01": ((
        "LocalLedger.put_preserves_other_tenant", "LocalLedger.foreign_consume_preserves_state",
    ), (LEDGER_TEST, DELIVERY_TEST)),
    "INV-02": ((
        "LocalLedger.duplicate_receive_preserves_state", "LocalLedger.occupied_business_key_rejects_apply",
    ), (LEDGER_TEST,)),
    "INV-03": ((
        "LocalLedger.live_apply_commits_bundle", "LocalLedger.abort_apply_preserves_state",
        "LocalLedger.offer_requires_applied",
    ), (LEDGER_TEST, DELIVERY_TEST)),
    "INV-04": ((
        "LocalLedger.no_live_fence_rejects_apply", "LocalLedger.unknown_delivery_cannot_restart",
    ), (LEDGER_TEST, DELIVERY_TEST)),
    "INV-05": ((
        "LocalOrder.amountOracle_eq_some_iff", "LocalOrder.amountOracle_total_bounds",
    ), (ORDER_TEST,)),
    "INV-06": ((
        "LocalGovernance.projection_applies_iff", "LocalGovernance.projection_retains_or_installs_provenance",
        "LocalGovernance.revoked_foreign_denied", "LocalGovernance.tombstoned_denied",
    ), (GRAPH_TEST,)),
    "INV-07": ((
        "LocalGovernance.approval_changes_version_iff", "LocalGovernance.copilot_writes_denied",
        "LocalGovernance.unavailable_advisory_skips",
    ), (AI_TEST,)),
    "INV-08": ((
        "LocalLedger.queued_delivery_settles", "LocalLedger.interrupted_sender_reaches_manual",
    ), (DELIVERY_TEST,)),
}
POSTGRES_COVERAGE = {
    "capacity-worker-claims": ((
        "LocalCapacityEvidence.accepted_worker_bounds_match_declared_driver",
        "LocalCapacityEvidence.allowed_claim_uses_planned_key_range",
    ), (CAPACITY_CLAIM_TEST,)),
}
RUNTIME_COVERAGE = {
    "capacity-evidence-correlation": ((
        "LocalCapacityEvidence.accepted_row_correlates_exact_identity",
        "LocalCapacityEvidence.accepted_row_matches_planned_slot",
        "LocalCapacityEvidence.accepted_logs_have_equal_lengths",
        "LocalCapacityEvidence.accepted_cohort_completes_plan",
        "LocalCapacityEvidence.accepted_worker_owns_declared_driver",
        "LocalCapacityEvidence.accepted_worker_duration_in_bounds",
        "LocalCapacityEvidence.accepted_pin_matches_actual_hash",
        "LocalCapacityEvidence.pending_snapshot_half_open",
        "LocalCapacityEvidence.accepted_frame_is_bounded_object",
    ), (CAPACITY_FRAMING_TEST, CAPACITY_QUEUE_TEST, CAPACITY_RECONCILE_TEST, CAPACITY_PREFIX_TEST, CAPACITY_PREFLIGHT_TEST)),
    "capacity-cohort-and-balance": ((
        "LocalCapacity.offered_cohort_iff", "LocalCapacity.imbalanced_cell_rejected",
    ), (QUALIFICATION_TEST,)),
    "capacity-qualification": ((
        "LocalCapacity.incomplete_histogram_rejected", "LocalCapacity.accepted_within_p99_limits",
    ), (QUALIFICATION_TEST,)),
    "capacity-statistics-and-sizing": ((
        "LocalCapacity.size_with_no_effective_capacity", "LocalCapacity.empty_samples_never_pass",
    ), (SAMPLE_STATS_TEST,)),
    "capacity-run-plan": (("LocalCapacity.outside_window_rejected",), (RUN_PLAN_TEST,)),
    "capacity-wal-evidence": ((
        "LocalWalEvidence.summarize_iff", "LocalWalEvidence.accepted_writer_continuity",
        "LocalWalEvidence.accepted_brackets_final_commit", "LocalWalEvidence.accepted_exact_deltas",
        "LocalWalEvidence.accepted_framing_iff",
    ), (WAL_EVIDENCE_TEST,)),
    "graph-rebuild-and-freshness": ((
        "LocalGovernanceOps.switch_requires_complete_projection", "LocalGovernanceOps.out_of_range_depth_rejected",
        "LocalGovernanceOps.clock_before_commit_is_not_stale",
    ), (GRAPH_RUNTIME_TEST,)),
    "graph-bounded-traversal": ((
        "LocalGovernanceOps.invisible_edge_blocks_chain", "LocalGovernanceOps.chain_depth_bound",
    ), (GRAPH_TRAVERSAL_TEST,)),
    "evidence-index-and-citations": ((
        "LocalGovernanceOps.mismatched_dimension_rejected", "LocalGovernanceOps.zero_search_limit_returns_nothing",
        "LocalGovernanceOps.first_unknown_citation_rejected",
    ), (EVIDENCE_INDEX_TEST,)),
    "deployment-profile-and-tenancy": ((
        "LocalConfig.implicit_profile_is_not_managed", "LocalConfig.implicit_tenancy_shares_database",
        "LocalConfig.dedicated_tenants_get_different_databases",
    ), (CONFIG_TEST,)),
    "wire-framing-and-inbound-mapping": ((
        "LocalWire.enforceSize_over_limit", "LocalWire.trailer_eq_true_iff", "LocalWire.exactMinor_eq_some_iff",
        "LocalWire.parseEdifact_refines_order", "LocalWire.parseX12_refines_order", "LocalWire.normalize_eq_ok_iff",
    ), (WIRE_TEST,)),
    "wire-outbound-canonicalization": ((
        "LocalWire.padWire_eq_ok_iff", "LocalWire.checkOutbound_eq_ok_iff",
    ), (WIRE_TEST,)),
    "prompt-deny-list": (("LocalGovernanceOps.forbidden_marker_denied",), (PROMPT_TEST,)),
    "raw-evidence-placement": ((
        "LocalRaw.tenant_paths_separate", "LocalRaw.invalid_length_rejects_hash",
        "LocalRaw.mismatched_content_rejected",
    ), (RAW_TEST,)),
    "p4-delivery-axes": ((
        "LocalProtocol.unknown_resend_requires_authority", "LocalProtocol.downstream_ack_blocks_resend",
        "LocalProtocol.stale_mdn_preserves_delivery", "LocalProtocol.retry_start_advances_attempt",
        "LocalProtocol.downstream_ack_preserves_other_axes", "LocalProtocol.downstream_ack_confirms_and_blocks_retry",
    ), (P4_DELIVERY_TEST,)),
    "p4-cell-routing": ((
        "LocalProtocol.route_write_preserves_other_tenant", "LocalProtocol.registered_route_rejects_replacement",
        "LocalProtocol.worker_requires_current_serving_route", "LocalProtocol.begin_revokes_cached_and_worker_routes",
        "LocalProtocol.drain_parks_inflight", "LocalProtocol.drain_overflow_preserves_route",
        "LocalProtocol.source_fences_require_both", "LocalProtocol.verify_delta_requires_source_digest",
        "LocalProtocol.cutover_exhausted_epoch_preserves_route", "LocalProtocol.cutover_requires_verified_dual_fences",
    ), (P4_ROUTING_TEST,)),
    "p4-tenant-scheduling": ((
        "LocalProtocol.scheduler_admission_iff", "LocalProtocol.scheduler_preserves_other_tenant",
        "LocalProtocol.scheduler_admission_preserves_quota", "LocalProtocol.scheduler_reset_restores_quota",
    ), (P4_SCHEDULER_TEST,)),
    "release-requirement-scope-and-dr": ((
        "LocalRelease.mandatory_scope_iff", "LocalRelease.dr_objectives_iff",
        "LocalRelease.normalized_same_region_rejected", "LocalRelease.valid_plan_iff",
        "LocalRelease.evidence_scope_iff",
    ), (P6_READINESS_TEST,)),
    "release-evidence-and-approval": ((
        "LocalRelease.latest_evidence_bound", "LocalRelease.required_evidence_iff",
        "LocalRelease.approval_record_iff", "LocalRelease.approval_collisions_iff", "LocalRelease.release_readiness_iff",
    ), (P6_READINESS_TEST,)),
    "release-canary-and-rollback": ((
        "LocalRelease.guardrails_clear_iff", "LocalRelease.canary_start_iff", "LocalRelease.telemetry_valid_iff",
        "LocalRelease.accepted_breach_rolls_back", "LocalRelease.healthy_canary_windows",
        "LocalRelease.healthy_credit_bounded", "LocalRelease.canary_promotion_iff",
        "LocalRelease.canary_only_multicell_rejected", "LocalRelease.expanded_promotion_iff",
        "LocalRelease.full_cannot_expand", "LocalRelease.rollback_terminal",
    ), (P6_ROLLOUT_TEST,)),
    "broker-envelope": ((
        "LocalAdmission.broker_admission_iff", "LocalAdmission.broker_parsed_admission_iff",
        "LocalAdmission.broker_overlong_rejected", "LocalAdmission.broker_foreign_tenant_rejected",
        "LocalAdmission.broker_canonical_fields_admitted",
    ), (BROKER_TEST,)),
    "as2-admission-and-receipt": ((
        "LocalAdmission.as2_admission_iff", "LocalAdmission.as2_unconfigured_is_not_found",
        "LocalAdmission.as2_authentication_precedes_admission", "LocalAdmission.as2_content_encoding_rejected",
        "LocalAdmission.as2_async_receipt_rejected", "LocalAdmission.as2_positive_response_iff",
        "LocalAdmission.as2_quarantined_no_receipt", "LocalAdmission.as2_mdn_headers_iff",
    ), (AS2_HEADERS_TEST, AS2_IDS_TEST, AS2_RECEIPTS_TEST, AS2_MDN_TEST)),
    "as2-partner-agreement": ((
        "LocalAdmission.partner_verified_binds_agreement", "LocalAdmission.partner_hint_has_no_authority",
        "LocalAdmission.partner_oversized_rejected",
    ), (AS2_AGREEMENT_TEST,)),
    "p3-checkpoint-and-suppression": ((
        "LocalRecovery.four_system_prefix_is_shortest", "LocalRecovery.derived_prefix_requires_nonempty_verified_counts",
        "LocalRecovery.reconciliation_requires_fences_and_prefix", "LocalRecovery.resumption_requires_fresh_dispatch",
    ), (RECOVERY_TEST,)),
    "p3-recovery-admission": ((
        "LocalRecovery.recovery_targets_iff", "LocalRecovery.approved_objectives_are_bounded",
        "LocalRecovery.cutover_requires_current_epoch_and_past_approval",
        "LocalRecovery.approved_recovery_binds_exact_reconciliation",
    ), (RECOVERY_TEST,)),
    "p3-ha-evidence-correlation": ((
        "LocalRecovery.transient_after_publish_is_rejected",
        "LocalRecovery.bracket_requires_new_post_reversal_order",
        "LocalRecovery.paired_arm_observations_bind_roles_request_and_timeline",
        "LocalRecovery.paired_inventory_requires_distinct_fences",
        "LocalRecovery.paired_blob_reads_require_stable_etag_and_window",
        "LocalRecovery.paired_queue_requires_two_empty_observations",
    ), (RECOVERY_TEST,)),
    "p3-suppression-projection": ((
        "LocalRecovery.retain_iff_accepted_transport", "LocalRecovery.hold_iff_unknown_without_transport",
        "LocalRecovery.ignore_iff_unattempted_queued", "LocalRecovery.sql_projection_requires_bounded_unique_join",
    ), (SUPPRESSION_TEST,)),
    "p3-audit-evidence": ((
        "LocalAuditEvidence.audit_accepts_iff", "LocalAuditEvidence.audit_aligned_same_count",
        "LocalAuditEvidence.inventory_exact_membership_iff", "LocalAuditEvidence.retention_elapsed_iff",
    ), (AUDIT_EVIDENCE_TEST,)),
    "p3-audit-checkpoint-issuance": ((
        "LocalAuditCheckpoint.issue_iff", "LocalAuditCheckpoint.issued_exact_scope",
        "LocalAuditCheckpoint.issued_exact_membership", "LocalAuditCheckpoint.issued_batch_evidence",
        "LocalAuditCheckpoint.issue_rejects_extended_prefix",
    ), (AUDIT_CHECKPOINT_TEST,)),
    "p3-audit-reconciliation-health": ((
        "LocalAuditNotices.reconciliation_observation_admitted_iff",
        "LocalAuditNotices.reconciliation_anomaly_alert_iff", "LocalAuditNotices.reconciliation_backlog_alert_iff",
        "LocalAuditNotices.reconciliation_healthy_iff",
    ), (AUDIT_NOTICES_TEST,)),
    "p3-audit-notification-deduplication": ((
        "LocalAuditNotices.stage_repeated_alert_preserves_identity",
        "LocalAuditNotices.settle_replay_preserves_receipt", "LocalAuditNotices.settle_conflicting_content_rejected",
        "LocalAuditNotices.settle_fresh_stores_exact_receipt",
    ), (AUDIT_NOTICES_TEST,)),
    "p3-audit-oncall-receipt-binding": ((
        "LocalAuditNotices.monitor_receipt_binding_iff", "LocalAuditNotices.sql_receipt_binding_iff",
        "LocalAuditNotices.verified_ack_requires_exact_receipt",
    ), (AUDIT_NOTICES_TEST,)),
    "p3-partner-certificate-expiry": ((
        "LocalCredentialExpiry.stale_observation_iff", "LocalCredentialExpiry.pinned_dates_iff",
        "LocalCredentialExpiry.expiry_admissible_iff", "LocalCredentialExpiry.expiry_decision_iff",
    ), (CREDENTIAL_EXPIRY_TEST,)),
    "p3-release-evidence": ((
        "LocalAuditEvidence.release_accepts_iff", "LocalAuditEvidence.accepted_release_exact_target",
        "LocalAuditEvidence.attested_accepts_iff", "LocalAuditEvidence.attested_preview_binds_selection",
    ), (AUDIT_EVIDENCE_TEST,)),
}
INVARIANT_LEAN_GATES = {"lean_proofs", "postgres_trace"}
RUNTIME_LEAN_GATES = {"lean_proofs", "lean_runtime_trace"}
LEAN_GATES = INVARIANT_LEAN_GATES | RUNTIME_LEAN_GATES


def proof_names() -> list[str]:
    return [f"{Path(file).stem}.{name}" for file, contracts in PROOFS.items() for name in contracts]


def runtime_test_arguments() -> list[str]:
    paths = {Path(case.split("::", 1)[0]) for case in RUNTIME_TRACE_CASES}
    tests = {path.stem for path in paths if path.parts[0] == "tests"}
    bins = {
        Path(path.parts[2]).stem.replace("_", "-")
        for path in paths if path.parts[:2] == ("src", "bin")
    }
    library = any(path.parts[0] == "src" and path.parts[1] != "bin" for path in paths)
    return (["--lib"] if library else []) + [
        arg for flag, names in (("--bin", bins), ("--test", tests)) for name in sorted(names) for arg in (flag, name)
    ]


def execution_name(source: str) -> str:
    path, name = source.split("::", 1)
    return f"{Path(path).stem}::{name}" if path.startswith("tests/local_edi/") else name


def check_proofs(spec_dir: Path, lean: str) -> None:
    version = subprocess.check_output([lean, "--version"], cwd=spec_dir, text=True)
    pinned = (spec_dir / "lean-toolchain").read_text(encoding="utf-8").strip().split(":v")[-1]
    if not version.startswith(f"Lean (version {pinned},"):
        raise ValueError(f"Lean {pinned} required; got {version.strip()}")
    print(version.strip(), flush=True)
    for file, contracts in PROOFS.items():
        module = Path(file).stem
        checks = [f"open {module}"]
        for name, statement in contracts.items():
            checks.extend([f"#check (@{module}.{name} : {statement})", f"#print axioms {module}.{name}"])
        source = (spec_dir / file).read_text(encoding="utf-8") + "\n" + "\n".join(checks) + "\n"
        result = subprocess.run(
            [lean, "-DwarningAsError=true", "--stdin"], cwd=spec_dir,
            input=source, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
        )
        print(result.stdout, end="", flush=True)
        result.check_returncode()
        lines = result.stdout.splitlines()
        for name in contracts:
            qualified = f"{module}.{name}"
            records = [line for line in lines if line.startswith(f"'{qualified}' ")]
            if records != [f"'{qualified}' does not depend on any axioms"]:
                raise ValueError(f"{qualified}: expected a proof with no axiom dependencies")
            print(f"Lean proof verified: {qualified}", flush=True)


def check_lean_log(gate_id: str, log: str) -> list[str]:
    lines = log.splitlines()
    if gate_id == "lean_proofs":
        return [
            f"missing or repeated Lean proof record: {name}" for name in proof_names()
            if lines.count(f"Lean proof verified: {name}") != 1
        ]
    errors: list[str] = []
    cases = CORE_TRACE_CASES | POSTGRES_EXTRA_TRACES if gate_id == "postgres_trace" else {
        source: (rf"Lean/(?:Rust|Python): ([1-9][0-9]{{0,8}}) matched {re.escape(subject)} vectors\.", minimum)
        for source, (subject, minimum) in RUNTIME_TRACE_CASES.items()
    }
    for source, (pattern, minimum) in cases.items():
        case = execution_name(source)
        if lines.count(f"test {case} ... ok") != 1:
            errors.append(f"missing or repeated passing Lean implementation test: {case}")
        matches = list(re.finditer(f"^{pattern}$", log, re.MULTILINE))
        if len(matches) != 1 or sum(map(int, matches[0].groups())) < minimum:
            errors.append(f"missing, repeated or insufficient Lean implementation comparisons: {case}")
    return errors


def main() -> int:
    try:
        check_proofs(Path(__file__).resolve().parents[1] / "spec/lean", os.environ.get("LEAN_BIN", "lean"))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Lean proof gate failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
