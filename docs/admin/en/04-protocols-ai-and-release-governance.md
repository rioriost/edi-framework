# 4. Protocols, Supply Chain Graph / AI Governance & Release Readiness Guide

**English** | [日本語](../04-protocols-ai-and-release-governance.md)

This guide explains the management and operation of P4 (AS2 / UN/EDIFACT / ANSI X12 protocols, multi-axis ACK tracking, multi-cell migration, and capacity/SLO evaluation), P5 (Supply Chain Graph projections and the HorizonDB AI governance boundary), and P6 (`R01`–`R18` release readiness gates, tripartite stakeholder sign-off, and staged single-cell canary rollouts), concluding with the final production go-live checklist.

---

## 4.1 International Protocols (AS2 / UN/EDIFACT / ANSI X12), 4-Axis ACKs & Multi-Cell Operations (P4: `src/p4_protocol.rs`)

### 1. AS2 receipt boundary, UN/EDIFACT D.96A `ORDERS` & ANSI ASC X12 `850`
- **Exact Wire-Bytes MIC Verification**:
  - `verify_as2_and_parse_*` compares authenticated adapter metadata against the `PartnerAgreement` and checks the SHA-256 MIC on the **unaltered payload bytes** in constant time. Success returns a verified envelope, not an MDN.
  - Unauthenticated tenant hints in HTTP/AS2 headers (`unauthenticated_tenant_hint`) are ignored; the tenant is resolved exclusively from the authenticated `PartnerAgreement`.
  - `Session::receive_verified_as2` accepts the `order-v1` scope and returns an unsigned positive receipt descriptor only after durable raw storage and a PostgreSQL receipt commit. Exact duplicates can be acknowledged; a different payload with the same key is quarantined. MIME/CMS authentication and signed wire MDN generation must be supplied by an external adapter.
- **Dual International EDI Standard Support (EDIFACT & ANSI X12)**:
  - **UN/EDIFACT D.96A `ORDERS`** (`parse_edifact_orders` / `format_edifact_orders`): Validates `UNB`, `UNH`, `BGM`, `CUX`, `QTY`, `PRI`, `UNT`, and `UNZ` segments and trailer counts.
  - **ANSI ASC X12 `850` (004010/005010)**: A single-line, single-transaction profile. It checks a fixed 106-byte ISA, matching versions, and each envelope's matching trailer. `format_x12_850_with_envelope` keeps ISA interchange identifiers and controls separate from GS application identifiers and controls.
  - Both profiles normalize to the canonical `domain::Order` in integer minor units. X12 PO1 prices are decimal major units; conversion rejects fractions that the currency cannot represent.

### 2. Orthogonal 4-Axis ACK State Machine (`MultiAxisDeliveryTracker`)
To prevent conflating transport receipt (HTTP 202 / AS2 MDN) with syntax validation or ERP business acceptance, the framework tracks four independent state axes:
1. **Delivery State** (`Queued`, `Sending`, `TransportConfirmed`, `Unknown`, `Retryable`, `DeadLetter`)
2. **Transport Receipt ACK** (`AckAxis::TransportMdn(attempt)`)
3. **Syntax / Functional ACK** (`AckAxis::FunctionalContrl` for EDIFACT `CONTRL`, or `AckAxis::FunctionalX12_997` for ANSI X12 `997`/`999`)
4. **Business Application ACK** (`AckAxis::BusinessOrdrsp` for EDIFACT `ORDRSP`, or `AckAxis::BusinessX12_855` for ANSI X12 `855` Purchase Order Acknowledgment)

- A requeue retains the prior attempt until `start_retry()`. Late MDNs from an older attempt cannot change the new attempt. A positive MDN or downstream ACK arriving before the retry starts prevents the resend.

### 3. Multi-Cell Migration Dual Fence (`CellControlPlane`) & Fair Tenant Scheduling
Live tenant migration between cells follows a strict state machine in `CellControlPlane`:
1. `Active` (normal routing)
2. `Draining` (`begin_migration` & `drain_in_flight_to_unknown`: blocks new writes on the source cell and parks in-flight uncertain deliveries as `Unknown`)
3. `SourceFenced` (`confirm_source_fences`: requires *both* source database write fence and source outbound egress fence before delta verification)
4. `DeltaVerified` → `Cutover` (`verify_delta_copy` & `cutover_epoch`: verifies SHA-256 ledger digest parity and increments the routing epoch, rejecting any stale-epoch worker operations via `StaleRoutingEpoch`).

`FairTenantScheduler` is an admission limiter with per-tenant window quotas and a 20 KiB envelope limit. It makes no scheduling or p99 latency guarantee.

### 4. R12 load-run evidence
`cargo run --locked --bin edi-check-capacity < observation.json` calls `evaluate_capacity_benchmark` and returns a nonzero exit status for incomplete or failing observations. All fields describe the same cohort of unique messages.

| Key | Measurement |
| --- | --- |
| `offered_per_second` | Counts for consecutive seconds, including zero for any idle second. At least 3,600 seconds, each with at least 2,000 offers. Do not count retries as new offers. |
| `payload_bytes` | Raw payload size in bytes → message count. Every message must be 20,480 bytes. |
| `ingress_ms` / `processing_ms` | Millisecond duration → message count. Measure from gateway acceptance (excluding the partner network) to durable receipt, then from durable receipt to internal commit. The p99 limits are 500 ms and 5,000 ms, respectively. |
| `completed_by_cell` | Cell name → number of internal completions. Include provisioned idle cells. At least two cells with each cell's deviation within 15% of the mean. |

Each histogram and the sum of cell completions must match total offers. Retain the measurement environment, UTC window, raw aggregation logs and commit SHA alongside the JSON. The evaluator checks consistency, not whether the input was measured. `summarize_capacity_samples`, synthetic tests, and local PostgreSQL PITR do not establish HorizonDB capacity. The monthly 99.95% availability SLO needs a separate review of production SLIs and error budgets.

`scripts/run-quality-gates.sh --pr` / `--nightly` records commands, results, and log hashes. `invariants_verified` lists only checks backed by all required gates on a clean commit; it is neither release approval nor Azure benchmark evidence. The old report is retained at `quality/evidence/legacy-manifest.json` for comparison.

---

## 4.2 Supply Chain Graph & AI Governance Boundary (P5: `src/p5_graph_ai.rs`)

### 1. Contiguous-Watermark Graph Projection & Cross-Company Grants (`INV-06`)
- **Contiguous Watermark & Atomic Staging Rebuild (`SupplyChainGraphEngine`)**:
  - Out-of-order ledger events are buffered without advancing the partition watermark until missing sequence numbers arrive.
  - Operators can rebuild the graph from committed ledger events into an isolated staging projection and atomically swap it into production (`rebuild_from_staging`).
- **Cross-Company Grants & Instant Revocation (`CrossCompanyGrant`)**:
  - Multi-tier lot/order recall traversal (`recall_lot_impact`) crosses tenant boundaries only when an active `CrossCompanyGrant` explicitly authorizes the canonical vertex IDs. Calling `revoke_cross_company_grant` immediately terminates cross-tenant visibility on subsequent queries.

### 2. Fail-Open HorizonDB AI & Read-Only Copilot Boundary (`INV-07`)
- **Fail-Open Core EDI Isolation**:
  - `AiGovernanceBoundary::try_advisory_enrichment` is strictly non-blocking: if preview AI features are disabled, model drift is detected, or a tenant's token budget is exhausted, enrichment returns `SkippedFailOpen` and core EDI processing continues unaffected.
- **Human Reviewer CAS Approval**:
  - AI-generated `CandidateClaim` proposals remain quarantined from approved configuration until a human reviewer validates schema/golden checks and approves via CAS version increment (`approve_candidate_claim`).
- **Strict Copilot Tool Authorization**:
  - `authorize_copilot_tool` permits read-only inspection (`ReadOrderStatus`, `ReadDeliveryTimeline`, `SearchApprovedGraph`, `DraftRemediationPlan`) and rejects any mutating or egress-triggering action (`MutateCanonicalLedger`, `TriggerPartnerEgressSend`, `ModifyPartnerAgreement`, `ApproveCandidateClaim`) with `ForbiddenCopilotToolAction`.

---

## 4.3 Release Readiness Gates, Tripartite Sign-Off & Staged Canary Rollout (P6: `src/p6_readiness.rs`)

### 1. `R01`–`R18` Traceability Matrix & Topology Scope Gate
- `TraceabilityMatrix::evaluate_release_readiness` audits cryptographic evidence across all 18 architectural review requirements (`R01` through `R18`).
- Any unverified `P0` or `P1` requirement blocks release readiness.
- **Deployment Topology Scopes (`DeploymentTopologyScope`)**:
  - `SingleRegionPrimary` (region-agnostic single-region deployment for US, Europe, UK, or APAC primary regions—and its `SingleRegionJapanEast` alias) allows release when all `P0`/`P1` core and P5 requirements are verified while `R10` (multi-region DR) is tracked as pending external secondary-region target.
  - `RegionalDrRequired` strictly blocks release (`RegionalDrUnverified`) until multi-region DR evidence (`RPO <= 900s`, `RTO <= 14,400s`, 4-system reconciliation, and source egress fencing across distinct primary and recovery regions) is verified.

### 2. Tripartite Stakeholder Approval (`StakeholderApproval`)
Starting a production rollout requires signed approvals from three distinct principals:
- **Business**, **Security**, and **Sre** roles must each sign with a unique `approver_principal_id`.
- Every signature must bind to the exact `manifest_sha256` of the `TraceabilityMatrix` and carry an approval timestamp newer than the latest evidence artifact.

### 3. Single-Cell Canary Promotion & Automatic Rollback (`StagedRolloutController`)
Rollouts progress through verifiable stages with automatic rollback guardrails:
1. **`CanarySingleCell`**: Deploys the signed artifact bundle (pinned container `sha256` digest, SPDX SBOM digest, and SLSA provenance digest) to a single canary cell for at least the minimum observation window (default 60 minutes).
2. **`ExpandedMultiCell` / `FullProduction`**: Expands to additional cells only after the canary window completes with zero guardrail breaches.
3. **`HaltedAndRolledBack` (Automatic Fence & Rollback)**:
   - Immediately fences active cells and rolls back to the known-good `rollback_bundle` digest if telemetry reports any breach across: (1) ingress p99 > 500 ms, (2) processing p99 > 5,000 ms, (3) error-budget burn rate > threshold, (4) duplicate business effects (`> 0`), (5) automatic resends of `UNKNOWN` deliveries (`> 0`), (6) audit gaps or secret leaks (`> 0`), or (7) cross-tenant/fence violations (`> 0`).

---

## 4.4 Production Go-Live Checklist for Administrators

All framework code, IaC templates, formal specifications, and verification suites (P0–P6) are complete. When transitioning your organization's deployment into live production, complete the following environment-specific integrations:

- [ ] **Bind Production GitHub Repository & Entra OIDC Federation** ([`labs/p3/release/README.md`](../../../labs/p3/release/README.md))
  - Configure your organization's protected GitHub environment approvers and bind the production deployment UAMI federated credential (`issuer`/`subject`/`audience`) to promote signed images into your production ACR.
- [ ] **Register Live Trading Partner Endpoints & Commercial mTLS / AS2 Certificates** ([`labs/p3/secret-rotation/README.md`](../../../labs/p3/secret-rotation/README.md))
  - Populate partner URLs/IPs, AS2 identifiers, and CA-issued certificates in your production Private Key Vault and rehearse cutover using the rotation harness.
- [ ] **Lock Production WORM Retention Policy & Attach External Readback Monitor** ([`labs/p3/audit-worm/README.md`](../../../labs/p3/audit-worm/README.md))
  - Lock the WORM Blob container retention period per regulatory/contractual requirements and enable scheduled readback timers from an independent monitoring host.
- [ ] **Connect Live On-Call Paging / Incident Channels** ([`labs/p3/audit/sql-queue/README.md`](../../../labs/p3/audit/sql-queue/README.md))
  - Wire the SQL audit alert queue into your operations team's paging/incident platform and enforce signed `read-receipt` acknowledgments.
- [ ] **(When Multi-Region DR Is Required) Execute Cross-Region DR Validation**
  - When deploying across paired regions, execute a cross-region restore and 4-system reconciliation (`RPO <= 900s`, `RTO <= 14,400s`) and switch the release gate to `DeploymentTopologyScope::RegionalDrRequired`.
