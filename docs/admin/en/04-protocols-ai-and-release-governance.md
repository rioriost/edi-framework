# 4. Protocols, Supply Chain Graph / AI Governance & Release Readiness Guide

**English** | [日本語](../04-protocols-ai-and-release-governance.md)

This guide explains the management and operation of P4 (AS2 / UN/EDIFACT / ANSI X12 protocols, multi-axis ACK tracking, multi-cell migration, and capacity/SLO evaluation), P5 (Supply Chain Graph projections and the HorizonDB AI governance boundary), and P6 (`R01`–`R18` release readiness gates, tripartite stakeholder sign-off, and staged single-cell canary rollouts), concluding with the final production go-live checklist.

---

## 4.1 International Protocols (AS2 / UN/EDIFACT / ANSI X12), 4-Axis ACKs & Multi-Cell Operations (P4: `src/p4_protocol.rs`)

### 1. AS2 receipt boundary, UN/EDIFACT D.96A `ORDERS` & ANSI ASC X12 `850`
- **Exact Wire-Bytes MIC Verification**:
  - `verify_as2_and_parse_*` compares authenticated adapter metadata against the `PartnerAgreement` and checks the SHA-256 MIC on the **unaltered payload bytes** in constant time. Success returns a verified envelope, not an MDN.
  - Unauthenticated tenant hints in HTTP/AS2 headers (`unauthenticated_tenant_hint`) are ignored; the tenant comes from the server-side agreement used to authenticate the request.
  - `Session::receive_verified_as2` accepts the `order-v1` scope and returns an unsigned positive receipt descriptor only after durable raw storage and a PostgreSQL receipt commit. `as2_mdn::LocalMdnSigner::receive_unsigned_order` uses that path to produce a detached CMS-signed synchronous MDN. Exact duplicates can receive another MDN; a different payload with the same key is quarantined. A signing failure returns no MDN but does not undo the receipt, so the same payload can be retried.
  - **Reference profile**: The caller must be a trusted HTTPS adapter that authenticates the sender and selects the synchronous SHA-256 receipt contract for unsigned, unencrypted, uncompressed AS2 payloads. Per [RFC 4130 §7.3.1](https://www.rfc-editor.org/rfc/rfc4130.html#section-7.3.1), `Received-content-MIC` hashes just those payload bytes, not MIME headers. AS2 IDs use letters, digits, `.`, `_`, or `-`; Message-IDs use angle-bracketed `local@domain` syntax.
- **Loopback HTTPS `POST /as2`**:
  - On `edi-local-gateway` in `development-test` only, add an `as2` object to the owner-only credentials JSON. It configures one partner: `tenant` is `"a"` or `"b"`, `token` is a dedicated 64-character lowercase hex Bearer token distinct from the order and acknowledgment tokens, and `as2_from` and `as2_to` are the agreed IDs. Use trusted absolute paths for `openssl` (OpenSSL 3+), `certificate` (signing PEM), and `private_key` (owner-only PEM). Keep keys and tokens out of Git and CI.
  - Send `AS2-From`, `AS2-To`, `AS2-Version: 1.0`, `Message-ID`, `Disposition-Notification-To`, and `Disposition-Notification-Options`. AS2 IDs may be quoted. Specify `signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256` or lists containing the supported choices. The exact body must be `application/edifact` or `application/edi-x12` and at most 20 KiB. `Content-Transfer-Encoding: binary` is accepted without transforming the body; `Receipt-Delivery-Option` and HTTP `Content-Encoding` are not accepted. No inbound MIC header is required; the receiver computes the MIC from the body for the signed reply.
  - A signed `200` is a transport receipt, not business acceptance. Conflicts return `409`, and storage or signing failures return `500` without a positive MDN. Production mTLS, signed/encrypted/compressed inbound content, negative or asynchronous MDNs, Key Vault signing, and live partner interoperability are outside this profile.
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
For qualification, use `edi-collect-capacity --qualify` to check the pinned plan and source logs together. `edi-check-capacity < observation.json` diagnoses externally aggregated histograms for the same cohort of unique messages; it cannot verify them against the source logs.

| Key | Measurement |
| --- | --- |
| `offered_per_second` | Counts for consecutive seconds, including zero for any idle second. At least 3,600 seconds, each with at least 2,000 offers. Do not count retries as new offers. |
| `payload_bytes` | Raw payload size in bytes → message count. Every message must be 20,480 bytes. |
| `ingress_ms` / `processing_ms` | Millisecond duration → message count. Measure from gateway acceptance (excluding the partner network) to durable receipt, then from durable receipt to internal commit. The p99 limits are 500 ms and 5,000 ms, respectively. |
| `completed_by_cell` | Cell name → number of internal completions. Include provisioned idle cells. At least two cells with each cell's deviation within 15% of the mean. |

Each histogram and the sum of cell completions must match total offers. Retain the measurement environment, UTC window, source logs, and candidate commit SHA alongside the JSON. The minimum run is 7.2 million messages, about 137 GiB of payload alone. Budget separately for the database, raw store, WAL, and log sorting in an isolated test environment. The evaluator reconciles the supplied evidence but cannot establish whether it was measured. `summarize_capacity_samples`, synthetic tests, and local PostgreSQL PITR do not establish HorizonDB capacity. The monthly 99.95% availability SLO needs a separate review of production SLIs and error budgets.

**Aggregate measured events:** `edi-collect-capacity` reconciles independent offer, receipt, and internal commit exports. Each NDJSON file must be sorted in ASCII order by `(tenant_id, message_key)`. Each line contains the same `message` object (`run_id`, `tenant_id`, `message_key`, 64-character lowercase hex `raw_sha256`) and the fields below. The cohort consists of unique `order-v1` messages. The window is 1–3,600 seconds; each line is at most 4,096 bytes including its newline.

| File | Additional fields and source |
| --- | --- |
| `run.json` | `run_id`, `start_unix_us`, `window_seconds`, `active_cells` including idle cells, and `drivers` such as `[{"driver_id":"load_a","tenant":"a","cell":"cell-a","rate_per_second":1000}]`. Every driver must declare one `cell` that exactly matches an entry in `active_cells`. Fix the driver inventory and window before the run. Each driver must offer its declared rate times the window. |
| `offers.ndjson` | `offered_unix_us`: just before invoking the HTTP library. `http_status`: the response code, or `null` if no response was obtained. `http_timing.completed_unix_us` is the client UTC timestamp when response headers or an error are observed; `elapsed_us` is the monotonic duration from invocation to that observation. These diagnostics do not affect capacity qualification. Keep failed offers. |
| `receipts.ndjson` | `cell`: the receiving gateway's `EDI_R12_CELL_ID`, at the top level of each row. `accepted_unix_us`, `durable_unix_us`, `payload_bytes`: gateway acceptance, successful raw storage and receipt commit, and observed raw payload size. `ingress_elapsed_ns` is the required monotonic duration over that interval in nanoseconds. Captures also include diagnostic `phases_us`. |
| `commits.ndjson` | `committed_unix_us`, `cell`: successful internal apply commit and its cell. Include completions after the offer window closes. New long-running worker logs also include diagnostic `worker` data. |

Once the plan is final, compute its SHA-256 with `shasum -a 256 run.json` (or `sha256sum run.json`). Keep the original file and its 64-character lowercase hex digest separately. Set `EDI_R12_PLAN_SHA256` to that same saved digest for every `edi-r12-load`, `edi-r12-apply`, and `edi-collect-capacity` process. Do not replace it with a digest recomputed on each cell or after the run. A missing, malformed, or mismatching digest stops the tool before it sends, processes, or collects evidence. Verification uses the exact file bytes, so even whitespace or newline changes are rejected.

Before sending, run `cargo run --locked --release --bin edi-collect-capacity -- --check-plan run.json` to check the planned duration, rate, and balance. It is silent on success and does not qualify the run.

Stop all writers before merging and sorting each log type. Use new output names in a private working directory. The sorter uses Python 3 and GNU/BSD `sort`, spilling to temporary disk on the output filesystem. Allow several times the combined source size for each log type. It leaves source files untouched and retains duplicates so the collector can reject them.

```bash
python3 -B -m quality.sort_r12_logs offers.ndjson driver-a.offers.ndjson driver-b.offers.ndjson &&
python3 -B -m quality.sort_r12_logs receipts.ndjson RUN.cell-a.receipts.ndjson RUN.cell-b.receipts.ndjson &&
python3 -B -m quality.sort_r12_logs commits.ndjson RUN.cell-a.commits.ndjson RUN.cell-b.commits.ndjson &&
cargo run --locked --release --bin edi-collect-capacity -- --qualify \
  run.json offers.ndjson receipts.ndjson commits.ndjson > verdict.json
```

`--qualify` emits a result only after complete reconciliation and a passing capacity verdict. In addition to counts and p99s, it records `run_id`, `plan_sha256`, the UTC window (`window_start_unix_us` and `window_end_unix_us`), `completed_by_cell`, and `log_sha256` for the exact bytes of the three reconciled logs. Keep the plan and those logs with the verdict so reviewers can check the hashes. Failure exits nonzero; the presence of the redirected file alone does not indicate a pass. To generate diagnostic histograms, rerun the collector against the same source logs without a mode flag.

The collector identifies the driver from the offer's `message_key` and checks its tenant, seven-digit sequence starting at 1, and scheduled offer second. In all collection modes, the top-level `cell` in each receipt and commit must match that driver's planned `cell`. Legacy plans or logs lacking these fields are rejected; do not infer or backfill cells from filenames, the inventory, or another log. It also rejects missing drivers, gaps or duplicates, mismatched raw hashes, reversed timestamps, and offers without HTTP `201`. It preserves idle cells and rounds latency up to whole milliseconds. Use synchronized UTC clocks and record timing boundaries and clock error: client round trips and SQL transaction start times are not commit timestamps. The collector neither generates load nor authenticates the supplied logs or clocks. Retain the source exports and their hashes separately as well.

**Capture receipts and commits:** In an isolated test, set `EDI_R12_RUN_ID`, `EDI_R12_CELL_ID`, and `EDI_R12_EVIDENCE_DIR` on `edi-local-gateway` (JSON `POST /orders`) and `edi-r12-apply` (or `edi-p2-apply` for single-message processing). The evidence directory must be an absolute path to an owner-only (`0700`) directory on a local filesystem. Use the same run ID across cells and prefix the measured `message_key` values with `<run_id>-`.

Each process appends to `RUN.CELL.receipts.ndjson` or `RUN.CELL.commits.ndjson`. Acceptance is measured after reading the authenticated payload; durable receipt and processing completion are measured when their successful commits return to the caller. Only first receipts and successful internal applies are recorded. An evidence error does not cause an already committed transaction to be retried: discard the affected run rather than fill in missing rows. After stopping the writers, merge and sort each kind across cells and reconcile them with the load driver's independent `offers.ndjson`. AS2 and P3 diagnostic/held paths are excluded.

`edi-r12-apply` captures each record after its business commit, then appends it on a separate thread through a bounded queue. If the queue fills, the worker waits instead of dropping records. A successful exit requires appending every queued record. An abnormal stop can leave committed orders without their evidence records; check every worker's exit status and discard runs with missing evidence.

With R12 tracing enabled, the gateway also sends each first receipt record to a bounded queue after the database commit and appends it on a separate thread. It waits for space if the queue fills. After all drivers exit, stop the gateway with `SIGTERM` or `SIGINT` and wait for exit code `0`, which requires draining and syncing the receipt log. An append or sync error exits nonzero. Discard runs with an abnormal stop or missing evidence. HTTP `201` confirms durable raw storage and database receipt, not completion of diagnostic logging.

Ingress p99 uses `ingress_elapsed_ns` rounded up to milliseconds. The collector rejects older logs missing this field rather than falling back to wall-clock differences. Processing latency and queue age still require synchronized UTC clocks. `phases_us` uses the same monotonic clock for diagnostics: `dispatch` is acceptance to the start of the database connection, `connection` includes connection setup and tenant authorization, `prepare` includes order parsing and hashing, `raw_store` measures durable storage, and `receipt_commit` covers the receipt transaction through commit. Compare the phase durations on individual slow receipts; do not add phase p99s together.

For a first, traced receipt whose evidence was queued, the gateway adds `X-EDI-R12-Receipt-Timing` to HTTP `201`. The driver records it as `http_timing.receipt_response_us`. The monotonic microsecond fields cover the time from the durable receipt measurement through building and queuing its evidence (`receipt_evidence`, including backpressure but not the background append), the rest of the blocking operation including connection teardown (`blocking_tail`), and the wait until the HTTP handler resumes (`resume_handler`). The prior synchronous gateway measured through the append in `receipt_evidence`. These fields do not cover response transmission or client observation and do not affect qualification.

The filesystem backend also records the `raw_store` breakdown in `phases_us.local_raw`: `stage` covers validation through writing the temporary file, `file_sync` synchronizes that file, `publish` covers no-overwrite publication and any existing-object verification, and `tenant_dir_sync` measures synchronizing the publication directory (tenant or shard). `root_dir_sync` measures synchronizing the raw root. It is zero in sharded mode because initialization synchronizes the directory hierarchy and publication changes only the bucket. Do not modify the hierarchy during a run. Elapsed times include scheduling delays; the breakdown is absent for Blob Storage and older logs and is not added to `raw_store`.

On macOS, local storage publishes the synchronized file by hard link, then removes the temporary name. If hard links are unsupported, it falls back to the existing no-overwrite method. Both methods synchronize the publication directory before committing the receipt, and flat mode also synchronizes the raw root. A crash can leave a temporary name behind, but cannot commit a receipt before the required synchronization calls complete.

`worker.phases_us` uses the worker's monotonic clock, from the start of the successful claim attempt through the business commit. `claim_query` and `claim_commit` cover the claim SQL and its commit, `raw_load` and `prepare` cover reading the raw object and subsequent validation and parsing, and `business_sql` and `business_commit` split the business transaction. With synchronized clocks, compare `worker.claim_started_unix_us` with `durable_unix_us` to estimate waiting before the claim attempt. An attempt can start before the gateway records the receipt timestamp; do not interpret a negative difference as processing latency. Single-message processing and older logs omit `worker`. These fields do not affect capacity qualification.

`worker.since_previous` uses the same monotonic clock from the start of the previous evidence submission through the start of this successful claim attempt in the same worker process. `previous_evidence_us` covers building and queuing the previous record, including queue backpressure but not the background append. `empty_attempts` / `empty_claim_us` count and time attempts that found no claimable row, `poll_sleep_us` measures the waits after them, and `other_us` is the remainder. These durations include scheduling delays. The first commit in each worker process and logs predating this diagnostic omit this object. It does not affect capacity qualification.

For filesystem storage, `worker.local_raw_load_us` breaks down `raw_load`: `open` includes path resolution, `read` covers the bounded read and closing the file, and `verify` checks the original size and hash. These elapsed times include scheduling delays, not just disk I/O. The breakdown is absent for Blob Storage and older logs and is not added to `raw_load`.

**Drive synthetic offers:** Build ahead of the window with `cargo build --locked --release --features partner-https --bin edi-r12-load`. Run `target/release/edi-r12-load run.json driver.json new-offers.ndjson > driver-summary.json`. The owner-only (`0600`) `driver.json` contains only `driver_id`, `endpoint` (`https://127.0.0.1:PORT/orders`), `ca_pem` (one dedicated trust certificate), `token` (order Bearer token for the planned tenant), and `max_in_flight` (1–1,024). The run ID, tenant, start time (within the next ten minutes), window, and rate come from the same `run.json` used by the workers and collector. Undeclared drivers and plan fields repeated in `driver.json` are rejected before sending. The driver sends only generated 20 KiB orders.

For multiple cells, use the same run ID and UTC window and point each driver's `endpoint` at the gateway configured for its planned `cell`. Driver IDs must be distinct and may use only ASCII letters, digits, and `_`. Non-`201` responses and timeouts still produce offer rows. The `skipped_by_reason` counts split unsent offers between `time_window` (the intended slot or second had closed or was missed) and `in_flight_limit` (outstanding requests filled the configured limit). The driver neither retries nor moves work to the next second, and exits nonzero unless every planned offer returned HTTP `201`. Treat such a run as failed, not as a smaller cohort. Offer rows are written in completion order; merge and sort each log type before reconciliation.

For HorizonDB qualification, colocate `edi-local-gateway --azure-p2` and the corresponding drivers on each isolated cell host; they connect over loopback HTTPS. Verify builds, TLS, test identities, and connectivity to the writer and raw store before fixing the start time. Do not include credentials in evidence or send orders to anything other than the approved test writers and stores.

The scheduling thread waits for each slot's monotonic start time independently of the HTTP workers. On macOS it uses a one-shot `kqueue` timer to minimize OS timer coalescing; other platforms use thread sleep. Neither guarantees a timely wakeup or extends slot deadlines. The `pacing` object in `driver-summary.json` splits `time_window` misses into slots that expired before spawning, before the task started, or during request preparation, and timestamps outside the planned UTC second. It records the first slot's wakeup lateness (`first_slot_wakeup_late_us`) and the maxima for wakeup lateness, time reaping ready tasks after wakeup, task start delay, and request preparation time, in microseconds. These are client-side timings, not network transmission times. A separate writer records offers; a full log queue or a write/sync failure fails the run rather than dropping evidence.

**Drain synthetic orders:** In the isolated benchmark database only, have its owner apply `psql -f db/migrations/0002_r12_ready_inbox.sql` outside a transaction. At startup, `edi-r12-apply` checks that the partial index is valid and matches the migration's PostgreSQL 17 definition. A different definition with the same name is rejected. Do not change the index during a run. Set `EDI_R12_PLAN_SHA256` in addition to the three evidence variables used by the gateway, and start the workers before offers begin with enough time to drain afterward (at most 3,900 seconds).

```text
edi-r12-apply --local a SOCKET_DIR RAW_ROOT RUN.json DRIVER_ID SECONDS
edi-r12-apply --azure-p2 a WRITER_FQDN DB_CA_PEM DB_UAMI_CLIENT_ID BLOB_ACCOUNT BLOB_UAMI_CLIENT_ID RUN.json DRIVER_ID SECONDS
```

Azure mode requires the `horizondb,azure-blob` features and the `production-like` profile. Give every worker the same `RUN.json` fixed before the run that you give to the collector. The worker checks the run ID and requires its tenant and `EDI_R12_CELL_ID` to match the entry for `DRIVER_ID`, not just any declared cell. It claims only keys matching `<run_id>-<driver_id>-` plus a seven-digit sequence from `1` through `window_seconds × rate_per_second`. Each process reuses one connection, and multiple processes can drain the same cohort. They skip locked or unexpired leases, and fail on apply or evidence errors. At the deadline workers stop starting new claims, but an in-flight claim may finish. The worker count is not a benchmark pass; reconcile all independent logs with the collector.

`SECONDS` starts when the worker enters its processing loop, not at the first scheduled offer. For a 60-minute run, specifying `3900` and entering the loop 120 seconds before the run leaves 180 seconds after the scheduled end.

**Optional 16-way local raw storage:** Use only for an isolated R12 run under `development-test`. Use a fresh test database and a new path `NEW_RAW_ROOT` under an existing owner-only parent. Finish initialization before starting the gateway and workers, and give them the same raw root.

```text
edi-r12-apply --init-local-sharded NEW_RAW_ROOT
edi-local-gateway --r12-local-sharded SOCKET_DIR NEW_RAW_ROOT TLS_CERT_PEM TLS_KEY_PEM CREDENTIALS_JSON
edi-r12-apply --local-sharded a SOCKET_DIR NEW_RAW_ROOT RUN.json DRIVER_ID SECONDS
```

The gateway and workers need matching R12 evidence settings. Initialization synchronizes the raw root and directory hierarchy. Objects are stored at `<tenant>/<first SHA-256 hex digit>/<SHA-256>`; the file and publication directory are synchronized before each receipt commits. Initialization refuses existing roots, and the default gateway and `--local` worker refuse a sharded root. This mode neither migrates old roots nor supports AS2. If initialization is interrupted, start again with a different new path.

**Queue age and WAL evidence:** Retain these records separately from the capacity observation:

```bash
cargo run --locked --release --bin edi-collect-capacity -- --queue-samples \
  run.json offers.ndjson receipts.ndjson commits.ndjson > queue.json
```

`queue.json` reconstructs the all-cell count of durable receipts not yet internally committed (`uncommitted`) and the oldest age (`oldest_age_us`, `null` when empty), once per second from the start through the end of the offer window. This includes work in progress; it is neither a pending-only database count nor an instantaneous peak. `last_commit_unix_us` includes completions after the offer window. Incomplete reconciliation produces no report.

Sample each isolated writer before offers, during the run, and after drain. Start a fresh file per writer and repeat the sampling command with the planned `run_id`, the same connection target, and a unique `writer_id`. After sampling and reconciliation are complete, calculate deltas using that run's `queue.json`.

```bash
psql -XqAt -v run_id=r12-benchmark-01 -v writer_id=cell-a-writer 'service=r12_isolated_writer' \
  -f quality/r12_wal_sample.sql >> wal.cell-a.ndjson
python3 -B -m quality.r12_wal_delta queue.json wal.cell-a.ndjson > wal-delta.cell-a.json
```

The delta tool checks every sample's run ID. It requires samples before the offer window, within it, and at or after both the window end and the last commit across all cells. It also rejects changes in writer label, WAL timeline, postmaster start or statistics reset time, standby samples, non-increasing timestamps, or decreases in LSN or counters. The Lean release gate covers these deterministic checks, input byte and newline bounds, and first-to-last deltas. It does not prove strict JSON decoding or continuous sampling, or authenticate the writer label or clocks. `pg_stat_wal` counters cover the entire writer, not a database or tenant, and may lag. `wal_lsn_advance_bytes` measures WAL insertion-position progress, not application-only WAL bytes. Measure CPU, I/O, cost, and AI quotas separately.

`scripts/run-quality-gates.sh --pr` / `--nightly` records commands, results, and log hashes. On a clean checkout of the candidate commit, run `python3 -B -m quality.check_quality_gates --check-release-evidence DIR MANIFEST_SHA256` to require every nightly gate to pass and verify the log and source hashes. `DIR` must contain `manifest.json` and all gate logs. Obtain the manifest SHA-256 separately from the trusted runner. `invariants_verified` lists the invariants backed by the required gates; this check does not establish Azure benchmark results or production approval. The old report is retained at `quality/evidence/legacy-manifest.json` for comparison.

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
- `TraceabilityMatrix::evaluate_release_readiness` checks evidence records across all 18 architectural review requirements (`R01` through `R18`).
- Any unverified, applicable `P0` or `P1` requirement blocks release readiness.
- **Deployment Topology Scopes (`DeploymentTopologyScope`)**:
  - `SingleRegionPrimary` (region-agnostic single-region deployment for US, Europe, UK, or APAC primary regions—and its `SingleRegionJapanEast` alias) allows release when all `P0`/`P1` core requirements and, if enabled, P5 requirements are verified. `R10` (multi-region DR) need not be verified for this scope.
  - `RegionalDrRequired` strictly blocks release (`RegionalDrUnverified`) until multi-region DR evidence (`RPO <= 900s`, `RTO <= 14,400s`, 4-system reconciliation, and source egress fencing across distinct primary and recovery regions) is verified.

### 2. Tripartite Stakeholder Approval (`StakeholderApproval`)
Starting a production rollout requires signed approvals from three distinct principals:
- **Business**, **Security**, and **Sre** roles must each sign with a unique `approver_principal_id`.
- `TraceabilityMatrix::manifest_sha256(&plan)` covers the `RolloutPlan` (target fingerprint, topology, P5 setting, permitted cells and designated canary cell, candidate and rollback image/SBOM/provenance digests, and guardrail thresholds) and all requirement records, including regional DR measurements. For Azure, use the SHA-256 of the UTF-8 lowercase resource ID without a trailing slash as `target_sha256`. All three approvals must bind to this digest and be newer than the latest evidence. Reissue approvals made against the old digest format.
- The evaluator checks consistency, not the authenticity of signatures, roles, or evidence. The deployment executor must verify those and build its plan from the actual target and configuration. Stored report JSON is for audit; re-evaluate the original evidence and approvals when making a rollout decision.

**Check saved records:** Provide a `RolloutPlan` object in `plan.json`, an array of `RequirementEvidence` in `evidence.json`, and an array of `StakeholderApproval` in `approvals.json`. Each JSON file is limited to 64 KiB. Use the field and enum names defined in [`src/p6_readiness.rs`](../../../src/p6_readiness.rs). For every `Verified` record, place the reviewed file at `artifacts/<artifact_sha256>`, using the recorded lowercase SHA-256 as the filename with no extension. Use a private directory and leave its contents unchanged while checking.

```bash
cargo run --locked --bin edi-check-release-readiness -- \
  --manifest-sha256 plan.json evidence.json artifacts
cargo run --locked --bin edi-check-release-readiness -- \
  --check plan.json evidence.json approvals.json artifacts "$TARGET_SHA256" "$APPROVED_MANIFEST_SHA256"
```

Both commands hash the actual files and reject missing files, mismatches, and symlinks. The first prints a digest, not a readiness decision. For the second, get `TARGET_SHA256` independently from the actual target and `APPROVED_MANIFEST_SHA256` from the trusted approval record. The check emits report JSON only on success. It does not fetch artifact URIs or establish that the evidence is authentic or the measurements valid. Verify candidate nightly evidence, [P3 provenance and SBOM attestations](../../../labs/p3/release/README.md), and live conditions separately.

### 3. Single-Cell Canary Promotion & Automatic Rollback (`StagedRolloutController`)
Rollouts progress through verifiable stages with automatic rollback guardrails:
1. **`CanarySingleCell`**: Allows rollout only when the current plan exactly matches the approved plan. Start with its designated canary cell for at least the minimum observation window (default 60 minutes).
2. **`ExpandedMultiCell` / `FullProduction`**: Expands to additional cells only after the canary window completes with zero guardrail breaches.
3. **`HaltedAndRolledBack` (Automatic Fence & Rollback)**:
   - Immediately fences active cells and rolls back to the approved plan's `rollback_bundle` digest if telemetry reports any breach across: (1) ingress p99 > approved threshold (default 500 ms), (2) processing p99 > approved threshold (default 5,000 ms), (3) error-budget burn rate > approved threshold, (4) duplicate business effects (`> 0`), (5) automatic resends of `UNKNOWN` deliveries (`> 0`), (6) audit gaps or secret leaks (`> 0`), or (7) cross-tenant/fence violations (`> 0`).

Pass the candidate's actual activation time for the canary cell to `start_canary` and a trusted receipt time to `ingest_telemetry`, both in UTC epoch milliseconds. Each `CellTelemetrySample` uses the half-open interval `[window_start_epoch_ms, window_end_epoch_ms)`; the old duration-only field is not accepted. Pre-activation, future-dated, replayed, or overlapping healthy windows earn no credit. A gap restarts the observation at the next healthy interval. Only breaches from active cells can trigger rollback. Before expanding, the deployment executor must confirm that the telemetry is current, complete, and from the deployed candidate revision.

---

## 4.4 Production Go-Live Checklist for Administrators

### Lean proof and implementation gate

All eight canonical invariants (`INV-01`–`INV-08`) require both Lean model proofs and executed implementation comparisons. The [traceability inventory](../../../quality/invariants-traceability.json) names the exact theorems and tests for each ID. The pinned Lean toolchain checks the required theorem types and rejects incomplete proofs or any axiom dependency.

For the eight canonical invariants, nightly evidence must include at least 111 order vectors (persisted acceptances and rejections), 116 ledger transitions, and 202 delivery transitions against Rust and PostgreSQL 17 with the repository migrations; plus 44 graph and 70 AI policy vectors against the Rust APIs. Both the runner and the saved-evidence verifier reject missing, skipped, undersized, or repeated evidence, even if the command reports success.

The [Lean scope inventory](../../../quality/lean-scope.json) lists deterministic application and offline operational contracts with their implementation paths independently of the proof registry. Add newly identified eligible contracts to this inventory even before they have evidence. Nightly manifests record the required and verified IDs and hash every listed implementation file; release admission rejects any missing ID, including contracts without a registered proof or comparison. Only count executed, passing evidence on a clean checkout of the candidate commit.

The percentage is contract-family coverage, not path coverage or a proof of all Rust/SQL behavior. For `INV-08`, Lean proves the modeled settlement and interruption steps; separate TLC gates check bounded progress under stated fairness and settlement assumptions. The scope inventory records what requires separate runtime or operational evidence. Keep the contracts, proofs and implementation comparisons aligned; earlier evidence cannot qualify a change to any of them.

### Framework prerelease

A prerelease distributes the P0–P6 reference source, IaC examples, and verification instructions for evaluation. The [local quickstart](../../../README.md#quickstart-full-local-verification-suite) uses disposable PostgreSQL 17 and synthetic data; it does not need Azure or a Disk Encryption Set (DES).

From the repository root at the clean commit that passed nightly, use the manifest SHA-256 obtained separately from the trusted runner. Choose a new output directory **outside** the checkout whose parent already exists:

```bash
python3 -B -m quality.package_framework_prerelease \
  --evidence-dir "$EVIDENCE_DIR" --manifest-sha256 "$MANIFEST_SHA256" \
  --output-dir "$OUTPUT_DIR"
```

The command bundles the source, verified nightly manifest and gate logs, `prerelease.json`, and `SHA256SUMS`. It does not publish or run the quickstart. Before distributing, check `SHA256SUMS` (`sha256sum -c` on Linux or `shasum -a 256 -c` on macOS) and run the quickstart from the extracted source without Git metadata.

- Mark the distribution as a prerelease. Record its source commit and archive SHA-256, the commit and manifest SHA-256 of the passing nightly evidence, and the known limitations. Verify the evidence against its own clean commit. If it predates documentation-only edits, identify both commits and confirm no executable code, dependencies, configuration, IaC, or test definitions differ. Do not report that the later commit itself ran those checks.
- Mark the managed HorizonDB R12 run as **not verified** until measured. The R12 Bastion lab's approved DES inputs are required to run that design, not to distribute the source. No lab admission check or production guardrail is waived by a prerelease. Do not interpret local tests or results from an earlier lab as current Azure capacity, live partner interoperability, or permission to deploy.

### Before production rollout

Require quality evidence for the exact candidate commit, R01–R18 evidence for the target configuration, and the three stakeholder approvals described above. Verify the candidate and rollback OCI images, provenance, and SBOMs. Measure [R12](#4-r12-load-run-evidence) on an approved, isolated HorizonDB setup; test the live canary, fencing and rollback. If you use AS2, integrate it with the production gateway and qualify interoperability with your partners separately. Configure and verify these environment-specific controls:

- [ ] **Apply the target's disk encryption and Azure Policy requirements.**
  - Where the target requires customer-managed encryption for managed disks, use the organization-approved DES references or its documented automatic association process. At deployment, confirm scope, region, DES identity access to the correct enabled key, and key availability. Before use, read back each applicable disk's encryption type and DES ID and each applicable VM's host encryption setting. Missing or unverified controls block deployment; do not fall back to platform keys where customer-managed keys are required. Check any separate Blob or database key requirements with the service owner.
- [ ] **Verify private access, Defender for Storage, and diagnostics in the target.**
  - Verify Private Link, DNS, TLS, and least-privilege Entra access using the [deployment guide](02-deployment-and-network.md). Confirm the approved diagnostic destinations and effective scope of Defender, including any asynchronously added identities, grants, Event Grid resources or Storage network rules. Stop on an unapproved data path or destination rather than disabling Defender or bypassing policy.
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
