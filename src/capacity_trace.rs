use crate::{
    Tenant,
    domain::valid_key,
    raw::{digest, valid_hash},
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    env,
    fs::{File, Metadata, OpenOptions},
    io::{self, Write},
    path::Path,
    sync::mpsc::{Receiver, SyncSender, sync_channel},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const MAX_DRIVER_SECONDS: u64 = 3_600;
pub const MAX_DRIVER_RATE: u64 = 2_000;
pub const RECEIPT_TIMING_HEADER: &str = "x-edi-r12-receipt-timing";
const QUEUED_RECORDS: usize = 64;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OfferHttpTiming {
    pub completed_unix_us: u64,
    pub elapsed_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_response_us: Option<ReceiptResponsePhases>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptResponsePhases {
    pub receipt_evidence: u64,
    pub blocking_tail: u64,
    pub resume_handler: u64,
}

pub struct ReceiptEvidenceTiming {
    started: Instant,
    finished: Instant,
}

impl ReceiptEvidenceTiming {
    pub fn response_phases(
        self,
        blocking_finished: Instant,
        handler_resumed: Instant,
    ) -> io::Result<ReceiptResponsePhases> {
        Ok(ReceiptResponsePhases {
            receipt_evidence: micros(self.started, self.finished)?,
            blocking_tail: micros(self.finished, blocking_finished)?,
            resume_handler: micros(blocking_finished, handler_resumed)?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityRun {
    pub run_id: String,
    pub start_unix_us: u64,
    pub window_seconds: u64,
    pub active_cells: Vec<String>,
    pub drivers: Vec<CapacityDriverPlan>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityDriverPlan {
    pub driver_id: String,
    #[serde(deserialize_with = "plan_tenant")]
    pub tenant: Tenant,
    pub cell: String,
    pub rate_per_second: u64,
}

fn plan_tenant<'de, D: Deserializer<'de>>(input: D) -> Result<Tenant, D::Error> {
    match String::deserialize(input)?.as_str() {
        "a" => Ok(Tenant::A),
        "b" => Ok(Tenant::B),
        _ => Err(serde::de::Error::custom("expected planned tenant a or b")),
    }
}

impl CapacityRun {
    /// Read the exact manifest bytes pinned by `EDI_R12_PLAN_SHA256`.
    pub fn read_pinned(path: &Path) -> io::Result<Self> {
        let invalid_pin = || {
            invalid_plan("EDI_R12_PLAN_SHA256 is required and must be 64 lowercase hex characters")
        };
        let expected = env::var("EDI_R12_PLAN_SHA256").map_err(|_| invalid_pin())?;
        if !valid_hash(&expected) {
            return Err(invalid_pin());
        }
        let manifest = std::fs::read(path)?;
        if digest(&manifest) != expected {
            return Err(invalid_plan(
                "run manifest SHA-256 does not match EDI_R12_PLAN_SHA256",
            ));
        }
        if !manifest.trim_ascii_start().starts_with(b"{") {
            return Err(invalid_plan("run manifest must be a JSON object"));
        }
        Ok(serde_json::from_slice(&manifest)?)
    }

    /// Validate the inventory and return the exclusive UTC end in Unix microseconds.
    pub fn validate(&self) -> io::Result<u64> {
        if !valid_key(&self.run_id) || !(1..=MAX_DRIVER_SECONDS).contains(&self.window_seconds) {
            return Err(invalid_plan("invalid run ID or observation window length"));
        }
        let end = self
            .start_unix_us
            .checked_add(self.window_seconds * 1_000_000)
            .ok_or_else(|| invalid_plan("observation window overflows Unix microseconds"))?;
        if self.drivers.is_empty() || self.active_cells.is_empty() {
            return Err(invalid_plan(
                "the run must declare its drivers and active cells",
            ));
        }
        let mut cells = BTreeSet::new();
        for cell in &self.active_cells {
            if !valid_key(cell) || !cells.insert(cell.as_str()) {
                return Err(invalid_plan("invalid or duplicate active cell"));
            }
        }
        let mut drivers = BTreeSet::new();
        for driver in &self.drivers {
            if driver_key_prefix(&self.run_id, &driver.driver_id).is_none()
                || !(1..=MAX_DRIVER_RATE).contains(&driver.rate_per_second)
            {
                return Err(invalid_plan("invalid planned driver ID or rate"));
            }
            if !drivers.insert(driver.driver_id.as_str()) {
                return Err(invalid_plan("duplicate planned driver ID"));
            }
            if !cells.contains(driver.cell.as_str()) {
                return Err(invalid_plan("planned driver cell is not in active_cells"));
            }
        }
        Ok(end)
    }

    pub fn driver(&self, driver_id: &str) -> Option<&CapacityDriverPlan> {
        self.drivers
            .iter()
            .find(|driver| driver.driver_id == driver_id)
    }

    pub(crate) fn claim_bounds(
        &self,
        trace: &CapacityTrace,
        tenant: Tenant,
        driver_id: &str,
    ) -> io::Result<(String, String)> {
        let driver = self.worker_driver(&trace.run_id, &trace.cell, tenant, driver_id)?;
        let prefix = format!("{}-{driver_id}-", self.run_id);
        let last = self.window_seconds * driver.rate_per_second;
        Ok((format!("{prefix}0000001"), format!("{prefix}{last:07}")))
    }

    fn worker_driver(
        &self,
        run_id: &str,
        cell: &str,
        tenant: Tenant,
        driver_id: &str,
    ) -> io::Result<&CapacityDriverPlan> {
        self.validate()?;
        if self.run_id != run_id {
            return Err(invalid_plan(
                "worker evidence run differs from the manifest",
            ));
        }
        let driver = self
            .driver(driver_id)
            .ok_or_else(|| invalid_plan("worker driver is not declared in the manifest"))?;
        if driver.tenant != tenant {
            return Err(invalid_plan(
                "worker tenant differs from the planned driver tenant",
            ));
        }
        if driver.cell != cell {
            return Err(invalid_plan(
                "worker cell differs from the planned driver cell",
            ));
        }
        Ok(driver)
    }
}

fn invalid_plan(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Clone, Copy)]
pub struct IngressStart {
    wall: SystemTime,
    tick: Instant,
}

impl IngressStart {
    pub fn now() -> Self {
        Self {
            tick: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    pub fn connected(self, connecting: Instant) -> IngressTiming {
        IngressTiming {
            accepted: self,
            connecting,
            connected: Instant::now(),
        }
    }
}

#[derive(Clone, Copy)]
pub struct IngressTiming {
    accepted: IngressStart,
    connecting: Instant,
    connected: Instant,
}

#[doc(hidden)]
pub struct LocalRawTimeline<T = Instant> {
    pub(crate) file_sync_start: T,
    pub(crate) publish_start: T,
    pub(crate) tenant_sync_start: T,
    pub(crate) root_sync_start: Option<T>,
}

pub(crate) struct RawStoreSpan {
    pub start: Instant,
    pub end: Instant,
    pub local: Option<LocalRawTimeline>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IngressPhases {
    dispatch: u64,
    connection: u64,
    prepare: u64,
    raw_store: u64,
    receipt_commit: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_raw: Option<LocalRawPhases>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct LocalRawPhases {
    stage: u64,
    file_sync: u64,
    publish: u64,
    tenant_dir_sync: u64,
    root_dir_sync: u64,
}

impl IngressTiming {
    fn phases(self, raw: RawStoreSpan, committed: Instant) -> io::Result<IngressPhases> {
        let local_raw = raw
            .local
            .map(|local| -> io::Result<_> {
                let (tenant_sync_end, root_dir_sync) = match local.root_sync_start {
                    Some(start) => (start, micros(start, raw.end)?),
                    None => (raw.end, 0),
                };
                Ok(LocalRawPhases {
                    stage: micros(raw.start, local.file_sync_start)?,
                    file_sync: micros(local.file_sync_start, local.publish_start)?,
                    publish: micros(local.publish_start, local.tenant_sync_start)?,
                    tenant_dir_sync: micros(local.tenant_sync_start, tenant_sync_end)?,
                    root_dir_sync,
                })
            })
            .transpose()?;
        Ok(IngressPhases {
            dispatch: micros(self.accepted.tick, self.connecting)?,
            connection: micros(self.connecting, self.connected)?,
            prepare: micros(self.connected, raw.start)?,
            raw_store: micros(raw.start, raw.end)?,
            receipt_commit: micros(raw.end, committed)?,
            local_raw,
        })
    }
}

#[doc(hidden)]
pub struct LocalRawLoadTimeline<T = Instant> {
    pub(crate) opened: T,
    pub(crate) read: T,
}

pub(crate) struct ApplyTimeline<T> {
    pub loaded: T,
    pub prepared: T,
    pub committing: T,
    pub local_raw_load: Option<LocalRawLoadTimeline<T>>,
}

pub(crate) struct WorkerApplyTiming {
    pub started_at: SystemTime,
    pub claim_started: Instant,
    pub claim_committing: Instant,
    pub claimed: Instant,
    pub apply: ApplyTimeline<Instant>,
    pub since_previous: Option<WorkerGapTiming>,
}

pub(crate) struct WorkerGapTiming {
    evidence_started: Instant,
    evidence_finished: Instant,
    empty_attempts: u64,
    empty_claim: Duration,
    poll_sleep: Duration,
}

impl WorkerGapTiming {
    pub(crate) fn new(evidence_started: Instant, evidence_finished: Instant) -> Self {
        Self {
            evidence_started,
            evidence_finished,
            empty_attempts: 0,
            empty_claim: Duration::ZERO,
            poll_sleep: Duration::ZERO,
        }
    }

    pub(crate) fn record_empty(
        &mut self,
        started: Instant,
        committed: Instant,
        woke: Instant,
    ) -> io::Result<()> {
        self.empty_claim += elapsed(started, committed)?;
        self.poll_sleep += elapsed(committed, woke)?;
        self.empty_attempts += 1;
        Ok(())
    }

    fn snapshot(self, next_claim: Instant) -> io::Result<WorkerGap> {
        let evidence = elapsed(self.evidence_started, self.evidence_finished)?;
        let other = elapsed(self.evidence_started, next_claim)?
            .checked_sub(evidence + self.empty_claim + self.poll_sleep)
            .ok_or_else(|| io::Error::other("R12 worker gap phases exceed elapsed time"))?;
        Ok(WorkerGap {
            previous_evidence_us: duration_us(evidence)?,
            empty_attempts: self.empty_attempts,
            empty_claim_us: duration_us(self.empty_claim)?,
            poll_sleep_us: duration_us(self.poll_sleep)?,
            other_us: duration_us(other)?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkerApply {
    claim_started_unix_us: u64,
    phases_us: ApplyPhases,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_raw_load_us: Option<LocalRawLoadPhases>,
    #[serde(skip_serializing_if = "Option::is_none")]
    since_previous: Option<WorkerGap>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct WorkerGap {
    previous_evidence_us: u64,
    empty_attempts: u64,
    empty_claim_us: u64,
    poll_sleep_us: u64,
    other_us: u64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct LocalRawLoadPhases {
    open: u64,
    read: u64,
    verify: u64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ApplyPhases {
    claim_query: u64,
    claim_commit: u64,
    raw_load: u64,
    prepare: u64,
    business_sql: u64,
    business_commit: u64,
}

impl WorkerApplyTiming {
    fn snapshot(self, committed: Instant, committed_unix_us: u64) -> io::Result<WorkerApply> {
        let started = unix_us(self.started_at)?;
        if committed_unix_us < started {
            return Err(io::Error::other("R12 worker clock moved backwards"));
        }
        let local_raw_load_us = self
            .apply
            .local_raw_load
            .map(|local| -> io::Result<_> {
                Ok(LocalRawLoadPhases {
                    open: micros(self.claimed, local.opened)?,
                    read: micros(local.opened, local.read)?,
                    verify: micros(local.read, self.apply.loaded)?,
                })
            })
            .transpose()?;
        Ok(WorkerApply {
            claim_started_unix_us: started,
            phases_us: ApplyPhases {
                claim_query: micros(self.claim_started, self.claim_committing)?,
                claim_commit: micros(self.claim_committing, self.claimed)?,
                raw_load: micros(self.claimed, self.apply.loaded)?,
                prepare: micros(self.apply.loaded, self.apply.prepared)?,
                business_sql: micros(self.apply.prepared, self.apply.committing)?,
                business_commit: micros(self.apply.committing, committed)?,
            },
            local_raw_load_us,
            since_previous: self
                .since_previous
                .map(|gap| gap.snapshot(self.claim_started))
                .transpose()?,
        })
    }
}

fn elapsed(from: Instant, to: Instant) -> io::Result<Duration> {
    to.checked_duration_since(from)
        .ok_or_else(|| io::Error::other("R12 monotonic clock moved backwards"))
}

fn micros(from: Instant, to: Instant) -> io::Result<u64> {
    duration_us(elapsed(from, to)?)
}

fn duration_us(duration: Duration) -> io::Result<u64> {
    u64::try_from(duration.as_micros()).map_err(io::Error::other)
}

/// Opt-in R12 evidence writer for synthetic message keys prefixed with `<run_id>-`.
pub struct CapacityTrace {
    run_id: String,
    prefix: String,
    cell: String,
    receipts: ReceiptLog,
    commits: File,
}

enum ReceiptLog {
    Direct(File),
    Queued(SyncSender<Vec<u8>>),
}

impl CapacityTrace {
    pub fn from_env() -> io::Result<Option<Self>> {
        Self::open_from_env(Self::open)
    }

    pub fn from_worker_env(
        plan: &CapacityRun,
        tenant: Tenant,
        driver_id: &str,
    ) -> io::Result<Self> {
        Self::open_from_env(|run_id, cell, dir| {
            plan.worker_driver(run_id, cell, tenant, driver_id)?;
            Self::open(run_id, cell, dir)
        })?
        .ok_or_else(|| invalid_plan("R12 evidence settings are required"))
    }

    fn open_from_env(
        open: impl FnOnce(&str, &str, &Path) -> io::Result<Self>,
    ) -> io::Result<Option<Self>> {
        match (
            env::var_os("EDI_R12_RUN_ID"),
            env::var_os("EDI_R12_CELL_ID"),
            env::var_os("EDI_R12_EVIDENCE_DIR"),
        ) {
            (None, None, None) => Ok(None),
            (Some(run), Some(cell), Some(dir)) => open(
                run.to_str().ok_or_else(invalid_config)?,
                cell.to_str().ok_or_else(invalid_config)?,
                Path::new(&dir),
            )
            .map(Some),
            _ => Err(invalid_config()),
        }
    }

    pub fn open(run_id: &str, cell: &str, dir: &Path) -> io::Result<Self> {
        if !valid_key(run_id) || run_id.len() > 62 || !valid_key(cell) || !dir.is_absolute() {
            return Err(invalid_config());
        }
        let directory = dir.symlink_metadata()?;
        if !directory.is_dir() || !private(&directory) {
            return Err(invalid_config());
        }
        let receipts = open_log(&dir.join(format!("{run_id}.{cell}.receipts.ndjson")))?;
        let commits = open_log(&dir.join(format!("{run_id}.{cell}.commits.ndjson")))?;
        Ok(Self {
            run_id: run_id.to_owned(),
            prefix: format!("{run_id}-"),
            cell: cell.to_owned(),
            receipts: ReceiptLog::Direct(receipts),
            commits,
        })
    }

    /// Start the receipt writer. Drop this trace and all request owners before joining it.
    pub fn start_receipt_writer(&mut self) -> io::Result<tokio::task::JoinHandle<io::Result<()>>> {
        let ReceiptLog::Direct(file) = &self.receipts else {
            return Err(io::Error::other("R12 receipt writer is already running"));
        };
        let mut file = file.try_clone()?;
        let (output, input) = sync_channel(QUEUED_RECORDS);
        let writer = tokio::task::spawn_blocking(move || {
            append_queued(&mut file, input)?;
            file.sync_data()
        });
        self.receipts = ReceiptLog::Queued(output);
        Ok(writer)
    }

    pub(crate) fn matches(&self, key: &str) -> bool {
        key.strip_prefix(&self.prefix)
            .is_some_and(|suffix| !suffix.is_empty())
    }

    pub(crate) fn receipt(
        &self,
        tenant: Tenant,
        key: &str,
        hash: &str,
        payload_bytes: usize,
        timing: IngressTiming,
        raw_span: RawStoreSpan,
    ) -> io::Result<ReceiptEvidenceTiming> {
        let committed = Instant::now();
        let durable = unix_us(SystemTime::now())?;
        let accepted = unix_us(timing.accepted.wall)?;
        if durable < accepted {
            return Err(io::Error::other("R12 receipt clock moved backwards"));
        }
        let ingress_elapsed_ns =
            u64::try_from(elapsed(timing.accepted.tick, committed)?.as_nanos())
                .map_err(io::Error::other)?;
        let line = encode_line(json!({
                "message": self.message(tenant, key, hash),
                "cell": self.cell,
                "accepted_unix_us": accepted,
                "durable_unix_us": durable,
                "ingress_elapsed_ns": ingress_elapsed_ns,
                "payload_bytes": payload_bytes,
                "phases_us": timing.phases(raw_span, committed)?,
        }))?;
        match &self.receipts {
            ReceiptLog::Direct(file) => append_batch(file, &line)?,
            ReceiptLog::Queued(output) => output
                .send(line)
                .map_err(|_| io::Error::other("R12 receipt writer stopped"))?,
        }
        Ok(ReceiptEvidenceTiming {
            started: committed,
            finished: Instant::now(),
        })
    }

    pub(crate) fn commit(
        &self,
        tenant: Tenant,
        key: &str,
        hash: &str,
        timing: Option<WorkerApplyTiming>,
    ) -> io::Result<()> {
        append(
            &self.commits,
            self.commit_record(tenant, key, hash, timing)?,
        )
    }

    pub(crate) fn with_commit_writer<T>(
        &self,
        produce: impl FnOnce(WorkerCommitWriter<'_>) -> T,
    ) -> io::Result<T> {
        with_append_queue(&self.commits, |output| {
            produce(WorkerCommitWriter {
                trace: self,
                output,
            })
        })
    }

    fn commit_record(
        &self,
        tenant: Tenant,
        key: &str,
        hash: &str,
        timing: Option<WorkerApplyTiming>,
    ) -> io::Result<Value> {
        let tick = timing.as_ref().map(|_| Instant::now());
        let committed = unix_us(SystemTime::now())?;
        let mut row = json!({
            "message": self.message(tenant, key, hash),
            "committed_unix_us": committed,
            "cell": self.cell,
        });
        if let Some((timing, tick)) = timing.zip(tick) {
            row["worker"] = serde_json::to_value(timing.snapshot(tick, committed)?)?;
        }
        Ok(row)
    }

    fn message(&self, tenant: Tenant, key: &str, hash: &str) -> Value {
        json!({
            "run_id": self.run_id,
            "tenant_id": tenant.role(),
            "message_key": key,
            "raw_sha256": hash,
        })
    }
}

pub(crate) struct WorkerCommitWriter<'a> {
    trace: &'a CapacityTrace,
    output: &'a SyncSender<Vec<u8>>,
}

impl WorkerCommitWriter<'_> {
    pub(crate) fn commit(
        &self,
        tenant: Tenant,
        key: &str,
        hash: &str,
        timing: WorkerApplyTiming,
    ) -> io::Result<()> {
        let row = self.trace.commit_record(tenant, key, hash, Some(timing))?;
        self.output
            .send(encode_line(row)?)
            .map_err(|_| io::Error::other("R12 commit writer stopped"))
    }
}

/// The driver ID cannot contain `-`, so different run/driver pairs cannot share a prefix.
pub fn driver_key_prefix(run_id: &str, driver_id: &str) -> Option<String> {
    let prefix = format!("{run_id}-{driver_id}-");
    (valid_key(run_id)
        && valid_key(driver_id)
        && !driver_id.contains('-')
        && valid_key(&format!("{prefix}0000000")))
    .then_some(prefix)
}

fn invalid_config() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid R12 evidence configuration",
    )
}

fn private(metadata: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

fn open_log(path: &Path) -> io::Result<File> {
    match path.symlink_metadata() {
        Ok(metadata) if metadata.is_file() && private(&metadata) => {}
        Ok(_) => return Err(invalid_config()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || !private(&metadata) {
        return Err(invalid_config());
    }
    Ok(file)
}

pub fn unix_us(at: SystemTime) -> io::Result<u64> {
    let delta = at.duration_since(UNIX_EPOCH).map_err(io::Error::other)?;
    u64::try_from(delta.as_micros()).map_err(io::Error::other)
}

fn encode_line(value: Value) -> io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(&value)?;
    line.push(b'\n');
    Ok(line)
}

fn append(file: &File, value: Value) -> io::Result<()> {
    append_batch(file, &encode_line(value)?)
}

fn append_batch(mut file: impl Write, bytes: &[u8]) -> io::Result<()> {
    // One append syscall keeps complete records from different writers from interleaving.
    if file.write(bytes)? != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial R12 evidence append",
        ));
    }
    Ok(())
}

fn with_append_queue<T>(
    file: impl Write + Send,
    produce: impl FnOnce(&SyncSender<Vec<u8>>) -> T,
) -> io::Result<T> {
    thread::scope(|scope| {
        let (output, input) = sync_channel::<Vec<u8>>(QUEUED_RECORDS);
        let writer = thread::Builder::new()
            .name("r12-commit-log".into())
            .spawn_scoped(scope, move || append_queued(file, input))?;
        let result = produce(&output);
        drop(output);
        writer
            .join()
            .map_err(|_| io::Error::other("R12 commit writer panicked"))??;
        Ok(result)
    })
}

fn append_queued(mut file: impl Write, input: Receiver<Vec<u8>>) -> io::Result<()> {
    const BATCH_RECORDS: usize = 32;
    while let Ok(mut batch) = input.recv() {
        for line in input.try_iter().take(BATCH_RECORDS - 1) {
            batch.extend_from_slice(&line);
        }
        append_batch(&mut file, &batch)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_phases_are_adjacent_and_exclude_the_response() {
        let start = Instant::now();
        let at = |us| start + Duration::from_micros(us);
        let timing = IngressTiming {
            accepted: IngressStart {
                wall: UNIX_EPOCH,
                tick: start,
            },
            connecting: at(11),
            connected: at(104),
        };
        let raw_span = |import_start, publish_start, root_sync_start| RawStoreSpan {
            start: at(import_start),
            end: at(521),
            local: Some(LocalRawTimeline {
                file_sync_start: at(150),
                publish_start: at(publish_start),
                tenant_sync_start: at(260),
                root_sync_start,
            }),
        };
        assert_eq!(
            timing
                .phases(raw_span(121, 202, Some(at(418))), at(660))
                .unwrap(),
            IngressPhases {
                dispatch: 11,
                connection: 93,
                prepare: 17,
                raw_store: 400,
                receipt_commit: 139,
                local_raw: Some(LocalRawPhases {
                    stage: 29,
                    file_sync: 52,
                    publish: 58,
                    tenant_dir_sync: 158,
                    root_dir_sync: 103,
                }),
            }
        );
        let sharded = timing.phases(raw_span(121, 202, None), at(660)).unwrap();
        let local = sharded.local_raw.unwrap();
        assert_eq!((local.tenant_dir_sync, local.root_dir_sync), (261, 0));
        assert!(timing.phases(raw_span(103, 202, None), at(660)).is_err());
        assert!(timing.phases(raw_span(121, 149, None), at(660)).is_err());
    }

    #[test]
    fn worker_phases_cover_the_successful_claim_through_business_commit() {
        let start = Instant::now();
        let at = |us| start + Duration::from_micros(us);
        let timing = |loaded, read| WorkerApplyTiming {
            started_at: UNIX_EPOCH + Duration::from_micros(900),
            claim_started: start,
            claim_committing: at(15),
            claimed: at(36),
            apply: ApplyTimeline {
                loaded: at(loaded),
                prepared: at(52),
                committing: at(88),
                local_raw_load: Some(LocalRawLoadTimeline {
                    opened: at(38),
                    read: at(read),
                }),
            },
            since_previous: None,
        };
        assert_eq!(
            timing(43, 40).snapshot(at(121), 1021).unwrap(),
            WorkerApply {
                claim_started_unix_us: 900,
                phases_us: ApplyPhases {
                    claim_query: 15,
                    claim_commit: 21,
                    raw_load: 7,
                    prepare: 9,
                    business_sql: 36,
                    business_commit: 33,
                },
                local_raw_load_us: Some(LocalRawLoadPhases {
                    open: 2,
                    read: 2,
                    verify: 3,
                }),
                since_previous: None,
            }
        );
        assert!(timing(47, 37).snapshot(at(121), 1021).is_err());
        assert!(timing(43, 40).snapshot(at(121), 899).is_err());
    }

    #[test]
    fn worker_gap_accounts_for_evidence_and_all_empty_attempts() {
        let start = Instant::now();
        let at = |us| start + Duration::from_micros(us);
        let mut gap = WorkerGapTiming::new(at(0), at(8));
        gap.record_empty(at(10), at(35), at(25_035)).unwrap();
        gap.record_empty(at(25_050), at(25_070), at(50_070))
            .unwrap();
        assert_eq!(
            gap.snapshot(at(50_100)).unwrap(),
            WorkerGap {
                previous_evidence_us: 8,
                empty_attempts: 2,
                empty_claim_us: 45,
                poll_sleep_us: 50_000,
                other_us: 47,
            }
        );
        assert!(WorkerGapTiming::new(at(0), at(8)).snapshot(at(7)).is_err());
    }

    #[test]
    fn commit_writer_drains_all_queued_records_before_returning() {
        let mut written = Vec::new();
        let expected = (0..129).map(|id| format!("{id}\n")).collect::<Vec<_>>();
        with_append_queue(&mut written, |output| {
            for line in &expected {
                output.send(line.as_bytes().to_vec()).unwrap();
            }
        })
        .unwrap();
        assert_eq!(written, expected.concat().as_bytes());
    }

    #[test]
    fn commit_writer_surfaces_a_short_append_after_the_record_is_queued() {
        struct ShortAppend;

        impl Write for ShortAppend {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len() - 1)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let error = with_append_queue(ShortAppend, |output| {
            output.send(b"{}\n".to_vec()).unwrap();
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    }

    #[tokio::test]
    async fn receipt_writer_reports_failed_appends_without_waiting_for_senders_to_close() {
        let input = tempfile::NamedTempFile::new().unwrap();
        let mut trace = CapacityTrace {
            run_id: "sample".into(),
            prefix: "sample-".into(),
            cell: "a".into(),
            receipts: ReceiptLog::Direct(File::open(input.path()).unwrap()),
            commits: input.reopen().unwrap(),
        };
        let writer = trace.start_receipt_writer().unwrap();
        let ReceiptLog::Queued(output) = &trace.receipts else {
            panic!("receipt writer did not start");
        };
        output.send(b"{}\n".to_vec()).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
        assert!(output.send(b"{}\n".to_vec()).is_err());
    }
}
