use edi_local::{
    capacity_trace::{CapacityRun, IngressPhases, OfferHttpTiming, WorkerApply},
    domain::valid_key,
    p4_protocol::{
        CapacityBenchmarkObservation, CapacityBenchmarkResult, evaluate_capacity_benchmark,
        validate_capacity_benchmark_plan,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    process::ExitCode,
};

const SECOND_US: u64 = 1_000_000;
const MAX_ROW_BYTES: u64 = 4_096;
const USAGE: &str = "usage: edi-collect-capacity [--qualify | --queue-samples] RUN.json OFFERS.ndjson RECEIPTS.ndjson COMMITS.ndjson\n\
     or: edi-collect-capacity --check-plan RUN.json";

enum Report {
    Observation,
    QueueSamples,
    Qualification,
}

#[derive(Serialize)]
struct QualificationReport<'a> {
    #[serde(flatten)]
    result: CapacityBenchmarkResult,
    run_id: &'a str,
    plan_sha256: &'a str,
    window_start_unix_us: u64,
    window_end_unix_us: u64,
    completed_by_cell: BTreeMap<String, u64>,
    log_sha256: LogDigests,
}

impl<'a> QualificationReport<'a> {
    fn checked(
        run: &'a CapacityRun,
        plan_sha256: &'a str,
        observation: CapacityBenchmarkObservation,
        log_sha256: LogDigests,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            result: evaluate_capacity_benchmark(&observation)?,
            run_id: &run.run_id,
            plan_sha256,
            window_start_unix_us: run.start_unix_us,
            window_end_unix_us: run.validate()?,
            completed_by_cell: observation.completed_by_cell,
            log_sha256,
        })
    }
}

#[derive(Serialize)]
struct LogDigests {
    offers: String,
    receipts: String,
    commits: String,
}

struct HashedLog<R> {
    input: R,
    sha256: Sha256,
}

impl<R> HashedLog<R> {
    fn buffered(input: R) -> BufReader<Self>
    where
        R: Read,
    {
        BufReader::new(Self {
            input,
            sha256: Sha256::new(),
        })
    }

    fn finish(self) -> String {
        format!("{:x}", self.sha256.finalize())
    }
}

impl<R: Read> Read for HashedLog<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = self.input.read(bytes)?;
        self.sha256.update(&bytes[..count]);
        Ok(count)
    }
}

struct DriverProgress<'a> {
    tenant_id: &'static str,
    cell: &'a str,
    rate_per_second: u64,
    planned: u64,
    seen: u64,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Message {
    run_id: String,
    tenant_id: String,
    message_key: String,
    raw_sha256: String,
}

impl Message {
    fn valid_for(&self, run_id: &str) -> bool {
        self.run_id == run_id
            && valid_key(&self.tenant_id)
            && valid_key(&self.message_key)
            && self.raw_sha256.len() == 64
            && self
                .raw_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    }

    fn key(&self) -> (&str, &str) {
        (&self.tenant_id, &self.message_key)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    message: Message,
    offered_unix_us: u64,
    http_status: Option<u16>,
    #[serde(rename = "http_timing")]
    _http_timing: Option<OfferHttpTiming>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    message: Message,
    cell: String,
    accepted_unix_us: u64,
    durable_unix_us: u64,
    ingress_elapsed_ns: Option<u64>,
    payload_bytes: usize,
    #[serde(rename = "phases_us")]
    _phases_us: Option<IngressPhases>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    message: Message,
    committed_unix_us: u64,
    cell: String,
    #[serde(rename = "worker")]
    _worker: Option<WorkerApply>,
}

#[derive(Clone, Copy)]
struct Backlog {
    uncommitted: u64,
    oldest_receipt_us: u64,
}

impl Backlog {
    fn merge(&mut self, other: Self) {
        self.uncommitted += other.uncommitted;
        self.oldest_receipt_us = self.oldest_receipt_us.min(other.oldest_receipt_us);
    }
}

struct QueueSampler {
    sample_count: usize,
    base: usize,
    backlog: Vec<Backlog>,
    last_commit_unix_us: u64,
}

#[derive(Debug, Serialize)]
struct QueueReport<'a> {
    run_id: &'a str,
    last_commit_unix_us: u64,
    samples: Vec<QueueSample>,
}

#[derive(Debug, Serialize)]
struct QueueSample {
    sampled_unix_us: u64,
    uncommitted: u64,
    oldest_age_us: Option<u64>,
}

impl QueueSampler {
    fn new(run: &CapacityRun) -> Self {
        let sample_count = run.window_seconds as usize + 1;
        let base = sample_count.next_power_of_two();
        Self {
            sample_count,
            base,
            backlog: vec![
                Backlog {
                    uncommitted: 0,
                    oldest_receipt_us: u64::MAX,
                };
                2 * base
            ],
            last_commit_unix_us: 0,
        }
    }

    fn record(&mut self, start: u64, durable: u64, committed: u64) {
        self.last_commit_unix_us = self.last_commit_unix_us.max(committed);
        let first = (durable - start).div_ceil(SECOND_US);
        let end = (committed - start).div_ceil(SECOND_US);
        let samples = self.sample_count as u64;
        let mut left = self.base + first.min(samples) as usize;
        let mut right = self.base + end.min(samples) as usize;
        let outstanding = Backlog {
            uncommitted: 1,
            oldest_receipt_us: durable,
        };
        // Update the disjoint tree nodes covering sample times in [durable, committed).
        while left < right {
            if left & 1 != 0 {
                self.backlog[left].merge(outstanding);
                left += 1;
            }
            if right & 1 != 0 {
                right -= 1;
                self.backlog[right].merge(outstanding);
            }
            left /= 2;
            right /= 2;
        }
    }

    fn report(mut self, run: &CapacityRun) -> QueueReport<'_> {
        for index in 1..self.base {
            let parent = self.backlog[index];
            self.backlog[2 * index].merge(parent);
            self.backlog[2 * index + 1].merge(parent);
        }
        let samples = self.backlog[self.base..self.base + self.sample_count]
            .iter()
            .enumerate()
            .map(|(second, backlog)| {
                let sampled_unix_us = run.start_unix_us + second as u64 * SECOND_US;
                QueueSample {
                    sampled_unix_us,
                    uncommitted: backlog.uncommitted,
                    oldest_age_us: if backlog.uncommitted > 0 {
                        Some(sampled_unix_us - backlog.oldest_receipt_us)
                    } else {
                        None
                    },
                }
            })
            .collect();
        QueueReport {
            run_id: &run.run_id,
            last_commit_unix_us: self.last_commit_unix_us,
            samples,
        }
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn row<T: DeserializeOwned>(
    input: &mut impl BufRead,
    line: &mut String,
    source: &str,
    number: u64,
) -> io::Result<Option<T>> {
    line.clear();
    let error = |message: &str| invalid(format!("{source} row {number}: {message}"));
    let count = input
        .take(MAX_ROW_BYTES + 1)
        .read_line(line)
        .map_err(|_| error("cannot read a UTF-8 line"))?;
    if count == 0 {
        return Ok(None);
    }
    if count as u64 > MAX_ROW_BYTES || !line.trim_ascii_start().starts_with('{') {
        return Err(error("expected a JSON object of at most 4,096 bytes"));
    }
    serde_json::from_str(line)
        .map(Some)
        .map_err(|_| error("invalid JSON or unexpected fields"))
}

fn cell_inventory(run: &CapacityRun) -> BTreeMap<String, u64> {
    run.active_cells
        .iter()
        .map(|cell| (cell.clone(), 0))
        .collect()
}

fn check_plan(run: &CapacityRun) -> Result<(), Box<dyn std::error::Error>> {
    run.validate()?;
    let overflow = || invalid("planned message count overflow");
    let mut rate = 0u64;
    let mut planned_by_cell = cell_inventory(run);
    for driver in &run.drivers {
        rate = rate
            .checked_add(driver.rate_per_second)
            .ok_or_else(overflow)?;
        let count = planned_by_cell
            .get_mut(&driver.cell)
            .ok_or_else(|| invalid("planned driver cell is not in the declared inventory"))?;
        *count = count
            .checked_add(run.window_seconds * driver.rate_per_second)
            .ok_or_else(overflow)?;
    }
    validate_capacity_benchmark_plan(&vec![rate; run.window_seconds as usize], &planned_by_cell)?;
    Ok(())
}

fn collect(
    run: &CapacityRun,
    mut offers: impl BufRead,
    mut receipts: impl BufRead,
    mut commits: impl BufRead,
    queue_samples: bool,
) -> io::Result<(CapacityBenchmarkObservation, Option<QueueReport<'_>>)> {
    let end = run.validate()?;
    let mut drivers: BTreeMap<_, _> = run
        .drivers
        .iter()
        .map(|driver| {
            (
                driver.driver_id.as_str(),
                DriverProgress {
                    tenant_id: driver.tenant.role(),
                    cell: &driver.cell,
                    rate_per_second: driver.rate_per_second,
                    planned: run.window_seconds * driver.rate_per_second,
                    seen: 0,
                },
            )
        })
        .collect();
    let run_prefix = format!("{}-", run.run_id);

    let mut observation = CapacityBenchmarkObservation {
        offered_per_second: vec![0; run.window_seconds as usize],
        payload_bytes: BTreeMap::new(),
        ingress_ms: BTreeMap::new(),
        processing_ms: BTreeMap::new(),
        completed_by_cell: cell_inventory(run),
    };
    let mut queue = queue_samples.then(|| QueueSampler::new(run));
    let mut line = String::new();
    let mut previous: Option<Message> = None;
    let mut count = 0;
    loop {
        let number = count + 1;
        let error = |message: &str| invalid(format!("cohort row {number}: {message}"));
        let offer = row::<Offer>(&mut offers, &mut line, "offer", number)?;
        let receipt = row::<Receipt>(&mut receipts, &mut line, "receipt", number)?;
        let commit = row::<Commit>(&mut commits, &mut line, "commit", number)?;
        let (offer, receipt, commit) = match (offer, receipt, commit) {
            (Some(offer), Some(receipt), Some(commit)) => (offer, receipt, commit),
            (None, None, None) => break,
            _ => return Err(error("each offer needs exactly one receipt and one commit")),
        };
        let message = offer.message;
        if !message.valid_for(&run.run_id) {
            return Err(error("invalid message identity or raw SHA-256"));
        }
        if previous
            .as_ref()
            .is_some_and(|prev| prev.key() >= message.key())
        {
            return Err(error("repeated or unsorted tenant/message key"));
        }
        if message != receipt.message || message != commit.message {
            return Err(error(
                "offer, receipt and commit must match on run, key and raw SHA-256",
            ));
        }
        if !(run.start_unix_us..end).contains(&offer.offered_unix_us) {
            return Err(error("offer is outside the declared UTC window"));
        }
        if offer.http_status != Some(201) {
            return Err(error("offer did not receive HTTP 201"));
        }
        if offer.offered_unix_us > receipt.accepted_unix_us
            || receipt.accepted_unix_us > receipt.durable_unix_us
            || receipt.durable_unix_us > commit.committed_unix_us
        {
            return Err(error(
                "timestamps must follow offer, acceptance, receipt, commit order",
            ));
        }
        if receipt.payload_bytes == 0 {
            return Err(error("receipt has no raw payload bytes"));
        }
        let second = (offer.offered_unix_us - run.start_unix_us) / SECOND_US;
        let (id, sequence) = message
            .message_key
            .strip_prefix(&run_prefix)
            .and_then(|key| key.split_once('-'))
            .ok_or_else(|| error("message key does not identify a planned driver"))?;
        let driver = drivers
            .get_mut(id)
            .ok_or_else(|| error("message key names an undeclared driver"))?;
        if message.tenant_id != driver.tenant_id {
            return Err(error("offer tenant differs from the planned driver tenant"));
        }
        if receipt.cell != driver.cell {
            return Err(error("receipt cell differs from the planned driver cell"));
        }
        if commit.cell != driver.cell {
            return Err(error("commit cell differs from the planned driver cell"));
        }
        let cell_count = observation
            .completed_by_cell
            .get_mut(driver.cell)
            .ok_or_else(|| error("planned driver cell is not in the declared inventory"))?;
        if driver.seen == driver.planned
            || sequence.len() != 7
            || sequence.parse::<u64>().ok() != Some(driver.seen + 1)
        {
            return Err(error("unexpected or missing planned driver sequence"));
        }
        if second != driver.seen / driver.rate_per_second {
            return Err(error("offer is outside its planned driver's second"));
        }
        driver.seen += 1;
        let ingress = receipt
            .ingress_elapsed_ns
            .ok_or_else(|| error("receipt is missing the monotonic ingress_elapsed_ns"))?
            .div_ceil(1_000_000);
        let processing = (commit.committed_unix_us - receipt.durable_unix_us).div_ceil(1_000);
        observation.offered_per_second[second as usize] += 1;
        *observation
            .payload_bytes
            .entry(receipt.payload_bytes)
            .or_default() += 1;
        *observation.ingress_ms.entry(ingress).or_default() += 1;
        *observation.processing_ms.entry(processing).or_default() += 1;
        *cell_count += 1;
        if let Some(queue) = &mut queue {
            queue.record(
                run.start_unix_us,
                receipt.durable_unix_us,
                commit.committed_unix_us,
            );
        }
        previous = Some(message);
        count = number;
    }
    for (id, driver) in drivers {
        if driver.seen != driver.planned {
            return Err(invalid(format!(
                "driver {id} recorded {} of {} planned offers",
                driver.seen, driver.planned
            )));
        }
    }
    Ok((observation, queue.map(|sampler| sampler.report(run))))
}

fn collect_hashed(
    run: &CapacityRun,
    offers: impl Read,
    receipts: impl Read,
    commits: impl Read,
) -> io::Result<(CapacityBenchmarkObservation, LogDigests)> {
    let mut offers = HashedLog::buffered(offers);
    let mut receipts = HashedLog::buffered(receipts);
    let mut commits = HashedLog::buffered(commits);
    // Successful reconciliation reads all three streams to EOF.
    let (observation, _) = collect(run, &mut offers, &mut receipts, &mut commits, false)?;
    Ok((
        observation,
        LogDigests {
            offers: offers.into_inner().finish(),
            receipts: receipts.into_inner().finish(),
            commits: commits.into_inner().finish(),
        },
    ))
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (report, paths) = match args.as_slice() {
        [flag, paths @ ..] if flag == "--check-plan" => {
            let [manifest] = paths else {
                return Err(USAGE.into());
            };
            return check_plan(&CapacityRun::read_pinned(Path::new(manifest))?);
        }
        [flag, paths @ ..] if flag == "--qualify" => (Report::Qualification, paths),
        [flag, paths @ ..] if flag == "--queue-samples" => (Report::QueueSamples, paths),
        paths => (Report::Observation, paths),
    };
    let [manifest, offers, receipts, commits] = paths else {
        return Err(USAGE.into());
    };
    let run = CapacityRun::read_pinned(Path::new(manifest))?;
    let (offers, receipts, commits) = (
        File::open(offers)?,
        File::open(receipts)?,
        File::open(commits)?,
    );
    let mut stdout = io::stdout().lock();
    if matches!(report, Report::Qualification) {
        let plan_sha256 = env::var("EDI_R12_PLAN_SHA256")?;
        let (observation, log_sha256) = collect_hashed(&run, offers, receipts, commits)?;
        let verdict = QualificationReport::checked(&run, &plan_sha256, observation, log_sha256)?;
        serde_json::to_writer(&mut stdout, &verdict)?;
    } else {
        let (observation, queue) = collect(
            &run,
            BufReader::new(offers),
            BufReader::new(receipts),
            BufReader::new(commits),
            matches!(report, Report::QueueSamples),
        )?;
        if let Some(queue) = queue {
            serde_json::to_writer(&mut stdout, &queue)?;
        } else {
            serde_json::to_writer(&mut stdout, &observation)?;
        }
    }
    writeln!(stdout)?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Capacity evidence rejected: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edi_local::{Tenant, capacity_trace::CapacityDriverPlan, p4_protocol::compute_mic_sha256};
    use serde_json::{Value, json};
    use std::io::Cursor;

    const START: u64 = 1_000_000;
    const FIRST: &str = "test-run-load-0000001";
    const SECOND: &str = "test-run-load-0000002";

    fn run_manifest(window_seconds: u64, rate_per_second: u64) -> CapacityRun {
        CapacityRun {
            run_id: "test-run".into(),
            start_unix_us: START,
            window_seconds,
            active_cells: vec!["cell-a".into(), "cell-b".into()],
            drivers: vec![CapacityDriverPlan {
                driver_id: "load".into(),
                tenant: Tenant::A,
                cell: "cell-a".into(),
                rate_per_second,
            }],
        }
    }

    fn trace(key: &str, offset_us: u64) -> [Value; 3] {
        let message = json!({
            "run_id": "test-run",
            "tenant_id": Tenant::A.role(),
            "message_key": key,
            "raw_sha256": "a".repeat(64),
        });
        let offered = START + offset_us;
        let accepted = offered + 100;
        let durable = accepted + 500_001;
        [
            json!({"message": message, "offered_unix_us": offered, "http_status": 201}),
            json!({
                "message": message, "cell": "cell-a", "accepted_unix_us": accepted,
                "durable_unix_us": durable, "ingress_elapsed_ns": 500_000_001, "payload_bytes": 20_480,
            }),
            json!({"message": message, "committed_unix_us": durable + 5_000_001, "cell": "cell-a"}),
        ]
    }

    fn stream(rows: &[Value]) -> Cursor<Vec<u8>> {
        let mut lines = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut lines, row).unwrap();
            lines.push(b'\n');
        }
        Cursor::new(lines)
    }

    #[test]
    fn qualification_report_cannot_be_confused_with_diagnostic_output() {
        let mut run = run_manifest(3_600, 1_000);
        run.drivers.push(CapacityDriverPlan {
            driver_id: "other".into(),
            tenant: Tenant::B,
            cell: "cell-b".into(),
            rate_per_second: 1_000,
        });
        let count = 7_200_000;
        let by_cell = BTreeMap::from([("cell-a".into(), count / 2), ("cell-b".into(), count / 2)]);
        let observation = CapacityBenchmarkObservation {
            offered_per_second: vec![2_000; 3_600],
            payload_bytes: BTreeMap::from([(20_480, count)]),
            ingress_ms: BTreeMap::from([(34, count)]),
            processing_ms: BTreeMap::from([(217, count)]),
            completed_by_cell: by_cell,
        };
        let diagnostic =
            serde_json::to_value(evaluate_capacity_benchmark(&observation).unwrap()).unwrap();
        let plan_sha256 = "a".repeat(64);
        let report = serde_json::to_value(
            QualificationReport::checked(
                &run,
                &plan_sha256,
                observation,
                LogDigests {
                    offers: "b".repeat(64),
                    receipts: "c".repeat(64),
                    commits: "d".repeat(64),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_ne!(report, diagnostic);
        for (field, result) in diagnostic.as_object().unwrap() {
            assert_eq!(&report[field], result);
        }
        assert_eq!(report["run_id"], run.run_id);
        assert_eq!(report["plan_sha256"], plan_sha256);
        assert_eq!(report["window_start_unix_us"], START);
        assert_eq!(report["window_end_unix_us"], START + 3_600 * SECOND_US);
        assert_eq!(
            report["completed_by_cell"],
            json!({"cell-a":count/2,"cell-b":count/2})
        );
        assert_eq!(
            report["log_sha256"],
            json!({"offers":"b".repeat(64),"receipts":"c".repeat(64),"commits":"d".repeat(64)})
        );
    }

    #[test]
    fn qualification_hashes_exact_bytes_of_reconciled_logs() {
        let [offers, receipts, commits] = trace(FIRST, 0).map(|row| stream(&[row]).into_inner());
        let run = run_manifest(1, 1);
        let (observation, hashes) =
            collect_hashed(&run, &offers[..], &receipts[..], &commits[..]).unwrap();
        assert_eq!(hashes.offers, compute_mic_sha256(&offers));
        assert_eq!(hashes.receipts, compute_mic_sha256(&receipts));
        assert_eq!(hashes.commits, compute_mic_sha256(&commits));

        let mut rewritten = offers;
        rewritten.insert(0, b' ');
        let (same_observation, changed) =
            collect_hashed(&run, &rewritten[..], &receipts[..], &commits[..]).unwrap();
        assert_eq!(
            same_observation.offered_per_second,
            observation.offered_per_second
        );
        assert_ne!(changed.offers, hashes.offers);
        assert_eq!(changed.receipts, hashes.receipts);
        assert_eq!(changed.commits, hashes.commits);
        assert!(collect_hashed(&run, &rewritten[..], &receipts[..], &[][..]).is_err());
    }

    #[test]
    fn plan_preflight_uses_aggregate_rates_and_the_full_cell_inventory() {
        let mut run = run_manifest(3_600, 1_000);
        run.drivers.extend([
            CapacityDriverPlan {
                driver_id: "extra".into(),
                tenant: Tenant::B,
                cell: "cell-a".into(),
                rate_per_second: 150,
            },
            CapacityDriverPlan {
                driver_id: "other".into(),
                tenant: Tenant::A,
                cell: "cell-b".into(),
                rate_per_second: 850,
            },
        ]);
        check_plan(&run).unwrap();

        let reject = |run: &CapacityRun, expected: &str| {
            let error = check_plan(run).unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        };
        run.window_seconds -= 1;
        reject(&run, "3,600 consecutive seconds");
        run.window_seconds += 1;
        run.drivers[0].rate_per_second -= 1;
        reject(&run, "at least 2,000 messages");
        run.drivers[0].rate_per_second += 1;
        run.drivers[1].rate_per_second += 1;
        run.drivers[2].rate_per_second -= 1;
        reject(&run, "cell imbalance");
        run.drivers[1].rate_per_second -= 1;
        run.drivers[2].rate_per_second += 1;
        run.active_cells.push("idle".into());
        reject(&run, "cell imbalance");
    }

    #[test]
    fn counts_the_fixed_offer_window_and_rounds_latency_up() {
        let [offer_a, receipt_a, commit_a] = trace(FIRST, SECOND_US - 1);
        let [offer_b, receipt_b, commit_b] = trace(SECOND, SECOND_US);
        let (observation, _) = collect(
            &run_manifest(2, 1),
            stream(&[offer_a, offer_b]),
            stream(&[receipt_a, receipt_b]),
            stream(&[commit_a, commit_b]),
            false,
        )
        .unwrap();
        assert_eq!(observation.offered_per_second, [1, 1]);
        assert_eq!(observation.payload_bytes, BTreeMap::from([(20_480, 2)]));
        assert_eq!(observation.ingress_ms, BTreeMap::from([(501, 2)]));
        assert_eq!(observation.processing_ms, BTreeMap::from([(5_001, 2)]));
        assert_eq!(observation.completed_by_cell["cell-a"], 2);
        assert_eq!(observation.completed_by_cell["cell-b"], 0);
    }

    #[test]
    fn ingress_uses_the_monotonic_duration_instead_of_the_wall_clock_delta() {
        for (elapsed_ns, wall_us, expected_ms) in
            [(500_000_000, 501_000, 500), (500_000_001, 499_000, 501)]
        {
            let [offer, mut receipt, commit] = trace(FIRST, 0);
            let accepted = receipt["accepted_unix_us"].as_u64().unwrap();
            receipt["durable_unix_us"] = json!(accepted + wall_us);
            receipt["ingress_elapsed_ns"] = json!(elapsed_ns);
            let (observation, _) = collect(
                &run_manifest(1, 1),
                stream(&[offer]),
                stream(&[receipt]),
                stream(&[commit]),
                false,
            )
            .unwrap();
            assert_eq!(observation.ingress_ms, BTreeMap::from([(expected_ms, 1)]));
        }
    }

    #[test]
    fn rejects_receipts_without_a_monotonic_duration() {
        let [offer, mut receipt, commit] = trace(FIRST, 0);
        receipt
            .as_object_mut()
            .unwrap()
            .remove("ingress_elapsed_ns");
        for queue_samples in [false, true] {
            let error = collect(
                &run_manifest(1, 1),
                stream(std::slice::from_ref(&offer)),
                stream(std::slice::from_ref(&receipt)),
                stream(std::slice::from_ref(&commit)),
                queue_samples,
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("receipt is missing the monotonic ingress_elapsed_ns")
            );
        }
    }

    #[test]
    fn requires_receipt_and_commit_to_match_the_planned_cell_in_both_modes() {
        for (receipt_cell, commit_cell, reason) in [
            (None, Some("cell-a"), "receipt row"),
            (Some("cell-a"), None, "commit row"),
            (Some("cell-b"), Some("cell-a"), "receipt cell differs"),
            (Some("cell-a"), Some("cell-b"), "commit cell differs"),
            (Some("cell-b"), Some("cell-b"), "receipt cell differs"),
        ] {
            let [offer, mut receipt, mut commit] = trace(FIRST, 0);
            for (row, cell) in [(&mut receipt, receipt_cell), (&mut commit, commit_cell)] {
                if let Some(cell) = cell {
                    row["cell"] = json!(cell);
                } else {
                    row.as_object_mut().unwrap().remove("cell");
                }
            }
            for queue_samples in [false, true] {
                let error = collect(
                    &run_manifest(1, 1),
                    stream(std::slice::from_ref(&offer)),
                    stream(std::slice::from_ref(&receipt)),
                    stream(std::slice::from_ref(&commit)),
                    queue_samples,
                )
                .unwrap_err();
                assert!(error.to_string().contains(reason), "{error}");
            }
        }
    }

    #[test]
    fn rejects_incomplete_or_unmatched_cohorts() {
        let [offer, receipt, commit] = trace(FIRST, 0);
        let corrupted = |field: &str, value: Value| {
            let mut row = commit.clone();
            row[field] = value;
            Some(row)
        };
        let [_, _, other_commit] = trace(SECOND, 0);
        let mut bad_hash = commit.clone();
        bad_hash["message"]["raw_sha256"] = json!("b".repeat(64));
        for invalid_commit in [
            None,
            Some(other_commit),
            Some(bad_hash),
            corrupted("cell", json!("unlisted")),
            corrupted("committed_unix_us", json!(START)),
        ] {
            assert!(
                collect(
                    &run_manifest(1, 1),
                    stream(std::slice::from_ref(&offer)),
                    stream(std::slice::from_ref(&receipt)),
                    stream(invalid_commit.as_slice()),
                    false,
                )
                .is_err()
            );
        }
        assert!(
            collect(
                &run_manifest(1, 2),
                stream(std::slice::from_ref(&offer)),
                stream(std::slice::from_ref(&receipt)),
                stream(std::slice::from_ref(&commit)),
                false,
            )
            .is_err()
        );
        assert!(
            collect(
                &run_manifest(1, 2),
                stream(&[offer.clone(), offer]),
                stream(&[receipt.clone(), receipt]),
                stream(&[commit.clone(), commit]),
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn requires_http_201_even_when_receipt_and_commit_exist() {
        let [mut offer, receipt, commit] = trace(FIRST, 0);
        for status in [None, Some(json!(null)), Some(json!(200)), Some(json!(503))] {
            let fields = offer.as_object_mut().unwrap();
            if let Some(status) = status {
                fields.insert("http_status".into(), status);
            } else {
                fields.remove("http_status");
            }
            let error = collect(
                &run_manifest(1, 1),
                stream(std::slice::from_ref(&offer)),
                stream(std::slice::from_ref(&receipt)),
                stream(std::slice::from_ref(&commit)),
                false,
            )
            .unwrap_err();
            assert!(error.to_string().contains("offer did not receive HTTP 201"));
        }
    }

    #[test]
    fn rejects_a_missing_planned_driver_even_with_exact_reconciliation() {
        let [offer, receipt, commit] = trace(FIRST, 0);
        let mut run = run_manifest(1, 1);
        run.drivers.push(CapacityDriverPlan {
            driver_id: "absent".into(),
            tenant: Tenant::B,
            cell: "cell-b".into(),
            rate_per_second: 1,
        });
        let error = collect(
            &run,
            stream(&[offer]),
            stream(&[receipt]),
            stream(&[commit]),
            false,
        )
        .unwrap_err();
        assert!(error.to_string().contains("driver absent recorded 0 of 1"));
    }

    #[test]
    fn rejects_an_undeclared_driver_wrong_tenant_or_moved_sequence() {
        for (key, offset, tenant, reason) in [
            ("test-run-extra-0000001", 0, Tenant::A, "undeclared driver"),
            (FIRST, 0, Tenant::B, "planned driver tenant"),
            (SECOND, 0, Tenant::A, "missing planned driver sequence"),
            (FIRST, SECOND_US, Tenant::A, "planned driver's second"),
        ] {
            let mut traces = trace(key, offset);
            for row in &mut traces {
                row["message"]["tenant_id"] = json!(tenant.role());
            }
            let [offer, receipt, commit] = traces;
            let error = collect(
                &run_manifest(2, 1),
                stream(&[offer]),
                stream(&[receipt]),
                stream(&[commit]),
                false,
            )
            .unwrap_err();
            assert!(error.to_string().contains(reason), "{error}");
        }
    }

    #[test]
    fn queue_samples_measure_half_open_intervals_across_second_boundaries() {
        let run = run_manifest(5, 1);
        let at = |second: u64| START + second * SECOND_US;
        let mut queue = QueueSampler::new(&run);
        for (durable, committed) in [
            (at(2), at(4)),
            (at(1) - 100, at(3)),
            (at(3) - 500, at(5) + 100),
            (at(4) + 10, at(4) + 11),
            (at(5) + 20, at(5) + 200),
        ] {
            queue.record(START, durable, committed);
        }
        let report = queue.report(&run);
        assert_eq!(report.last_commit_unix_us, at(5) + 200);
        let sampled: Vec<_> = report
            .samples
            .iter()
            .map(|row| (row.sampled_unix_us, row.uncommitted, row.oldest_age_us))
            .collect();
        assert_eq!(
            sampled,
            [
                (at(0), 0, None),
                (at(1), 1, Some(100)),
                (at(2), 2, Some(SECOND_US + 100)),
                (at(3), 2, Some(SECOND_US)),
                (at(4), 1, Some(SECOND_US + 500)),
                (at(5), 1, Some(2 * SECOND_US + 500)),
            ]
        );
    }
}
