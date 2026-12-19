use edi_local::{
    capacity_trace::{
        CapacityRun, OfferHttpTiming, RECEIPT_TIMING_HEADER, ReceiptResponsePhases,
        driver_key_prefix, unix_us,
    },
    domain::MAX_ENVELOPE_BYTES,
    p4_protocol::compute_mic_sha256,
};
use reqwest::{
    Certificate, Client, StatusCode, Url,
    header::{AUTHORIZATION, HeaderValue},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
#[cfg(target_os = "macos")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(not(target_os = "macos"))]
use std::thread;
use std::{
    collections::BTreeMap,
    env,
    fs::{File, OpenOptions},
    io::{self, BufWriter, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{
    sync::mpsc,
    task::JoinSet,
    time::{Instant, sleep_until},
};

const SECOND_US: u64 = 1_000_000;
const SLOT_MS: u64 = 10;
const SLOTS_PER_SECOND: u64 = 1_000 / SLOT_MS;
const LOG_QUEUE: usize = 8_192;
const USAGE: &str = "usage: edi-r12-load RUN.json CONFIG.json NEW_OFFERS.ndjson";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    driver_id: String,
    endpoint: String,
    ca_pem: PathBuf,
    token: String,
    max_in_flight: usize,
}

struct Driver {
    client: Client,
    endpoint: Url,
    authorization: HeaderValue,
    prefix: String,
    rate_per_second: u64,
    max_in_flight: usize,
}

struct Attempt {
    key: String,
    hash: String,
    offered_unix_us: u64,
    status: Option<u16>,
    http_timing: OfferHttpTiming,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SendMiss {
    SlotClosedBeforeTaskStart,
    SlotClosedDuringPreparation,
    OutsideUtcSecond,
}

struct Dispatch {
    result: Result<Attempt, SendMiss>,
    task_start_delay_us: u64,
    request_prepare_us: u64,
}

#[derive(Default, Serialize)]
struct SkippedByReason {
    time_window: u64,
    in_flight_limit: u64,
}

#[derive(Default, Serialize)]
struct Pacing {
    slot_closed_before_spawn: u64,
    slot_closed_before_task_start: u64,
    slot_closed_during_preparation: u64,
    outside_planned_utc_second: u64,
    first_slot_wakeup_late_us: u64,
    max_slot_wakeup_late_us: u64,
    max_ready_drain_us: u64,
    max_task_start_delay_us: u64,
    max_request_prepare_us: u64,
}

#[derive(Serialize)]
struct Summary<'a> {
    run_id: &'a str,
    driver_id: &'a str,
    tenant_id: &'static str,
    start_unix_us: u64,
    window_seconds: u64,
    planned_offers: u64,
    attempted: u64,
    skipped: u64,
    skipped_by_reason: SkippedByReason,
    pacing: Pacing,
    status_counts: BTreeMap<u16, u64>,
    transport_errors: u64,
}

fn read_file(path: &Path, max_bytes: u64, private: bool) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_file()
        || (private && (meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0))
    {
        return Err(io::Error::other(
            "expected a regular file with the required permissions",
        ));
    }
    let mut body = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut body)?;
    if body.len() as u64 > max_bytes {
        return Err(io::Error::other("file is too large"));
    }
    Ok(body)
}

fn loopback_orders(endpoint: &str) -> Option<Url> {
    let port = endpoint
        .strip_prefix("https://127.0.0.1:")?
        .strip_suffix("/orders")?;
    let number: u16 = port.parse().ok()?;
    if number == 0 || port != number.to_string() {
        return None;
    }
    Url::parse(endpoint).ok()
}

impl Config {
    fn validate(&self) -> Result<(Url, HeaderValue), &'static str> {
        if !(1..=1_024).contains(&self.max_in_flight) {
            return Err("max_in_flight must be between 1 and 1,024");
        }
        let endpoint = loopback_orders(&self.endpoint)
            .ok_or("endpoint must be https://127.0.0.1:PORT/orders")?;
        if self.token.len() != 64
            || !self
                .token
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err("invalid bearer token");
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {}", self.token))
            .map_err(|_| "invalid bearer token")?;
        authorization.set_sensitive(true);
        Ok((endpoint, authorization))
    }
}

fn offer_slots(rate: u64) -> impl Iterator<Item = (u64, u64, u64)> {
    (0..SLOTS_PER_SECOND).filter_map(move |slot| {
        let total = (rate * (slot + 1)).div_ceil(SLOTS_PER_SECOND);
        let batch = total - (rate * slot).div_ceil(SLOTS_PER_SECOND);
        // Below 100/s some ticks are empty; allow a batch until the next nonempty tick.
        (batch != 0).then_some((slot, total * SLOTS_PER_SECOND / rate, batch))
    })
}

fn send_miss(
    now: Instant,
    deadline: Instant,
    offered_unix_us: u64,
    second_start: u64,
) -> Option<SendMiss> {
    if now >= deadline {
        Some(SendMiss::SlotClosedDuringPreparation)
    } else if !(second_start..second_start + SECOND_US).contains(&offered_unix_us) {
        Some(SendMiss::OutsideUtcSecond)
    } else {
        None
    }
}

fn micros(duration: Duration) -> io::Result<u64> {
    u64::try_from(duration.as_micros()).map_err(io::Error::other)
}

fn receipt_response_phases(value: &HeaderValue) -> io::Result<ReceiptResponsePhases> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid R12 receipt timing header",
        )
    };
    let raw = value.to_str().map_err(|_| invalid())?;
    let (receipt_evidence, tail) = raw.split_once(',').ok_or_else(invalid)?;
    let (blocking_tail, resume_handler) = tail.split_once(',').ok_or_else(invalid)?;
    let parse = |value: &str| -> io::Result<u64> {
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        value.parse().map_err(|_| invalid())
    };
    Ok(ReceiptResponsePhases {
        receipt_evidence: parse(receipt_evidence)?,
        blocking_tail: parse(blocking_tail)?,
        resume_handler: parse(resume_handler)?,
    })
}

#[cfg(target_os = "macos")]
struct SlotTimer(OwnedFd);

#[cfg(not(target_os = "macos"))]
struct SlotTimer;

impl SlotTimer {
    #[cfg(target_os = "macos")]
    fn new() -> io::Result<Self> {
        // SAFETY: kqueue takes no arguments and returns a new descriptor on success.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful call transfers exclusive ownership of the descriptor.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    #[cfg(target_os = "macos")]
    fn wait_until(&self, opens: Instant) -> io::Result<()> {
        loop {
            let wait = opens.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return Ok(());
            }
            // Ask Darwin not to coalesce this timer across short pacing slots.
            let timer = libc::kevent64_s {
                ident: 1,
                filter: libc::EVFILT_TIMER,
                flags: libc::EV_ADD | libc::EV_ONESHOT,
                fflags: libc::NOTE_NSECONDS | libc::NOTE_CRITICAL | libc::NOTE_LEEWAY,
                data: i64::try_from(wait.as_nanos()).map_err(io::Error::other)?,
                udata: 0,
                ext: [0; 2],
            };
            let mut fired = timer;
            // SAFETY: the queue is live, both event buffers contain one element,
            // and a null timeout waits for the one-shot event.
            match unsafe {
                libc::kevent64(
                    self.0.as_raw_fd(),
                    &timer,
                    1,
                    &mut fired,
                    1,
                    0,
                    std::ptr::null(),
                )
            } {
                1 if fired.flags & libc::EV_ERROR != 0 => {
                    let errno = i32::try_from(fired.data).map_err(io::Error::other)?;
                    return Err(io::Error::from_raw_os_error(errno));
                }
                1 if fired.filter == libc::EVFILT_TIMER && fired.ident == timer.ident => {}
                -1 => {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
                _ => return Err(io::Error::other("unexpected slot timer event")),
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn new() -> io::Result<Self> {
        Ok(Self)
    }

    #[cfg(not(target_os = "macos"))]
    fn wait_until(&self, opens: Instant) -> io::Result<()> {
        if let Some(wait) = opens.checked_duration_since(Instant::now()) {
            thread::sleep(wait);
        }
        Ok(())
    }
}

impl Driver {
    async fn offer(
        &self,
        sequence: u64,
        spawned: Instant,
        slot_deadline: Instant,
        second_start: u64,
    ) -> io::Result<Dispatch> {
        let started = Instant::now();
        let task_start_delay_us = micros(started.duration_since(spawned))?;
        if started >= slot_deadline {
            return Ok(Dispatch {
                result: Err(SendMiss::SlotClosedBeforeTaskStart),
                task_start_delay_us,
                request_prepare_us: 0,
            });
        }
        let key = format!("{}{sequence:07}", self.prefix);
        let mut payload = serde_json::to_vec(&json!({
            "message_key": key, "order_id": key, "quantity": 1,
            "unit_price_minor": 125, "currency": "JPY",
        }))?;
        payload.resize(MAX_ENVELOPE_BYTES, b' ');
        let hash = compute_mic_sha256(&payload);
        let request = self
            .client
            .post(self.endpoint.clone())
            .header(AUTHORIZATION, self.authorization.clone())
            .header("content-type", "application/json")
            .body(payload);
        let offered_unix_us = unix_us(SystemTime::now())?;
        let sending = Instant::now();
        let request_prepare_us = micros(sending.duration_since(started))?;
        let result = match send_miss(sending, slot_deadline, offered_unix_us, second_start) {
            Some(miss) => Err(miss),
            None => {
                let response = request.send().await.ok();
                let elapsed_us = micros(sending.elapsed())?;
                let completed_unix_us = unix_us(SystemTime::now())?;
                if completed_unix_us < offered_unix_us {
                    return Err(io::Error::other("R12 driver wall clock moved backwards"));
                }
                let status = response.as_ref().map(|response| response.status().as_u16());
                let receipt_response_us = response
                    .as_ref()
                    .and_then(|response| response.headers().get(RECEIPT_TIMING_HEADER))
                    .map(receipt_response_phases)
                    .transpose()?;
                Ok(Attempt {
                    key,
                    hash,
                    offered_unix_us,
                    status,
                    http_timing: OfferHttpTiming {
                        completed_unix_us,
                        elapsed_us,
                        receipt_response_us,
                    },
                })
            }
        };
        Ok(Dispatch {
            result,
            task_start_delay_us,
            request_prepare_us,
        })
    }
}

impl Summary<'_> {
    fn record(&mut self, output: &mpsc::Sender<Attempt>, dispatch: Dispatch) -> io::Result<()> {
        self.pacing.max_task_start_delay_us = self
            .pacing
            .max_task_start_delay_us
            .max(dispatch.task_start_delay_us);
        self.pacing.max_request_prepare_us = self
            .pacing
            .max_request_prepare_us
            .max(dispatch.request_prepare_us);
        match dispatch.result {
            Ok(attempt) => {
                let status = attempt.status;
                output.try_send(attempt).map_err(|error| {
                    io::Error::other(match error {
                        mpsc::error::TrySendError::Full(_) => "offer log queue is full",
                        mpsc::error::TrySendError::Closed(_) => "offer log writer has stopped",
                    })
                })?;
                self.attempted += 1;
                if let Some(status) = status {
                    *self.status_counts.entry(status).or_default() += 1;
                } else {
                    self.transport_errors += 1;
                }
            }
            Err(SendMiss::SlotClosedBeforeTaskStart) => {
                self.pacing.slot_closed_before_task_start += 1;
            }
            Err(SendMiss::SlotClosedDuringPreparation) => {
                self.pacing.slot_closed_during_preparation += 1;
            }
            Err(SendMiss::OutsideUtcSecond) => self.pacing.outside_planned_utc_second += 1,
        }
        Ok(())
    }

    fn complete(&self) -> bool {
        self.status_counts.get(&StatusCode::CREATED.as_u16()) == Some(&self.planned_offers)
    }
}

fn write_offers(
    file: File,
    mut input: mpsc::Receiver<Attempt>,
    run_id: &str,
    tenant_id: &str,
) -> io::Result<()> {
    let mut output = BufWriter::new(file);
    while let Some(attempt) = input.blocking_recv() {
        serde_json::to_writer(
            &mut output,
            &json!({
                "message": {
                    "run_id": run_id,
                    "tenant_id": tenant_id,
                    "message_key": attempt.key,
                    "raw_sha256": attempt.hash,
                },
                "offered_unix_us": attempt.offered_unix_us,
                "http_status": attempt.status,
                "http_timing": attempt.http_timing,
            }),
        )?;
        writeln!(output)?;
    }
    output.flush()?;
    output.get_ref().sync_data()
}

async fn schedule(
    run: &CapacityRun,
    start: Instant,
    driver: Arc<Driver>,
    summary: &mut Summary<'_>,
    output: &mpsc::Sender<Attempt>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut pending = JoinSet::new();
    let mut sequence = 0;
    let timer = SlotTimer::new()?;
    for second in 0..run.window_seconds {
        let starts = start + Duration::from_secs(second);
        let second_start = run.start_unix_us + second * SECOND_US;
        for (slot, next, batch) in offer_slots(driver.rate_per_second) {
            let opens = starts + Duration::from_millis(slot * SLOT_MS);
            let closes = starts + Duration::from_millis(next * SLOT_MS);
            // Keep slot wakeups independent of the runtime driving the HTTP requests.
            timer.wait_until(opens)?;
            let woke = Instant::now();
            let wakeup_late_us = micros(woke.duration_since(opens))?;
            if sequence == 0 {
                summary.pacing.first_slot_wakeup_late_us = wakeup_late_us;
            }
            summary.pacing.max_slot_wakeup_late_us =
                summary.pacing.max_slot_wakeup_late_us.max(wakeup_late_us);
            while let Some(done) = pending.try_join_next() {
                summary.record(output, done??)?;
            }
            summary.pacing.max_ready_drain_us = summary
                .pacing
                .max_ready_drain_us
                .max(micros(woke.elapsed())?);
            for _ in 0..batch {
                sequence += 1;
                let spawned = Instant::now();
                if spawned >= closes {
                    summary.pacing.slot_closed_before_spawn += 1;
                    continue;
                }
                if pending.len() >= driver.max_in_flight {
                    summary.skipped_by_reason.in_flight_limit += 1;
                    continue;
                }
                let driver = Arc::clone(&driver);
                pending.spawn(async move {
                    driver.offer(sequence, spawned, closes, second_start).await
                });
            }
        }
    }
    while let Some(done) = pending.join_next().await {
        summary.record(output, done??)?;
    }
    sleep_until(start + Duration::from_secs(run.window_seconds)).await;
    Ok(())
}

async fn run() -> Result<bool, Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [manifest, config, offers] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let raw = read_file(Path::new(config), 8_192, true)?;
    if !raw.trim_ascii_start().starts_with(b"{") {
        return Err("expected a JSON configuration object".into());
    }
    let config: Config = serde_json::from_slice(&raw).map_err(|_| "invalid JSON configuration")?;
    let (endpoint, authorization) = config.validate()?;
    let run = CapacityRun::read_pinned(Path::new(manifest))?;
    run.validate()?;
    let planned = run
        .driver(&config.driver_id)
        .ok_or("driver is not declared in the manifest")?;
    let tenant = planned.tenant;
    let prefix =
        driver_key_prefix(&run.run_id, &planned.driver_id).ok_or("invalid run or driver ID")?;
    let ca = read_file(&config.ca_pem, 256 * 1024, false)?;
    let certs = Certificate::from_pem_bundle(&ca).map_err(|_| "invalid TLS trust certificate")?;
    if certs.len() != 1 {
        return Err("expected one dedicated gateway trust certificate".into());
    }
    let client = Client::builder()
        .tls_backend_rustls()
        .tls_certs_only(certs)
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(config.max_in_flight)
        .timeout(Duration::from_secs(10))
        .build()?;
    let driver = Arc::new(Driver {
        client,
        endpoint,
        authorization,
        prefix,
        rate_per_second: planned.rate_per_second,
        max_in_flight: config.max_in_flight,
    });
    let wall = unix_us(SystemTime::now())?;
    let now = Instant::now();
    let delay = run
        .start_unix_us
        .checked_sub(wall)
        .filter(|&delta| delta > 0 && delta <= 600 * SECOND_US)
        .ok_or("start_unix_us must be within the next ten minutes")?;
    let start = now + Duration::from_micros(delay);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(offers)?;
    let (output, input) = mpsc::channel(LOG_QUEUE);
    let log_run_id = run.run_id.clone();
    let writer =
        tokio::task::spawn_blocking(move || write_offers(file, input, &log_run_id, tenant.role()));
    let mut summary = Summary {
        run_id: &run.run_id,
        driver_id: &planned.driver_id,
        tenant_id: tenant.role(),
        start_unix_us: run.start_unix_us,
        window_seconds: run.window_seconds,
        planned_offers: run.window_seconds * planned.rate_per_second,
        attempted: 0,
        skipped: 0,
        skipped_by_reason: SkippedByReason::default(),
        pacing: Pacing::default(),
        status_counts: BTreeMap::new(),
        transport_errors: 0,
    };
    let scheduled = schedule(&run, start, driver, &mut summary, &output).await;
    drop(output);
    writer.await??;
    scheduled?;
    summary.skipped_by_reason.time_window = summary.pacing.slot_closed_before_spawn
        + summary.pacing.slot_closed_before_task_start
        + summary.pacing.slot_closed_during_preparation
        + summary.pacing.outside_planned_utc_second;
    summary.skipped =
        summary.skipped_by_reason.time_window + summary.skipped_by_reason.in_flight_limit;
    if summary.attempted + summary.skipped != summary.planned_offers {
        return Err("offer accounting does not match the scheduled count".into());
    }
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &summary)?;
    writeln!(stdout)?;
    Ok(summary.complete())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("R12 driver did not receive HTTP 201 for every planned offer");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("R12 driver failed: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edi_local::capacity_trace::MAX_DRIVER_RATE;

    #[test]
    fn slot_timer_can_wait_for_successive_openings_without_returning_early() {
        let timer = SlotTimer::new().unwrap();
        let first = Instant::now() + Duration::from_millis(SLOT_MS);
        for opens in [first, first + Duration::from_millis(SLOT_MS)] {
            timer.wait_until(opens).unwrap();
            assert!(Instant::now() >= opens);
        }
    }

    #[test]
    fn endpoint_is_the_exact_local_orders_route() {
        assert!(loopback_orders("https://127.0.0.1:12345/orders").is_some());
        for rejected in [
            "https://localhost:443/orders",
            "https://127.0.0.2:443/orders",
            "https://127.0.0.1:12345/orders?x=y",
            "https://127.0.0.1:12345/elsewhere",
            "https://127.0.0.1:12345@outside.invalid/orders",
            "http://127.0.0.1:12345/orders",
        ] {
            assert!(loopback_orders(rejected).is_none(), "{rejected}");
        }
    }

    #[test]
    fn dispatch_deadline_and_utc_second_have_separate_miss_reasons() {
        let start = Instant::now();
        let close = start + Duration::from_millis(SLOT_MS);
        let second_start = 1_000_000;
        assert_eq!(send_miss(start, close, second_start, second_start), None);
        assert_eq!(
            send_miss(close, close, second_start, second_start),
            Some(SendMiss::SlotClosedDuringPreparation)
        );
        for outside in [second_start - 1, second_start + SECOND_US] {
            assert_eq!(
                send_miss(start, close, outside, second_start),
                Some(SendMiss::OutsideUtcSecond)
            );
        }
    }

    #[test]
    fn receipt_timing_rejects_missing_extra_or_invalid_phases() {
        assert_eq!(
            receipt_response_phases(&HeaderValue::from_static("13,0,47"))
                .unwrap()
                .resume_handler,
            47
        );
        for invalid in [
            "13,47",
            "13,,47",
            "13,0,47,2",
            "13,+0,47",
            "13, 0,47",
            "13,0,18446744073709551616",
        ] {
            assert!(receipt_response_phases(&HeaderValue::from_str(invalid).unwrap()).is_err());
        }
    }

    #[test]
    fn offer_writer_fails_if_buffered_evidence_cannot_be_flushed() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let read_only = File::open(file.path()).unwrap();
        let (sender, receiver) = mpsc::channel(1);
        sender
            .try_send(Attempt {
                key: "sample-a-0000001".into(),
                hash: "a".repeat(64),
                offered_unix_us: SECOND_US,
                status: Some(201),
                http_timing: OfferHttpTiming {
                    completed_unix_us: SECOND_US + 25,
                    elapsed_us: 25,
                    receipt_response_us: None,
                },
            })
            .unwrap();
        drop(sender);
        assert!(write_offers(read_only, receiver, "sample", "edi_tenant_a").is_err());
    }

    #[test]
    fn scheduled_slots_preserve_exact_rate_per_second() {
        for rate in 1..=MAX_DRIVER_RATE {
            let slots: Vec<_> = offer_slots(rate).collect();
            assert_eq!(slots.iter().map(|(_, _, batch)| batch).sum::<u64>(), rate);
            assert_eq!(slots[0].0, 0);
            assert_eq!(slots.last().unwrap().1, 100);
            assert!(slots.windows(2).all(|pair| pair[0].1 == pair[1].0));
            assert!(
                slots
                    .iter()
                    .all(|&(from, until, n)| from < until && n <= rate.div_ceil(100))
            );
        }
    }
}
