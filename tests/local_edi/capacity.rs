use super::{
    LEASE, Lab, envelope,
    https::{LoopbackHttps, TlsFixture},
};
use edi_local::{
    Tenant,
    capacity_trace::{CapacityTrace, unix_us},
    domain::MAX_ENVELOPE_BYTES,
    p4_protocol::{CapacityBenchmarkObservation, compute_mic_sha256},
};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::SystemTime,
};

struct PinnedRun {
    path: PathBuf,
    sha256: String,
}

impl PinnedRun {
    fn write(path: PathBuf, plan: &Value) -> Self {
        let bytes = format!("{plan}\n");
        fs::write(&path, &bytes).unwrap();
        Self {
            path,
            sha256: compute_mic_sha256(bytes.as_bytes()),
        }
    }
}

#[test]
fn capacity_collector_preflight_checks_only_the_pinned_plan() {
    let files = tempfile::tempdir().unwrap();
    let manifest = PinnedRun::write(
        files.path().join("run.json"),
        &json!({
            "run_id": "plan-check", "start_unix_us": 1_000_000, "window_seconds": 3_600,
            "active_cells": ["cell-a", "cell-b"],
            "drivers": [
                {"driver_id": "first", "tenant": "a", "cell": "cell-a", "rate_per_second": 1_000},
                {"driver_id": "second", "tenant": "a", "cell": "cell-b", "rate_per_second": 1_000},
            ],
        }),
    );
    let check = |pin: &str| {
        Command::new(env!("CARGO_BIN_EXE_edi-collect-capacity"))
            .env("EDI_R12_PLAN_SHA256", pin)
            .arg("--check-plan")
            .arg(&manifest.path)
            .output()
            .unwrap()
    };
    let output = check(&manifest.sha256);
    assert!(output.status.success(), "{:?}", output);
    assert!(output.stdout.is_empty());

    let output = check(&"0".repeat(64));
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not match EDI_R12_PLAN_SHA256"));
}

#[test]
#[ignore = "records a short trace from local HTTPS and disposable PostgreSQL 17"]
fn capacity_collector_reconciles_a_real_receipt_and_apply_commit() {
    let lab = Lab::new();
    let mut tenant = lab.runtime(Tenant::A);
    let run_id = "pg17-smoke";
    let cell = "pg17-local";
    let wal_sample = || {
        let output = Command::new("psql")
            .args(["-XqAt", "--no-password", "-h"])
            .arg(&lab.socket)
            .arg("-v")
            .arg(format!("run_id={run_id}"))
            .arg("-v")
            .arg(format!("writer_id={cell}"))
            .args([
                "-p",
                "5432",
                "-d",
                "edi_local",
                "-U",
                Tenant::A.role(),
                "-f",
            ])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/quality/r12_wal_sample.sql"
            ))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let key = "pg17-smoke-manual-0000001";
    let files = tempfile::tempdir_in(&lab.socket).unwrap();
    let trace = CapacityTrace::open(run_id, cell, files.path()).unwrap();
    let tls = TlsFixture::new(false);
    let mut gateway = LoopbackHttps::start_traced_gateway(&lab, &tls, run_id, cell, files.path());
    let url = gateway.orders_url();
    let mut payload = envelope(key, "capacity-smoke-order", 2);
    payload.resize(MAX_ENVELOPE_BYTES, b' ');
    let post = |bytes: &[u8], status: &str| {
        tls.assert_status(
            &url,
            Some("a.header"),
            "Content-Type: application/json",
            bytes,
            status,
        );
    };
    let wal_before = wal_sample();
    let start = unix_us(SystemTime::now()).unwrap();
    let wal_during = wal_sample();
    let offered = unix_us(SystemTime::now()).unwrap();
    post(&payload, "201");
    post(&payload, "200");
    let other_key = "capacity-unrelated";
    post(&envelope(other_key, "capacity-other-order", 2), "201");
    gateway.stop_traced();
    let other_claim = tenant.claim(other_key, LEASE).unwrap().unwrap();
    assert!(
        tenant
            .apply_with_capacity_trace(lab.raw.path(), &other_claim, &trace)
            .unwrap()
    );
    let claim = tenant.claim(key, LEASE).unwrap().unwrap();
    assert!(
        tenant
            .apply_with_capacity_trace(lab.raw.path(), &claim, &trace)
            .unwrap()
    );

    let mut db = lab.db("edi_bootstrap");
    let row = db
        .query_one(
            "SELECT raw_hash, state FROM edi.inbox WHERE tenant_id=$1 AND message_key=$2",
            &[&Tenant::A.role(), &key],
        )
        .unwrap();
    let hash: &str = row.get(0);
    assert_eq!(hash, compute_mic_sha256(&payload));
    assert_eq!(row.get::<_, &str>(1), "applied");
    let write = |name, value: serde_json::Value| {
        let path = files.path().join(name);
        fs::write(&path, format!("{value}\n")).unwrap();
        path
    };
    let message = json!({
        "run_id": run_id,
        "tenant_id": Tenant::A.role(),
        "message_key": key,
        "raw_sha256": hash,
    });
    let mut plan = json!({
        "run_id": run_id,
        "start_unix_us": start,
        "window_seconds": 1,
        "active_cells": [cell],
        "drivers": [{"driver_id": "manual", "tenant": "a", "cell": cell, "rate_per_second": 1}],
    });
    let manifest = PinnedRun::write(files.path().join("run.json"), &plan);
    let offers = write(
        "offers.ndjson",
        json!({"message": message, "offered_unix_us": offered, "http_status": 201}),
    );
    let receipts = files
        .path()
        .join(format!("{run_id}.{cell}.receipts.ndjson"));
    let commits = files.path().join(format!("{run_id}.{cell}.commits.ndjson"));
    let read_record = |file| {
        let records = fs::read_to_string(file).unwrap();
        assert_eq!(records.lines().count(), 1);
        let record: Value = serde_json::from_str(&records).unwrap();
        assert_eq!(record["message"], message);
        record
    };
    let receipt = read_record(&receipts);
    let commit = read_record(&commits);
    assert_eq!(receipt["cell"], cell);
    assert_eq!(receipt["payload_bytes"], payload.len());
    let phases: edi_local::capacity_trace::IngressPhases =
        serde_json::from_value(receipt["phases_us"].clone()).unwrap();
    let elapsed = serde_json::to_value(phases).unwrap();
    let ingress_ns = receipt["ingress_elapsed_ns"].as_u64().unwrap();
    let phase_sum: u64 = [
        "dispatch",
        "connection",
        "prepare",
        "raw_store",
        "receipt_commit",
    ]
    .into_iter()
    .map(|field| elapsed[field].as_u64().unwrap())
    .sum();
    assert!((phase_sum..phase_sum + 5).contains(&(ingress_ns / 1_000)));
    assert!(elapsed["connection"].as_u64().unwrap() > 0);
    let raw_store_us = elapsed["raw_store"].as_u64().unwrap();
    assert!(raw_store_us > 0);
    let local_us: u64 = [
        "stage",
        "file_sync",
        "publish",
        "tenant_dir_sync",
        "root_dir_sync",
    ]
    .into_iter()
    .map(|field| elapsed["local_raw"][field].as_u64().unwrap())
    .sum();
    assert!((local_us..=local_us + 4).contains(&raw_store_us));
    assert!(elapsed["receipt_commit"].as_u64().unwrap() > 0);
    assert_eq!(commit["cell"], cell);
    assert!(commit.get("worker").is_none());
    let accepted = receipt["accepted_unix_us"].as_u64().unwrap();
    let durable = receipt["durable_unix_us"].as_u64().unwrap();
    let committed = commit["committed_unix_us"].as_u64().unwrap();
    assert!(offered <= accepted && accepted <= durable && durable <= committed);
    let collect = |mode: Option<&str>, pin: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_edi-collect-capacity"));
        if let Some(mode) = mode {
            command.arg(mode);
        }
        match pin {
            Some(pin) => command.env("EDI_R12_PLAN_SHA256", pin),
            None => command.env_remove("EDI_R12_PLAN_SHA256"),
        };
        command
            .args([&manifest.path, &offers, &receipts, &commits])
            .output()
            .unwrap()
    };
    let collector = |mode| collect(mode, Some(&manifest.sha256));
    let output = collector(None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let observation: CapacityBenchmarkObservation = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(observation.offered_per_second, [1]);
    assert_eq!(observation.payload_bytes[&MAX_ENVELOPE_BYTES], 1);
    assert_eq!(observation.ingress_ms[&ingress_ns.div_ceil(1_000_000)], 1);
    assert_eq!(
        observation.processing_ms[&(committed - durable).div_ceil(1_000)],
        1
    );
    assert_eq!(observation.completed_by_cell[cell], 1);

    let qualification = collector(Some("--qualify"));
    assert!(!qualification.status.success());
    assert!(qualification.stdout.is_empty());
    assert!(String::from_utf8_lossy(&qualification.stderr).contains("3,600 consecutive seconds"));

    let queue = collector(Some("--queue-samples"));
    assert!(
        queue.status.success(),
        "{}",
        String::from_utf8_lossy(&queue.stderr)
    );
    let report: Value = serde_json::from_slice(&queue.stdout).unwrap();
    assert_eq!(report["run_id"], run_id);
    assert_eq!(report["last_commit_unix_us"], committed);
    let samples = report["samples"].as_array().unwrap();
    assert_eq!(samples.len(), 2);
    let end = start + 1_000_000;
    for (sample, at) in samples.iter().zip([start, end]) {
        let pending = (durable..committed).contains(&at);
        assert_eq!(sample["sampled_unix_us"], at);
        assert_eq!(sample["uncommitted"], u64::from(pending));
        assert_eq!(
            sample["oldest_age_us"],
            json!(pending.then(|| at - durable))
        );
    }

    let remaining = end.saturating_sub(unix_us(SystemTime::now()).unwrap());
    std::thread::sleep(std::time::Duration::from_micros(remaining));
    let wal_after = wal_sample();
    let lsn_delta: i64 = db
        .query_one(
            "SELECT pg_wal_lsn_diff($1::text::pg_lsn, $2::text::pg_lsn)::bigint",
            &[
                &wal_after["wal_lsn"].as_str().unwrap(),
                &wal_before["wal_lsn"].as_str().unwrap(),
            ],
        )
        .unwrap()
        .get(0);
    assert!(lsn_delta > 0);
    let wal_samples = files.path().join("wal.ndjson");
    fs::write(
        &wal_samples,
        format!("{wal_before}\n{wal_during}\n{wal_after}\n"),
    )
    .unwrap();
    let queue_path = files.path().join("queue.json");
    fs::write(&queue_path, queue.stdout).unwrap();
    let wal = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-B", "-m", "quality.r12_wal_delta"])
        .args([&queue_path, &wal_samples])
        .output()
        .unwrap();
    assert!(
        wal.status.success(),
        "{}",
        String::from_utf8_lossy(&wal.stderr)
    );
    let report: Value = serde_json::from_slice(&wal.stdout).unwrap();
    assert_eq!(report["run_id"], run_id);
    assert_eq!(report["writer_id"], cell);
    assert_eq!(report["sample_count"], 3);
    assert_eq!(report["in_window_sample_count"], 1);
    assert_eq!(report["wal_lsn_advance_bytes"], lsn_delta);
    assert_eq!(
        report["wal_bytes_delta"],
        wal_after["wal_bytes"].as_u64().unwrap() - wal_before["wal_bytes"].as_u64().unwrap()
    );

    let aggregate = files.path().join("observation.json");
    fs::write(&aggregate, output.stdout).unwrap();
    let check = Command::new(env!("CARGO_BIN_EXE_edi-check-capacity"))
        .stdin(Stdio::from(File::open(aggregate).unwrap()))
        .output()
        .unwrap();
    assert!(!check.status.success());
    assert!(check.stdout.is_empty());
    assert!(String::from_utf8_lossy(&check.stderr).contains("3,600 consecutive seconds"));

    for pin in [None, Some("bad-digest")] {
        let output = collect(None, pin);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("64 lowercase hex characters"));
    }

    let original = fs::read(&manifest.path).unwrap();
    plan["active_cells"] = json!([cell, "unplanned-cell"]);
    fs::write(&manifest.path, format!("{plan}\n")).unwrap();
    for mode in [None, Some("--queue-samples"), Some("--qualify")] {
        let output = collector(mode);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("does not match EDI_R12_PLAN_SHA256")
        );
    }
    fs::write(&manifest.path, original).unwrap();

    fs::write(&commits, b"").unwrap();
    for mode in [None, Some("--queue-samples"), Some("--qualify")] {
        let output = collector(mode);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("exactly one receipt and one commit")
        );
    }
}

fn capacity_worker(
    lab: &Lab,
    manifest: &PinnedRun,
    run: &str,
    cell: &str,
    driver: &str,
    seconds: &str,
    sharded: Option<&Path>,
) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_edi-r12-apply"));
    command
        .env_remove("EDI_DEPLOYMENT_PROFILE")
        .env_remove("EDI_TENANCY_MODE")
        .env("EDI_R12_RUN_ID", run)
        .env("EDI_R12_CELL_ID", cell)
        .env("EDI_R12_EVIDENCE_DIR", manifest.path.parent().unwrap())
        .env("EDI_R12_PLAN_SHA256", &manifest.sha256)
        .args([
            if sharded.is_some() {
                "--local-sharded"
            } else {
                "--local"
            },
            "a",
        ])
        .arg(&lab.socket)
        .arg(sharded.unwrap_or(lab.raw.path()))
        .arg(&manifest.path)
        .args([driver, seconds]);
    command
}

#[test]
#[ignore = "checks R12 scheduling against disposable PostgreSQL 17"]
fn capacity_worker_skips_locked_rows_reclaims_expired_ones_and_stays_in_scope() {
    let lab = Lab::new();
    let files = tempfile::tempdir_in(&lab.socket).unwrap();
    let manifest = PinnedRun::write(
        files.path().join("run.json"),
        &json!({
            "run_id": "r12_scope", "start_unix_us": 1_000_000, "window_seconds": 2,
            "active_cells": ["cell-a", "cell-b"],
            "drivers": [
                {"driver_id": "driver", "tenant": "a", "cell": "cell-a", "rate_per_second": 2},
                {"driver_id": "tenant_b", "tenant": "b", "cell": "cell-a", "rate_per_second": 2},
            ],
        }),
    );
    let mut a = lab.runtime(Tenant::A);
    let mut b = lab.runtime(Tenant::B);
    let locked = "r12_scope-driver-0000001";
    let expired = "r12_scope-driver-0000002";
    let live = "r12_scope-driver-0000003";
    let eligible = "r12_scope-driver-0000004";
    let outside = [
        "r12_scope-other-0000001",
        "r12_scope-driver-0000001-extra",
        "r12_scope-other-driver-0000001",
        "r12Xscope-driver-0000001",
        "r12_scope-driver-0000005",
        "r12_scope-driver-8000001",
    ];
    for key in [locked, expired, eligible, live].into_iter().chain(outside) {
        assert_eq!(
            a.receive(lab.raw.path(), &envelope(key, key, 2)).unwrap(),
            edi_local::Receipt::Stored
        );
    }
    b.receive(lab.raw.path(), &envelope(eligible, eligible, 2))
        .unwrap();
    a.claim(expired, std::time::Duration::from_millis(1))
        .unwrap()
        .unwrap();
    a.claim(live, LEASE).unwrap().unwrap();
    let mut admin = lab.db("edi_bootstrap");
    let output = capacity_worker(&lab, &manifest, "r12_scope", "cell-a", "driver", "1", None)
        .env("EDI_R12_PLAN_SHA256", "0".repeat(64))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not match EDI_R12_PLAN_SHA256"));
    assert!(
        !files
            .path()
            .join("r12_scope.cell-a.commits.ndjson")
            .exists()
    );
    for (run, cell, driver, reason) in [
        (
            "r12_scope",
            "cell-a",
            "other-driver",
            "driver is not declared",
        ),
        ("r12_scope", "cell-a", "tenant_b", "tenant differs"),
        ("r12_scope", "cell-b", "driver", "cell differs"),
        ("r12_scope", "unlisted", "driver", "cell differs"),
        ("other-run", "cell-a", "driver", "evidence run differs"),
    ] {
        let output = capacity_worker(&lab, &manifest, run, cell, driver, "1", None)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(reason));
        for kind in ["receipts", "commits"] {
            assert!(
                !files
                    .path()
                    .join(format!("{run}.{cell}.{kind}.ndjson"))
                    .exists()
            );
        }
    }
    admin
        .batch_execute("ALTER INDEX edi.r12_inbox_ready RENAME TO r12_inbox_hidden")
        .unwrap();
    let check_index = || {
        capacity_worker(&lab, &manifest, "r12_scope", "cell-a", "driver", "1", None)
            .output()
            .unwrap()
    };
    let rejected = |output: std::process::Output| {
        assert!(
            !output.status.success(),
            "unexpected worker success: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("r12_inbox_ready"));
    };
    rejected(check_index());
    for definition in [
        "ON edi.inbox (tenant_id, message_key COLLATE \"C\")",
        "ON edi.inbox (tenant_id, message_key COLLATE \"C\")
            WHERE agreement_id = 'order-v1' AND state = 'pending'",
        "ON edi.inbox (message_key COLLATE \"C\", tenant_id)
            WHERE agreement_id = 'order-v1' AND state IN ('pending', 'leased')",
    ] {
        admin
            .batch_execute(&format!("CREATE INDEX r12_inbox_ready {definition}"))
            .unwrap();
        let output = check_index();
        admin
            .batch_execute("DROP INDEX edi.r12_inbox_ready")
            .unwrap();
        rejected(output);
    }
    admin
        .batch_execute("ALTER INDEX edi.r12_inbox_hidden RENAME TO r12_inbox_ready")
        .unwrap();
    let mut transaction = admin.transaction().unwrap();
    transaction
        .query_one(
            "SELECT 1 FROM edi.inbox WHERE tenant_id=$1 AND message_key=$2 FOR UPDATE",
            &[&Tenant::A.role(), &locked],
        )
        .unwrap();
    let mut worker = capacity_worker(&lab, &manifest, "r12_scope", "cell-a", "driver", "1", None)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while worker.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            let _ = worker.kill();
            worker.wait().unwrap();
            panic!("capacity worker did not return while another row was locked");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let output = worker.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"applied=2\n");
    let commits = fs::read_to_string(files.path().join("r12_scope.cell-a.commits.ndjson")).unwrap();
    let mut recorded = std::collections::BTreeSet::new();
    for (index, line) in commits.lines().enumerate() {
        let commit: Value = serde_json::from_str(line).unwrap();
        assert_eq!(commit["cell"], "cell-a");
        assert!(
            recorded.insert(
                commit["message"]["message_key"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            )
        );
        let timing: edi_local::capacity_trace::WorkerApply =
            serde_json::from_value(commit["worker"].clone()).unwrap();
        let timing = serde_json::to_value(timing).unwrap();
        let started = timing["claim_started_unix_us"].as_u64().unwrap();
        assert!(started <= commit["committed_unix_us"].as_u64().unwrap());
        assert!(timing["phases_us"]["claim_query"].as_u64().unwrap() > 0);
        assert!(timing["phases_us"]["business_sql"].as_u64().unwrap() > 0);
        let local_load_us: u64 = ["open", "read", "verify"]
            .into_iter()
            .map(|field| timing["local_raw_load_us"][field].as_u64().unwrap())
            .sum();
        let raw_load_us = timing["phases_us"]["raw_load"].as_u64().unwrap();
        assert!((local_load_us..=local_load_us + 2).contains(&raw_load_us));
        if index == 0 {
            assert!(timing.get("since_previous").is_none());
        } else {
            let gap = &timing["since_previous"];
            assert!(gap["previous_evidence_us"].as_u64().unwrap() > 0);
            assert_eq!(gap["empty_attempts"].as_u64(), Some(0));
            assert_eq!(gap["empty_claim_us"].as_u64(), Some(0));
            assert_eq!(gap["poll_sleep_us"].as_u64(), Some(0));
        }
    }
    assert_eq!(recorded, [expired.to_owned(), eligible.to_owned()].into());
    transaction.commit().unwrap();
    let state = |db: &mut postgres::Client, tenant: Tenant, key: &str| {
        db.query_one(
            "SELECT state, fence FROM edi.inbox WHERE tenant_id=$1 AND message_key=$2",
            &[&tenant.role(), &key],
        )
        .map(|row| (row.get::<_, String>(0), row.get::<_, i64>(1)))
        .unwrap()
    };
    assert_eq!(state(&mut admin, Tenant::A, expired), ("applied".into(), 2));
    assert_eq!(
        state(&mut admin, Tenant::A, eligible),
        ("applied".into(), 1)
    );
    assert_eq!(state(&mut admin, Tenant::A, live), ("leased".into(), 1));
    for key in [locked].into_iter().chain(outside) {
        assert_eq!(state(&mut admin, Tenant::A, key), ("pending".into(), 0));
    }
    assert_eq!(
        state(&mut admin, Tenant::B, eligible),
        ("pending".into(), 0)
    );
}

#[cfg(feature = "partner-https")]
#[test]
#[ignore = "runs two logical R12 cells against local HTTPS and disposable PostgreSQL 17"]
fn capacity_drivers_reconcile_two_cells_and_record_rejections() {
    use std::{collections::BTreeMap, io::Write as _, os::unix::fs::OpenOptionsExt as _};

    let lab = Lab::new();
    let tls = TlsFixture::new(false);
    let run_id = "r12-test";
    let cells = ["cell-a", "cell-b"];
    let files = tempfile::tempdir_in(&lab.socket).unwrap();
    let raw = lab.raw.path().join("sharded");
    let init = Command::new(env!("CARGO_BIN_EXE_edi-r12-apply"))
        .env_remove("EDI_DEPLOYMENT_PROFILE")
        .env_remove("EDI_TENANCY_MODE")
        .env_remove("EDI_R12_PLAN_SHA256")
        .arg("--init-local-sharded")
        .arg(&raw)
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    for (sharded, expected) in [
        (false, "cannot use raw root in flat mode"),
        (true, "requires R12 evidence settings"),
    ] {
        let output = LoopbackHttps::gateway_for_layout(&lab.socket, &raw, &tls, sharded)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(expected));
    }
    let [mut gateway_a, mut gateway_b] = cells.map(|cell| {
        let mut command = LoopbackHttps::gateway_for_layout(&lab.socket, &raw, &tls, true);
        command
            .env("EDI_R12_RUN_ID", run_id)
            .env("EDI_R12_CELL_ID", cell)
            .env("EDI_R12_EVIDENCE_DIR", files.path());
        LoopbackHttps::start_command(command, "")
    });
    let (cert, token) = tls.order_a_credentials();
    let mut bad_token = token.clone();
    let wrong_nibble = if token.starts_with('a') { "b" } else { "a" };
    bad_token.replace_range(..1, wrong_nibble);

    let driver_config = |driver_id, token: &str, gateway: &LoopbackHttps, max_in_flight| {
        json!({
            "driver_id": driver_id,
            "endpoint": gateway.orders_url(),
            "ca_pem": cert,
            "token": token,
            "max_in_flight": max_in_flight,
        })
    };
    let drive = |manifest: &PinnedRun, label, config: Value| {
        let config_path = files.path().join(format!("{label}.json"));
        let offers = files.path().join(format!("{label}.offers.ndjson"));
        let mut private = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&config_path)
            .unwrap();
        writeln!(private, "{config}").unwrap();
        drop(private);
        let child = Command::new(env!("CARGO_BIN_EXE_edi-r12-load"))
            .env("EDI_R12_PLAN_SHA256", &manifest.sha256)
            .arg(&manifest.path)
            .args([&config_path, &offers])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        (offers, child)
    };
    let start = unix_us(SystemTime::now()).unwrap() + 2_000_000;
    let window = 2;
    let plan = json!({
        "run_id": run_id, "start_unix_us": start, "window_seconds": window, "active_cells": cells,
        "drivers": [
            {"driver_id": "first", "tenant": "a", "cell": cells[0], "rate_per_second": 2},
            {"driver_id": "second", "tenant": "a", "cell": cells[1], "rate_per_second": 1},
        ],
    });
    let manifest = PinnedRun::write(files.path().join("run.json"), &plan);

    let mut duplicate_plan = plan.clone();
    duplicate_plan["drivers"][1]["driver_id"] = json!("first");
    let duplicate_manifest =
        PinnedRun::write(files.path().join("duplicate-run.json"), &duplicate_plan);
    let mut legacy_plan = plan.clone();
    legacy_plan["drivers"][0]
        .as_object_mut()
        .unwrap()
        .remove("cell");
    let legacy_manifest = PinnedRun::write(files.path().join("legacy-run.json"), &legacy_plan);
    let mut unlisted_cell_plan = plan;
    unlisted_cell_plan["drivers"][0]["cell"] = json!("unlisted");
    let unlisted_cell_manifest = PinnedRun::write(
        files.path().join("unlisted-cell-run.json"),
        &unlisted_cell_plan,
    );
    let mismatched_manifest = PinnedRun {
        path: manifest.path.clone(),
        sha256: duplicate_manifest.sha256.clone(),
    };
    let mut override_rate = driver_config("first", &token, &gateway_a, 4);
    override_rate["rate_per_second"] = json!(200);
    for (plan, label, config, reason) in [
        (
            &manifest,
            "override",
            override_rate,
            "invalid JSON configuration",
        ),
        (
            &manifest,
            "unlisted",
            driver_config("unlisted", &token, &gateway_a, 4),
            "driver is not declared",
        ),
        (
            &duplicate_manifest,
            "duplicate",
            driver_config("first", &token, &gateway_a, 4),
            "duplicate planned driver ID",
        ),
        (
            &legacy_manifest,
            "legacy",
            driver_config("first", &token, &gateway_a, 4),
            "missing field `cell`",
        ),
        (
            &unlisted_cell_manifest,
            "unlisted-cell",
            driver_config("first", &token, &gateway_a, 4),
            "planned driver cell is not in active_cells",
        ),
        (
            &mismatched_manifest,
            "mismatch",
            driver_config("first", &token, &gateway_a, 4),
            "does not match EDI_R12_PLAN_SHA256",
        ),
    ] {
        let (offers, child) = drive(plan, label, config);
        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!offers.exists());
    }

    let wrong_root = capacity_worker(
        &lab,
        &manifest,
        run_id,
        cells[0],
        "first",
        "1",
        Some(lab.raw.path()),
    )
    .output()
    .unwrap();
    assert!(!wrong_root.status.success());
    let launch = |cell, driver| {
        capacity_worker(&lab, &manifest, run_id, cell, driver, "5", Some(&raw))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let workers = [
        launch(cells[0], "first"),
        launch(cells[0], "first"),
        launch(cells[1], "second"),
    ];
    let mut offer_files = Vec::new();
    let drivers =
        [("first", 2, &gateway_a), ("second", 1, &gateway_b)].map(|(id, rate, gateway)| {
            (
                id,
                rate,
                drive(&manifest, id, driver_config(id, &token, gateway, 4)),
            )
        });
    for (id, rate, (offers, child)) in drivers {
        let count = window * rate;
        let valid = child.wait_with_output().unwrap();
        assert!(
            valid.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&valid.stderr),
            String::from_utf8_lossy(&valid.stdout)
        );
        let summary: Value = serde_json::from_slice(&valid.stdout).unwrap();
        assert_eq!(summary["status_counts"]["201"], count);
        assert_eq!(summary["attempted"], count);
        assert_eq!(summary["skipped"], 0);
        assert_eq!(
            summary["skipped_by_reason"],
            json!({"time_window": 0, "in_flight_limit": 0})
        );
        assert_eq!(summary["run_id"], run_id);
        assert_eq!(summary["driver_id"], id);
        assert_eq!(summary["start_unix_us"], start);
        assert_eq!(summary["window_seconds"], window);
        assert_eq!(summary["planned_offers"], count);
        let pacing = &summary["pacing"];
        assert!(
            pacing["first_slot_wakeup_late_us"].as_u64().unwrap()
                <= pacing["max_slot_wakeup_late_us"].as_u64().unwrap()
        );
        let prefix = format!("{run_id}-{id}-");
        for line in fs::read_to_string(&offers).unwrap().lines() {
            let row: Value = serde_json::from_str(line).unwrap();
            let key = row["message"]["message_key"].as_str().unwrap();
            let sequence: u64 = key.strip_prefix(&prefix).unwrap().parse().unwrap();
            assert!((1..=count).contains(&sequence));
            let width = 1_000_000 / rate;
            let opens = start + (sequence - 1) * width;
            let offered = row["offered_unix_us"].as_u64().unwrap();
            assert!((opens..opens + width).contains(&offered));
            let timing = &row["http_timing"];
            assert!(timing["completed_unix_us"].as_u64().unwrap() >= offered);
            let elapsed = timing["elapsed_us"].as_u64().unwrap();
            let phases = &timing["receipt_response_us"];
            let evidence = phases["receipt_evidence"].as_u64().unwrap();
            assert!(evidence > 0);
            assert!(
                evidence
                    + phases["blocking_tail"].as_u64().unwrap()
                    + phases["resume_handler"].as_u64().unwrap()
                    <= elapsed
            );
        }
        offer_files.push(offers);
    }
    let mut applied = 0;
    for worker in workers {
        let output = worker.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        applied += String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .strip_prefix("applied=")
            .unwrap()
            .parse::<u64>()
            .unwrap();
    }
    assert_eq!(applied, 6);

    let denied_manifest = PinnedRun::write(
        files.path().join("denied-run.json"),
        &json!({
            "run_id": "r12-rejected",
            "start_unix_us": unix_us(SystemTime::now()).unwrap() + 1_000_000,
            "window_seconds": 1, "active_cells": [cells[0]],
            "drivers": [{"driver_id": "denied", "tenant": "b", "cell": cells[0], "rate_per_second": 200}],
        }),
    );
    let (denied_offers, denied) = drive(
        &denied_manifest,
        "denied",
        driver_config("denied", &bad_token, &gateway_a, 1),
    );
    let denied = denied.wait_with_output().unwrap();
    assert!(!denied.status.success());
    let summary: Value = serde_json::from_slice(&denied.stdout).unwrap_or_else(|error| {
        panic!(
            "expected a rejected-offer summary ({error}); driver exited {}: {}",
            denied.status,
            String::from_utf8_lossy(&denied.stderr)
        )
    });
    let attempted = summary["attempted"].as_u64().unwrap();
    let skipped = summary["skipped"].as_u64().unwrap();
    let in_flight_limit = summary["skipped_by_reason"]["in_flight_limit"]
        .as_u64()
        .unwrap();
    let time_window = summary["skipped_by_reason"]["time_window"]
        .as_u64()
        .unwrap();
    assert!((1..=100).contains(&attempted));
    assert_eq!(summary["tenant_id"], Tenant::B.role());
    assert_eq!(summary["status_counts"]["401"], attempted);
    assert_eq!(attempted + skipped, 200);
    assert!(in_flight_limit > 0);
    assert_eq!(skipped, in_flight_limit + time_window);
    let pacing_misses: u64 = [
        "slot_closed_before_spawn",
        "slot_closed_before_task_start",
        "slot_closed_during_preparation",
        "outside_planned_utc_second",
    ]
    .into_iter()
    .map(|field| summary["pacing"][field].as_u64().unwrap())
    .sum();
    assert_eq!(time_window, pacing_misses);
    let denied_log = fs::read_to_string(denied_offers).unwrap();
    assert_eq!(denied_log.lines().count() as u64, attempted);
    for row in denied_log.lines() {
        let denied_row: Value = serde_json::from_str(row).unwrap();
        assert_eq!(denied_row["http_status"], 401);
        assert!(
            denied_row["http_timing"]
                .get("receipt_response_us")
                .is_none()
        );
        assert_eq!(denied_row["message"]["tenant_id"], Tenant::B.role());
        assert!(
            denied_row["message"]["message_key"]
                .as_str()
                .unwrap()
                .starts_with("r12-rejected-denied-")
        );
    }

    gateway_a.stop_traced();
    gateway_b.stop_traced();
    let sorted = |kind, paths: &[std::path::PathBuf]| {
        let path = files.path().join(format!("sorted.{kind}.ndjson"));
        let result = Command::new("python3")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["-B", "-m", "quality.sort_r12_logs"])
            .arg(&path)
            .args(paths)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        path
    };
    let traces =
        |kind| cells.map(|cell| files.path().join(format!("{run_id}.{cell}.{kind}.ndjson")));
    let result = Command::new(env!("CARGO_BIN_EXE_edi-collect-capacity"))
        .env("EDI_R12_PLAN_SHA256", &manifest.sha256)
        .args([
            manifest.path,
            sorted("offers", &offer_files),
            sorted("receipts", &traces("receipts")),
            sorted("commits", &traces("commits")),
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let observation: CapacityBenchmarkObservation = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(observation.offered_per_second, [3, 3]);
    assert_eq!(observation.payload_bytes[&MAX_ENVELOPE_BYTES], 6);
    assert_eq!(
        observation.completed_by_cell,
        BTreeMap::from([(cells[0].to_owned(), 4), (cells[1].to_owned(), 2)])
    );
}
