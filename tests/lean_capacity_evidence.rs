#![cfg(unix)]

use edi_local::{Session, Tenant, capacity_trace::driver_key_prefix};
use postgres::{Client, Config, NoTls};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

mod lean_support;

const MODEL: &str = "spec/lean/LocalCapacityEvidence.lean";
const RUN: &str = "r12-proof";
const START: u64 = 8_000_000;
const SECOND: u64 = 1_000_000;

fn project_dir() -> tempfile::TempDir {
    let dir = tempfile::Builder::new()
        .prefix(".r12-evidence-")
        .tempdir_in(".")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn plan() -> Value {
    json!({
        "run_id": RUN, "start_unix_us": START, "window_seconds": 2,
        "active_cells": ["west", "east", "idle"], "drivers": [
            {"driver_id": "alpha", "tenant": "b", "cell": "west", "rate_per_second": 1},
            {"driver_id": "zeta", "tenant": "a", "cell": "east", "rate_per_second": 1},
        ],
    })
}

fn pinned(path: &Path, value: &Value) -> String {
    let bytes = serde_json::to_vec(value).unwrap();
    fs::write(path, &bytes).unwrap();
    format!("{:x}", Sha256::digest(bytes))
}

fn evidence(driver: &str, seq: u64, tenant: &str, cell: &str, offset: u64) -> [Value; 3] {
    let message = json!({
        "run_id": RUN, "tenant_id": format!("edi_tenant_{tenant}"),
        "message_key": format!("{RUN}-{driver}-{seq:07}"),
        "raw_sha256": "0123456789abcdef".repeat(4),
    });
    let offered = START + offset;
    [
        json!({"message": message, "offered_unix_us": offered, "http_status": 201}),
        json!({"message": message, "cell": cell, "accepted_unix_us": offered + 7,
            "durable_unix_us": offered + 999, "payload_bytes": 20_480,
            "ingress_elapsed_ns": 1_000_001}),
        json!({"message": message, "cell": cell, "committed_unix_us": offered + 2000}),
    ]
}

fn logs(rows: &[[Value; 3]]) -> [Vec<Value>; 3] {
    std::array::from_fn(|i| rows.iter().map(|row| row[i].clone()).collect())
}

struct Collector {
    dir: tempfile::TempDir,
    run: Value,
    pin: String,
}

impl Collector {
    fn new(run: Value) -> Self {
        let dir = project_dir();
        let pin = pinned(&dir.path().join("run.json"), &run);
        Self { dir, run, pin }
    }

    fn invoke(&self, logs: &[Vec<u8>; 3], mode: Option<&str>) -> Output {
        let paths = ["offers", "receipts", "commits"].map(|name| self.dir.path().join(name));
        for (path, log) in paths.iter().zip(logs) {
            fs::write(path, log).unwrap();
        }
        Command::new(env!("CARGO_BIN_EXE_edi-collect-capacity"))
            .env("EDI_R12_PLAN_SHA256", &self.pin)
            .args(mode)
            .arg(self.dir.path().join("run.json"))
            .args(paths)
            .output()
            .unwrap()
    }

    fn query(&self, label: &str, [offers, receipts, commits]: [Vec<Value>; 3]) -> (String, String) {
        self.report(label, [offers, receipts, commits], false)
    }

    fn report(
        &self,
        label: &str,
        [offers, receipts, commits]: [Vec<Value>; 3],
        queue: bool,
    ) -> (String, String) {
        let ndjson = [&offers, &receipts, &commits].map(|rows| {
            let mut buffer = Vec::new();
            for row in rows {
                writeln!(&mut buffer, "{row}").unwrap();
            }
            buffer
        });
        let query = json!({"kind": if queue { "queue" } else { "collector" }, "label": label, "run": self.run,
            "offers": offers, "receipts": receipts, "commits": commits});
        let output = self.invoke(&ndjson, queue.then_some("--queue-samples"));
        let actual = if output.status.success() {
            let report = &serde_json::from_slice(&output.stdout).unwrap();
            if queue {
                queue_report(report)
            } else {
                observation(report)
            }
        } else {
            rejection(
                &output,
                &[
                    ("needs exactly one receipt and one commit", "lockstep"),
                    ("invalid message identity or raw SHA-256", "identity"),
                    ("repeated or unsorted tenant/message key", "order"),
                    ("must match on run, key and raw SHA-256", "correlation"),
                    ("outside the declared UTC window", "window"),
                    ("did not receive HTTP 201", "status"),
                    ("timestamps must follow", "time"),
                    ("no raw payload bytes", "payload"),
                    ("does not identify a planned driver", "key"),
                    ("names an undeclared driver", "driver"),
                    ("tenant differs from the planned driver tenant", "tenant"),
                    ("receipt cell differs", "receipt-cell"),
                    ("commit cell differs", "commit-cell"),
                    ("unexpected or missing planned driver sequence", "sequence"),
                    ("outside its planned driver's second", "second"),
                    ("missing the monotonic ingress_elapsed_ns", "ingress"),
                    ("planned offers", "incomplete"),
                ],
            )
        };
        (query.to_string(), actual)
    }
}

fn rejection(output: &Output, errors: &[(&str, &str)]) -> String {
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let (_, reason) = errors
        .iter()
        .find(|(diagnostic, _)| stderr.contains(diagnostic))
        .unwrap_or_else(|| panic!("unclassified rejection: {stderr}"));
    format!("reject:{reason}")
}

fn observation(value: &Value) -> String {
    let rates = value["offered_per_second"]
        .as_array()
        .unwrap()
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let pairs = |field: &str, numeric: bool| {
        let mut entries: Vec<_> = value[field].as_object().unwrap().iter().collect();
        if numeric {
            entries.sort_unstable_by_key(|(key, _)| key.parse::<u64>().unwrap());
        } else {
            entries.sort_unstable_by_key(|(key, _)| *key);
        }
        entries
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    [
        rates,
        pairs("payload_bytes", true),
        pairs("ingress_ms", true),
        pairs("processing_ms", true),
        pairs("completed_by_cell", false),
    ]
    .join("/")
}

fn queue_report(value: &Value) -> String {
    let mut items = vec![
        value["run_id"].as_str().unwrap().to_owned(),
        value["last_commit_unix_us"].to_string(),
    ];
    items.extend(value["samples"].as_array().unwrap().iter().map(|sample| {
        let age = sample["oldest_age_us"]
            .as_u64()
            .map_or_else(|| "-".to_owned(), |age| age.to_string());
        format!(
            "{0}={1},{age}",
            sample["sampled_unix_us"], sample["uncommitted"]
        )
    }));
    items.join("/")
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_capacity_collector_reconciliation_matches_rust() {
    let collector = Collector::new(plan());
    let rows = [
        evidence("zeta", 1, "a", "east", 0),
        evidence("zeta", 2, "a", "east", SECOND),
        evidence("alpha", 1, "b", "west", SECOND - 1),
        evidence("alpha", 2, "b", "west", 2 * SECOND - 1),
    ];
    let mut cases = vec![
        collector.query("valid at both second boundaries", logs(&rows)),
        collector.query("no progress", logs(&[])),
        collector.query("missing driver", logs(&rows[..2])),
        collector.query("coherent prefix only", logs(&rows[..3])),
        collector.query(
            "regressing tenant order",
            logs(&[
                rows[2].clone(),
                rows[3].clone(),
                rows[0].clone(),
                rows[1].clone(),
            ]),
        ),
        collector.query(
            "duplicate identity",
            logs(&[
                rows[0].clone(),
                rows[0].clone(),
                rows[2].clone(),
                rows[3].clone(),
            ]),
        ),
    ];
    for i in 0..3 {
        let mut shorter = logs(&rows);
        shorter[i].pop();
        cases.push(collector.query("missing stream tail", shorter));
        let mut surplus = logs(&rows);
        surplus[i].push(rows[3][i].clone());
        cases.push(collector.query("surplus stream tail", surplus));
    }

    for log in [1, 2] {
        for (field, wrong) in [
            ("run_id", json!("other-run")),
            ("tenant_id", json!("edi_tenant_b")),
            ("message_key", json!(format!("{RUN}-zeta-0000002"))),
            ("raw_sha256", json!("b".repeat(64))),
        ] {
            let mut mismatch = logs(&rows);
            mismatch[log][0]["message"][field] = wrong;
            cases.push(collector.query("independent receipt/commit identity drift", mismatch));
        }
    }

    for (field, values) in [
        ("run_id", vec![json!("other"), json!("")]),
        (
            "tenant_id",
            vec![
                json!(""),
                json!("tenant:a"),
                json!("β"),
                json!("a".repeat(65)),
                json!("edi_tenant_b"),
            ],
        ),
        (
            "raw_sha256",
            vec![
                json!("a".repeat(63)),
                json!("a".repeat(65)),
                json!("A".repeat(64)),
                json!("g".repeat(64)),
                json!("é".repeat(32)),
                json!("0".repeat(64)),
            ],
        ),
        (
            "message_key",
            vec![
                json!(""),
                json!("z".repeat(65)),
                json!("é"),
                json!("no-prefix"),
                json!(format!("{RUN}-zeta")),
                json!(format!("{RUN}--0000001")),
                json!(format!("{RUN}-unknown-0000001")),
                json!(format!("{RUN}-zeta-")),
                json!(format!("{RUN}-zeta-000000")),
                json!(format!("{RUN}-zeta-00000001")),
                json!(format!("{RUN}-zeta-000000x")),
                json!(format!("{RUN}-zeta-+000001")),
                json!(format!("{RUN}-zeta-0000000")),
                json!(format!("{RUN}-zeta-0000002")),
            ],
        ),
    ] {
        for value in values {
            let mut altered = rows.clone();
            for row in &mut altered[0] {
                row["message"][field] = value.clone();
            }
            cases.push(collector.query(field, logs(&altered)));
        }
    }

    for (log, field, values) in [
        (
            0,
            "offered_unix_us",
            vec![json!(START - 1), json!(START + 2 * SECOND)],
        ),
        (
            0,
            "http_status",
            vec![
                Value::Null,
                json!(200),
                json!(202),
                json!(503),
                json!(65535),
            ],
        ),
        (
            1,
            "accepted_unix_us",
            vec![json!(START - 1), json!(START + 1000), json!(START)],
        ),
        (
            1,
            "durable_unix_us",
            vec![json!(START + 6), json!(START + 2001), json!(START + 7)],
        ),
        (
            1,
            "ingress_elapsed_ns",
            vec![Value::Null, json!(0), json!(1_000_000), json!(u64::MAX)],
        ),
        (
            1,
            "payload_bytes",
            vec![json!(0), json!(1), json!(u64::MAX)],
        ),
        (1, "cell", vec![json!("west"), json!("unlisted"), json!("")]),
        (2, "cell", vec![json!("west"), json!("unlisted"), json!("")]),
        (
            2,
            "committed_unix_us",
            vec![json!(START + 998), json!(START + 999), json!(u64::MAX)],
        ),
    ] {
        for value in values {
            let mut altered = logs(&rows);
            altered[log][0][field] = value;
            cases.push(collector.query(field, altered));
        }
    }
    let mut wrong_second = rows.clone();
    wrong_second[0] = evidence("zeta", 1, "a", "east", SECOND);
    cases.push(collector.query(
        "correct sequence in wrong scheduled second",
        logs(&wrong_second),
    ));
    let mut extra = rows.to_vec();
    extra.insert(2, evidence("zeta", 3, "a", "east", SECOND));
    cases.push(collector.query("driver exceeded planned count", logs(&extra)));
    let mut backwards = rows.clone();
    backwards[1] = evidence("zeta", 0, "a", "east", SECOND);
    cases.push(collector.query("regressing distinct message key", logs(&backwards)));

    let mut shared_tenant = plan();
    shared_tenant["drivers"][0]["tenant"] = json!("a");
    shared_tenant["drivers"][0]["rate_per_second"] = json!(2);
    let collector = Collector::new(shared_tenant);
    for seq2_offset in [0, SECOND - 1, SECOND] {
        cases.push(collector.query(
            "independent driver progress at rate two",
            logs(&[
                evidence("alpha", 1, "a", "west", 0),
                evidence("alpha", 2, "a", "west", seq2_offset),
                evidence("alpha", 3, "a", "west", SECOND),
                evidence("alpha", 4, "a", "west", 2 * SECOND - 1),
                rows[0].clone(),
                rows[1].clone(),
            ]),
        ));
    }
    lean_support::compare(MODEL, cases, "capacity collector reconciliation");
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_capacity_collector_queue_matches_rust() {
    let collector = Collector::new(plan());
    let mut cases = Vec::new();
    for durable in [SECOND - 1, SECOND, SECOND + 1] {
        for committed in [
            durable,
            2 * SECOND - 1,
            2 * SECOND,
            2 * SECOND + 1,
            5 * SECOND,
        ] {
            let mut early = evidence("zeta", 1, "a", "east", 0);
            early[1]["durable_unix_us"] = json!(START + durable);
            early[2]["committed_unix_us"] = json!(START + committed);
            let mut overlapping = evidence("alpha", 1, "b", "west", 0);
            overlapping[1]["durable_unix_us"] = json!(START + SECOND - 5);
            overlapping[2]["committed_unix_us"] = json!(START + 2 * SECOND);
            let rows = [
                early,
                evidence("zeta", 2, "a", "east", SECOND),
                overlapping,
                evidence("alpha", 2, "b", "west", 2 * SECOND - 1),
            ];
            cases.push(collector.report("backlog boundaries", logs(&rows), true));
        }
    }
    let [offers, receipts, _] = logs(&[evidence("zeta", 1, "a", "east", 0)]);
    cases.push(collector.report(
        "queue mode also requires exact correlation",
        [offers, receipts, vec![]],
        true,
    ));
    lean_support::compare(MODEL, cases, "capacity collector queue evidence");
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_capacity_collector_framing_matches_rust() {
    let mut run = plan();
    run["window_seconds"] = json!(1);
    run["drivers"].as_array_mut().unwrap().remove(0);
    let collector = Collector::new(run);
    let base = evidence("zeta", 1, "a", "east", 0).map(|row| row.to_string().into_bytes());
    let mut cases = Vec::new();
    for index in 0..3 {
        let mut lines = vec![
            (Vec::new(), "empty stream"),
            (b"\n".to_vec(), "empty line"),
            (b"\t[]\r\n".to_vec(), "positional JSON"),
            (vec![0xEF, 0xBB, 0xBF, b'{', b'}'], "BOM"),
            (vec![0xFF, b'{', b'}'], "invalid UTF-8"),
            (base[index].clone(), "final line without newline"),
        ];
        for size in [4095, 4096, 4097, 8192] {
            let mut line = base[index].clone();
            line.resize(size - 2, b' ');
            line.extend_from_slice(b"\r\n");
            lines.push((line, "CRLF counts toward the byte limit"));
        }
        let mut clipped = base[index].clone();
        clipped.resize(4096, b' ');
        clipped.extend_from_slice("é\n".as_bytes());
        lines.push((clipped, "bounded read cuts a UTF-8 codepoint"));
        for (line, label) in lines {
            let consumed = &line[..line.len().min(4097)];
            let text = std::str::from_utf8(consumed);
            let query = json!({
                "kind": "frame", "label": label, "log": index, "bytes": consumed.len(),
                "utf8": text.is_ok(), "object": text.is_ok_and(|s| s.trim_ascii_start().starts_with('{')),
            });
            let mut streams = base.clone();
            streams[index] = line;
            let output = collector.invoke(&streams, None);
            let actual = if output.status.success() {
                "ok".to_owned()
            } else {
                rejection(
                    &output,
                    &[
                        ("cannot read a UTF-8 line", "utf8"),
                        ("expected a JSON object of at most 4,096 bytes", "frame"),
                        ("needs exactly one receipt and one commit", "lockstep"),
                    ],
                )
            };
            cases.push((query.to_string(), actual));
        }
    }
    lean_support::compare(MODEL, cases, "capacity collector row framing");
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_capacity_worker_inputs_match_rust() {
    let root = project_dir();
    let run = plan();
    let path = root.path().join("run.json");
    let pin = pinned(&path, &run);
    let mut cases = Vec::new();
    let mut invoke = |run_id: Option<&str>,
                      cell: Option<&str>,
                      dir: Option<&str>,
                      tenant: &str,
                      driver: &str,
                      seconds: &str,
                      candidate: Option<&str>| {
        let fixture = project_dir();
        let private = fixture.path().canonicalize().unwrap();
        let evidence = private.join("logs");
        fs::create_dir(&evidence).unwrap();
        fs::set_permissions(&evidence, fs::Permissions::from_mode(0o700)).unwrap();
        let evidence_dir = match dir {
            None => None,
            Some("private") => Some(evidence.clone()),
            Some("relative") => Some(Path::new(".").to_owned()),
            Some("missing") => Some(private.join("missing")),
            Some("file") => {
                let file = private.join("file");
                fs::write(&file, b"").unwrap();
                Some(file)
            }
            Some("shared") => {
                fs::set_permissions(&evidence, fs::Permissions::from_mode(0o750)).unwrap();
                Some(evidence.clone())
            }
            Some("symlink") => {
                let link = private.join("link");
                symlink(&evidence, &link).unwrap();
                Some(link)
            }
            Some(other) => panic!("unknown fixture {other}"),
        };
        let mut command = Command::new(env!("CARGO_BIN_EXE_edi-r12-apply"));
        // A fresh nonexistent local socket stops the accepted inputs before any database work.
        command
            .env("EDI_DEPLOYMENT_PROFILE", "development-test")
            .env("EDI_TENANCY_MODE", "shared_rls")
            .args(["--local", tenant])
            .arg(fixture.path().join("no-db"))
            .arg(&private)
            .arg(&path)
            .args([driver, seconds]);
        for (key, value) in [
            ("EDI_R12_RUN_ID", run_id),
            ("EDI_R12_CELL_ID", cell),
            ("EDI_R12_PLAN_SHA256", candidate),
        ] {
            command.env_remove(key);
            if let Some(value) = value {
                command.env(key, value);
            }
        }
        command.env_remove("EDI_R12_EVIDENCE_DIR");
        if let Some(value) = evidence_dir {
            command.env("EDI_R12_EVIDENCE_DIR", value);
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        let logs: Vec<_> = fs::read_dir(&evidence)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        let actual = if logs.is_empty() {
            rejection(
                &output,
                &[
                    ("tenant must be a or b", "tenant-arg"),
                    ("duration must be 1 to 3,900 seconds", "duration"),
                    ("invalid digit found in string", "duration"),
                    ("cannot parse integer from empty string", "duration"),
                    ("number too large to fit in target type", "duration"),
                    ("does not match EDI_R12_PLAN_SHA256", "digest"),
                    ("EDI_R12_PLAN_SHA256 is required", "pin"),
                    ("R12 evidence settings are required", "settings"),
                    ("worker evidence run differs", "run"),
                    ("worker driver is not declared", "driver"),
                    ("worker tenant differs", "tenant"),
                    ("worker cell differs", "cell"),
                    ("invalid R12 evidence configuration", "config"),
                    ("No such file or directory", "missing"),
                ],
            )
        } else {
            let base = format!("{}.{}", run_id.unwrap(), cell.unwrap());
            assert_eq!(logs.len(), 2);
            assert!(logs.contains(&format!("{base}.receipts.ndjson")));
            assert!(logs.contains(&format!("{base}.commits.ndjson")));
            assert!(output.stdout.is_empty());
            "ok".to_owned()
        };
        let request = json!({"run_id": run_id, "cell": cell, "directory": dir,
            "pin": candidate, "actual_hash": pin, "tenant": tenant, "driver": driver,
            "seconds": seconds});
        cases.push((
            json!({"kind": "worker", "run": run, "request": request}).to_string(),
            actual,
        ));
    };
    for run_id in [Some(RUN), Some("other-run"), None] {
        for cell in [Some("east"), Some("west"), None] {
            for dir in [Some("private"), None] {
                for tenant in ["a", "b"] {
                    invoke(run_id, cell, dir, tenant, "zeta", "1", Some(&pin));
                }
            }
        }
    }
    for args in [
        ("west", "b", "alpha", "1", "private"),
        ("east", "a", "unknown", "1", "private"),
        ("east", "a", "", "1", "private"),
        ("east", "edi_tenant_a", "zeta", "1", "private"),
        ("east", "A", "zeta", "1", "private"),
        ("east", "", "zeta", "1", "private"),
        ("east", "a", "zeta", "1", "relative"),
        ("east", "a", "zeta", "1", "missing"),
        ("east", "a", "zeta", "1", "file"),
        ("east", "a", "zeta", "1", "shared"),
        ("east", "a", "zeta", "1", "symlink"),
    ] {
        let (cell, tenant, driver, seconds, dir) = args;
        invoke(
            Some(RUN),
            Some(cell),
            Some(dir),
            tenant,
            driver,
            seconds,
            Some(&pin),
        );
    }
    for seconds in [
        "0",
        "1",
        "3900",
        "3901",
        "18446744073709551615",
        "18446744073709551616",
        "+00001",
        "003900",
        " 1",
        "1 ",
        "١",
        "0x1",
        "1_0",
        "",
        "+",
        "-1",
    ] {
        invoke(
            Some(RUN),
            Some("east"),
            Some("private"),
            "a",
            "zeta",
            seconds,
            Some(&pin),
        );
    }
    for candidate in [
        None,
        Some(""),
        Some(&"a".repeat(63)),
        Some(&"a".repeat(65)),
        Some(&pin.to_uppercase()),
        Some(&"0".repeat(64)),
        Some(&pin),
    ] {
        invoke(
            Some(RUN),
            Some("east"),
            Some("private"),
            "a",
            "zeta",
            "1",
            candidate,
        );
    }
    lean_support::compare(MODEL, cases, "capacity worker input preflight");
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_capacity_driver_prefix_matches_rust() {
    let mut cases = Vec::new();
    for run_id in [
        RUN,
        "r",
        "",
        " R",
        "点",
        &"r".repeat(54),
        &"r".repeat(55),
        &"r".repeat(64),
    ] {
        for driver in [
            "a",
            "A_0",
            "load-a",
            "",
            "_",
            "界",
            " ",
            &"d".repeat(45),
            &"d".repeat(46),
        ] {
            let query = json!({"kind": "prefix", "run_id": run_id, "driver": driver});
            cases.push((
                query.to_string(),
                driver_key_prefix(run_id, driver).unwrap_or_else(|| "reject:prefix".into()),
            ));
        }
    }
    lean_support::compare(MODEL, cases, "capacity driver key prefix");
}

struct LocalPg {
    root: tempfile::TempDir,
    data: PathBuf,
}

fn pg(program: &str) -> Command {
    if let Some(bin) = std::env::var_os("PG_BIN") {
        Command::new(PathBuf::from(bin).join(program))
    } else {
        Command::new(program)
    }
}

fn checked(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

impl LocalPg {
    fn new() -> Self {
        let version = checked(pg("postgres").arg("--version"));
        assert!(String::from_utf8_lossy(&version.stdout).contains("(PostgreSQL) 17."));
        let root = project_dir();
        let data = Path::new(root.path().file_name().unwrap()).join("db");
        let lab = Self { root, data };
        checked(pg("initdb").arg("-D").arg(&lab.data).args([
            "--username=edi_bootstrap",
            "--auth-local=trust",
            "--auth-host=reject",
            "--locale=C",
            "--encoding=UTF8",
            "--no-sync",
        ]));
        // Relative Unix socket paths also work when a checkout exceeds sockaddr_un limits.
        checked(
            lab.control()
                .arg("-l")
                .arg(lab.root.path().join("postgres.log"))
                .args(["-o", "-c listen_addresses='' -c unix_socket_directories=. -c unix_socket_permissions=0700", "start"]),
        );
        lab.connect("postgres")
            .batch_execute("CREATE DATABASE edi_local")
            .unwrap();
        let mut db = lab.connect("edi_local");
        db.batch_execute(
            &include_str!("../db/migrations/0001_local_edi.sql").replace(
                "\\ir _0001_edi_schema.sql",
                include_str!("../db/migrations/_0001_edi_schema.sql"),
            ),
        )
        .unwrap();
        db.batch_execute("SET search_path = pg_catalog").unwrap();
        db.batch_execute(
            &include_str!("../db/migrations/0002_r12_ready_inbox.sql")
                .replace("\\set ON_ERROR_STOP on", "")
                .replace("SET search_path = pg_catalog;", ""),
        )
        .unwrap();
        lab
    }

    fn control(&self) -> Command {
        let mut cmd = pg("pg_ctl");
        cmd.arg("-D").arg(&self.data).args(["-w", "-t", "10"]);
        cmd
    }

    fn connect(&self, db: &str) -> Client {
        Config::new()
            .host_path(&self.data)
            .user("edi_bootstrap")
            .dbname(db)
            .connect(NoTls)
            .unwrap()
    }
}

impl Drop for LocalPg {
    fn drop(&mut self) {
        if self.data.join("postmaster.pid").exists() {
            checked(self.control().args(["-m", "fast", "stop"]));
        }
    }
}

#[test]
#[ignore = "requires pinned Lean and disposable PostgreSQL 17 on a project-local Unix socket"]
fn lean_capacity_worker_claim_scope_matches_postgres() {
    let pg = LocalPg::new();
    let mut tenant_a = Session::connect(&pg.data, Tenant::A).unwrap();
    let mut tenant_b = Session::connect(&pg.data, Tenant::B).unwrap();
    let mut admin = pg.connect("edi_local");
    let root = pg.root.path().canonicalize().unwrap();
    let raw = root.join("raw");
    fs::create_dir(&raw).unwrap();
    let mut cases = Vec::new();
    for (run_id, window, rate) in [("short-run", 1u64, 10u64), ("long-run", 3600, 2000)] {
        let mut run = plan();
        run["run_id"] = json!(run_id);
        run["window_seconds"] = json!(window);
        run["drivers"][1]["rate_per_second"] = json!(rate);
        let manifest = root.join("run.json");
        let pin = pinned(&manifest, &run);
        let key = |sequence: u64| format!("{run_id}-zeta-{sequence:07}");
        let upper = window * rate;
        let submitted = [
            (Tenant::A, key(0), "pending", false),
            (Tenant::A, key(1), "pending", false),
            (Tenant::A, key(2), "expired", false),
            (Tenant::A, key(3), "leased", false),
            (Tenant::A, key(4), "pending", true),
            (Tenant::A, key(upper), "pending", false),
            (Tenant::A, key(upper + 1), "pending", false),
            (Tenant::B, key(1), "pending", false),
            (
                Tenant::B,
                format!("{run_id}-alpha-0000001"),
                "pending",
                false,
            ),
            (
                Tenant::A,
                format!("{run_id}-alpha-0000001"),
                "pending",
                false,
            ),
            (
                Tenant::A,
                format!("{run_id}-zeta-000000A"),
                "pending",
                false,
            ),
            (
                Tenant::A,
                format!("{run_id}-zeta-00000010"),
                "pending",
                false,
            ),
            (Tenant::A, format!("{run_id}-zeta-000001"), "pending", false),
            (
                Tenant::A,
                format!("{run_id}-zeta-0000002-trailing"),
                "pending",
                false,
            ),
            (
                Tenant::A,
                format!("{run_id}X-zeta-0000001"),
                "pending",
                false,
            ),
            (
                Tenant::A,
                format!("{run_id}-zeta-neighbor-0000001"),
                "pending",
                false,
            ),
        ];
        let mut candidates = Vec::new();
        for (tenant, key, state, locked) in submitted {
            let bytes = serde_json::to_vec(&json!({
                "message_key": key, "order_id": key, "quantity": 2,
                "unit_price_minor": 125, "currency": "USD",
            }))
            .unwrap();
            let session = if tenant == Tenant::A {
                &mut tenant_a
            } else {
                &mut tenant_b
            };
            assert_eq!(
                session.receive(&raw, &bytes).unwrap(),
                edi_local::Receipt::Stored
            );
            if state != "pending" {
                assert!(
                    session
                        .claim(&key, Duration::from_secs(60))
                        .unwrap()
                        .is_some()
                );
                if state == "expired" {
                    assert_eq!(
                        admin.execute(
                            "UPDATE edi.inbox SET lease_until = clock_timestamp() - interval '1 second' WHERE tenant_id = $1 AND message_key = $2",
                            &[&tenant.role(), &key],
                        ).unwrap(),
                        1,
                    );
                }
            }
            candidates.push(json!({
                "tenant": if tenant == Tenant::A { "a" } else { "b" },
                "key": key, "state": state, "locked": locked,
                "raw_sha256": format!("{:x}", Sha256::digest(bytes)),
            }));
        }
        let mut locker = admin.transaction().unwrap();
        locker.query_one(
            "SELECT message_key FROM edi.inbox WHERE tenant_id = $1 AND message_key = $2 FOR UPDATE",
            &[&Tenant::A.role(), &key(4)],
        ).unwrap();
        for (tenant, driver, cell) in [("a", "zeta", "east"), ("b", "alpha", "west")] {
            let output = checked(
                Command::new(env!("CARGO_BIN_EXE_edi-r12-apply"))
                    .env("EDI_DEPLOYMENT_PROFILE", "development-test")
                    .env("EDI_TENANCY_MODE", "shared_rls")
                    .env("EDI_R12_RUN_ID", run_id)
                    .env("EDI_R12_CELL_ID", cell)
                    .env("EDI_R12_EVIDENCE_DIR", &root)
                    .env("EDI_R12_PLAN_SHA256", &pin)
                    .args(["--local", tenant])
                    .arg(&pg.data)
                    .arg(&raw)
                    .arg(&manifest)
                    .args([driver, "2"]),
            );
            let commits =
                fs::read_to_string(root.join(format!("{run_id}.{cell}.commits.ndjson"))).unwrap();
            let items: Vec<_> = commits
                .lines()
                .map(|line| {
                    let commit: Value = serde_json::from_str(line).unwrap();
                    let message = &commit["message"];
                    ["run_id", "cell", "tenant_id", "message_key", "raw_sha256"]
                        .map(|field| {
                            (if field == "cell" {
                                &commit[field]
                            } else {
                                &message[field]
                            })
                            .as_str()
                            .unwrap()
                            .to_owned()
                        })
                        .join(",")
                })
                .collect();
            assert_eq!(
                output.stdout,
                format!("applied={}\n", items.len()).as_bytes()
            );
            cases.push((
                json!({
                    "kind": "claims", "run": run, "run_id": run_id, "tenant": tenant,
                    "cell": cell, "driver": driver, "candidates": candidates,
                })
                .to_string(),
                items.join("/"),
            ));
        }
        locker.commit().unwrap();
    }
    let cohort_count = cases.len();
    lean_support::compare(MODEL, cases, "capacity PostgreSQL worker claim scope");
    println!("Lean/PostgreSQL: {cohort_count} matched capacity worker claim cohorts.");
}
