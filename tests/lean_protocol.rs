use edi_local::{
    Tenant,
    p4_protocol::{
        AckAxis, BusinessAckState, CellControlPlane, CellRouteEntry, DeliveryAxisState,
        FairTenantScheduler, FunctionalAckState, MultiAxisDeliveryTracker, P4Error,
        PartnerAgreement,
    },
};
use std::{collections::BTreeMap, ffi::OsString, path::Path, process::Command};

struct Trace {
    input: String,
    observations: Vec<String>,
}

fn lean_executable() -> OsString {
    if let Some(lean) = std::env::var_os("LEAN_BIN") {
        return lean;
    }
    if let Some(home) = std::env::var_os("HOME") {
        let lean = Path::new(&home).join(".elan/toolchains/leanprover--lean4---v4.19.0/bin/lean");
        if lean.is_file() {
            return lean.into_os_string();
        }
    }
    "lean".into()
}

fn compare_traces(mode: &str, traces: &[Trace], initial_snapshots: usize) -> usize {
    let cwd = Path::new(env!("CARGO_MANIFEST_DIR")).join("spec/lean");
    let lean = lean_executable();
    let version = Command::new(&lean)
        .current_dir(&cwd)
        .arg("--version")
        .output()
        .expect("start the pinned Lean binary; set LEAN_BIN if needed");
    assert!(
        version.status.success() && version.stdout.starts_with(b"Lean (version 4.19.0,"),
        "Lean 4.19.0 required: {} {}",
        String::from_utf8_lossy(&version.stdout),
        String::from_utf8_lossy(&version.stderr)
    );
    let oracle = Command::new(lean)
        .current_dir(cwd)
        .args(["-DwarningAsError=true", "--run", "LocalProtocol.lean", mode])
        .args(traces.iter().map(|trace| &trace.input))
        .output()
        .expect("execute protocol oracle");
    let stdout = String::from_utf8(oracle.stdout).expect("UTF-8 protocol oracle output");
    assert!(
        oracle.status.success(),
        "{mode} oracle failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&oracle.stderr)
    );
    assert_eq!(stdout.lines().count(), traces.len(), "one row per trace");
    let mut matched = 0;
    for (trace, row) in traces.iter().zip(stdout.lines()) {
        assert_eq!(
            row.split('|').count(),
            trace.observations.len(),
            "wrong {mode} oracle length for {}",
            trace.input
        );
        for (step, (rust, lean)) in trace.observations.iter().zip(row.split('|')).enumerate() {
            assert_eq!(rust, lean, "{mode} observation {step} of {}", trace.input);
        }
        matched += trace.observations.len() - initial_snapshots;
    }
    matched
}

fn outcome<T>(result: Result<T, P4Error>, success: impl FnOnce(T) -> String) -> String {
    match result {
        Ok(value) => success(value),
        Err(error) => format!("error:{error:?}"),
    }
}

fn ok(_: ()) -> String {
    "ok".to_owned()
}

fn number(value: impl std::fmt::Display) -> String {
    format!("ok:{value}")
}

fn bit(value: bool) -> u8 {
    u8::from(value)
}

fn optional_bit(value: Option<bool>) -> &'static str {
    match value {
        None => "-",
        Some(false) => "0",
        Some(true) => "1",
    }
}

#[derive(Clone, Copy)]
enum DeliverySeed {
    New,
    NearLimit,
    Dead,
}

#[derive(Clone, Copy)]
enum DeliveryOp {
    Uncertain,
    Resend(bool),
    Start,
    Mdn(u64, bool),
    Contrl(bool),
    X12Functional(bool),
    Ordrsp(bool),
    X12Business(bool),
}

impl DeliveryOp {
    fn input(self) -> String {
        match self {
            Self::Uncertain => "uncertain".to_owned(),
            Self::Resend(authorized) => format!("resend,{}", bit(authorized)),
            Self::Start => "start".to_owned(),
            Self::Mdn(attempt, accepted) => format!("mdn,{attempt},{}", bit(accepted)),
            Self::Contrl(accepted) => format!("contrl,{}", bit(accepted)),
            Self::X12Functional(accepted) => format!("997,{}", bit(accepted)),
            Self::Ordrsp(accepted) => format!("ordrsp,{}", bit(accepted)),
            Self::X12Business(accepted) => format!("855,{}", bit(accepted)),
        }
    }

    fn execute(self, tracker: &mut MultiAxisDeliveryTracker) -> String {
        let ack = match self {
            Self::Uncertain => {
                tracker.mark_transport_uncertain();
                return ok(());
            }
            Self::Resend(authorized) => return outcome(tracker.request_resend(authorized), ok),
            Self::Start => return outcome(tracker.start_retry(), number),
            Self::Mdn(attempt, accepted) => (AckAxis::TransportMdn(attempt), accepted),
            Self::Contrl(accepted) => (AckAxis::FunctionalContrl, accepted),
            Self::X12Functional(accepted) => (AckAxis::FunctionalX12_997, accepted),
            Self::Ordrsp(accepted) => (AckAxis::BusinessOrdrsp, accepted),
            Self::X12Business(accepted) => (AckAxis::BusinessX12_855, accepted),
        };
        outcome(tracker.record_ack(ack.0, ack.1), ok)
    }
}

fn delivery_snapshot(tracker: &MultiAxisDeliveryTracker) -> String {
    let functional = match tracker.functional_ack {
        FunctionalAckState::Awaiting => None,
        FunctionalAckState::Accepted => Some(true),
        FunctionalAckState::RejectedAck => Some(false),
    };
    let business = match tracker.business_ack {
        BusinessAckState::BusinessPending => None,
        BusinessAckState::BusinessAccepted => Some(true),
        BusinessAckState::BusinessRejected => Some(false),
    };
    format!(
        "{:?},{},{},{},{}",
        tracker.delivery_state,
        tracker.transport_attempt(),
        optional_bit(tracker.transport_mdn_accepted),
        optional_bit(functional),
        optional_bit(business)
    )
}

fn delivery_trace(
    idempotent: bool,
    seed: DeliverySeed,
    commands: impl IntoIterator<Item = DeliveryOp>,
) -> Trace {
    let mut tracker =
        MultiAxisDeliveryTracker::new(Tenant::A, "a", "protocol-message", "delivery", idempotent);
    let seed = match seed {
        DeliverySeed::New => "new",
        DeliverySeed::NearLimit => {
            // Restore an attempted delivery near u64 exhaustion via the persisted representation.
            let mut stored = serde_json::to_value(&tracker).unwrap();
            stored["transport_attempt"] = (u64::MAX - 1).into();
            tracker = serde_json::from_value(stored).unwrap();
            "near-limit"
        }
        DeliverySeed::Dead => {
            tracker.delivery_state = DeliveryAxisState::DeadLetter;
            "dead"
        }
    };
    let mut inputs = vec![format!("{},{seed}", bit(idempotent))];
    let mut observations = vec![delivery_snapshot(&tracker)];
    for command in commands {
        inputs.push(command.input());
        let decision = command.execute(&mut tracker);
        observations.push(format!("{decision}/{}", delivery_snapshot(&tracker)));
    }
    Trace {
        input: inputs.join(";"),
        observations,
    }
}

#[test]
#[ignore = "requires Lean 4.19.0"]
fn lean_p4_delivery_trace_matches_rust() {
    use DeliveryOp::*;
    let prefixes: &[&[DeliveryOp]] = &[
        &[],
        &[Uncertain],
        &[Mdn(1, false)],
        &[Uncertain, Resend(true)],
        &[Mdn(1, false), Resend(false)],
        &[Uncertain, Resend(true), Mdn(1, false)],
        &[Mdn(1, true)],
        &[Contrl(true)],
        &[X12Functional(false)],
        &[Ordrsp(true)],
        &[X12Business(false)],
        &[Mdn(1, false), X12Functional(false)],
        &[Uncertain, Resend(true), Start],
        &[Mdn(1, false), Resend(false), Start, Uncertain],
        &[Contrl(true), X12Business(false), Mdn(1, true)],
        &[Uncertain, Resend(true), Mdn(1, true)],
    ];
    let mut probes = vec![Uncertain, Resend(false), Resend(true), Start];
    for accepted in [false, true] {
        probes.extend([
            Contrl(accepted),
            X12Functional(accepted),
            Ordrsp(accepted),
            X12Business(accepted),
            Mdn(0, accepted),
            Mdn(1, accepted),
            Mdn(2, accepted),
            Mdn(3, accepted),
        ]);
    }
    let mut traces = Vec::new();
    for idempotent in [false, true] {
        for prefix in prefixes {
            for &probe in &probes {
                traces.push(delivery_trace(
                    idempotent,
                    DeliverySeed::New,
                    prefix.iter().copied().chain([probe]),
                ));
            }
        }
        // A fresh MDN can reopen an externally seeded DeadLetter in Rust; do not
        // pin that behavior as the intended terminal-state contract.
        for &probe in probes.iter().filter(|probe| !matches!(probe, Mdn(1, _))) {
            traces.push(delivery_trace(idempotent, DeliverySeed::Dead, [probe]));
        }
        traces.push(delivery_trace(
            idempotent,
            DeliverySeed::NearLimit,
            [
                Mdn(u64::MAX - 1, false),
                Resend(false),
                Start,
                Mdn(u64::MAX - 1, true),
                Mdn(u64::MAX, false),
                Resend(false),
                Start,
                Mdn(u64::MAX, true),
                X12Business(false),
                Resend(true),
            ],
        ));
    }
    let matched = compare_traces("delivery", &traces, 1);
    println!("Lean/Rust: {matched} matched P4 delivery transition vectors.");
}

fn tenant_tag(tenant: Tenant) -> char {
    match tenant {
        Tenant::A => 'a',
        Tenant::B => 'b',
    }
}

fn agreements() -> BTreeMap<String, PartnerAgreement> {
    [
        ("a", Tenant::A.role()),
        ("a-alias", Tenant::A.role()),
        ("b", Tenant::B.role()),
        ("invalid-tenant", "not-a-tenant"),
    ]
    .into_iter()
    .map(|(id, tenant)| {
        (
            id.to_owned(),
            PartnerAgreement {
                agreement_id: id.to_owned(),
                tenant: tenant.to_owned(),
                as2_from: format!("partner-{id}"),
                as2_to: "edi".to_owned(),
                expected_cert_sha256: format!("synthetic-{id}"),
                partner_supports_idempotent_retry: false,
            },
        )
    })
    .collect()
}

fn cell(id: u8) -> String {
    format!("cell-{id}")
}

fn ledger_digest(id: u8) -> String {
    format!("digest-{id}")
}

#[derive(Clone, Copy)]
enum RouteOp {
    Online(bool),
    Resolve(&'static str),
    Worker(Tenant, u8, u64),
    Register(Tenant, u8, u64),
    Begin(Tenant, u8, usize),
    Drain(Tenant),
    Fence(Tenant, bool, bool, u8),
    Verify(Tenant, u8),
    Cutover(Tenant),
}

impl RouteOp {
    fn input(self) -> String {
        match self {
            Self::Online(online) => format!("online,{}", bit(online)),
            Self::Resolve(id) => format!("resolve,{id}"),
            Self::Worker(tenant, cell, epoch) => {
                format!("worker,{},{cell},{epoch}", tenant_tag(tenant))
            }
            Self::Register(tenant, cell, epoch) => {
                format!("register,{},{cell},{epoch}", tenant_tag(tenant))
            }
            Self::Begin(tenant, target, count) => {
                format!("begin,{},{target},{count}", tenant_tag(tenant))
            }
            Self::Drain(tenant) => format!("drain,{}", tenant_tag(tenant)),
            Self::Fence(tenant, db, egress, digest) => format!(
                "fence,{},{},{},{digest}",
                tenant_tag(tenant),
                bit(db),
                bit(egress)
            ),
            Self::Verify(tenant, digest) => format!("verify,{},{digest}", tenant_tag(tenant)),
            Self::Cutover(tenant) => format!("cutover,{}", tenant_tag(tenant)),
        }
    }

    fn execute(self, plane: &mut CellControlPlane) -> String {
        match self {
            Self::Online(online) => {
                plane.set_control_plane_online(online);
                ok(())
            }
            Self::Resolve(id) => outcome(
                plane.resolve_route_for_agreement(id),
                |(tenant, cell, epoch)| format!("ok:{},{cell},{epoch}", tenant.role()),
            ),
            Self::Worker(tenant, id, epoch) => {
                outcome(plane.verify_worker_fence(tenant, &cell(id), epoch), ok)
            }
            Self::Register(tenant, id, epoch) => {
                outcome(plane.register_tenant_cell(tenant, cell(id), epoch), ok)
            }
            Self::Begin(tenant, target, count) => {
                outcome(plane.begin_migration(tenant, cell(target), count), ok)
            }
            Self::Drain(tenant) => outcome(plane.drain_in_flight_to_unknown(tenant), number),
            Self::Fence(tenant, db, egress, digest) => outcome(
                plane.confirm_source_fences(tenant, db, egress, ledger_digest(digest)),
                ok,
            ),
            Self::Verify(tenant, digest) => {
                outcome(plane.verify_delta_copy(tenant, &ledger_digest(digest)), ok)
            }
            Self::Cutover(tenant) => outcome(plane.cutover_epoch(tenant), number),
        }
    }
}

fn route_snapshot(entry: Option<&CellRouteEntry>) -> String {
    entry.map_or_else(
        || "-".to_owned(),
        |r| {
            format!(
                "{},{},{},{},{:?},{},{},{},{},{}",
                r.tenant,
                r.active_cell_id,
                r.target_cell_id.as_deref().unwrap_or("-"),
                r.routing_epoch,
                r.phase,
                r.in_flight_deliveries,
                r.unknown_deliveries_parked,
                bit(r.source_db_write_fenced),
                bit(r.source_egress_fenced),
                r.source_ledger_digest.as_deref().unwrap_or("-"),
            )
        },
    )
}

fn plane_snapshot(plane: &CellControlPlane) -> String {
    format!(
        "{}/{}",
        route_snapshot(plane.route_entry(Tenant::A)),
        route_snapshot(plane.route_entry(Tenant::B))
    )
}

fn routing_trace(commands: impl IntoIterator<Item = RouteOp>) -> Trace {
    let mut plane = CellControlPlane::new(agreements());
    let mut inputs = vec![usize::MAX.to_string()];
    let mut observations = vec![plane_snapshot(&plane)];
    for command in commands {
        inputs.push(command.input());
        let decision = command.execute(&mut plane);
        observations.push(format!("{decision}/{}", plane_snapshot(&plane)));
    }
    Trace {
        input: inputs.join(";"),
        observations,
    }
}

#[test]
#[ignore = "requires Lean 4.19.0"]
fn lean_p4_routing_trace_matches_rust() {
    use RouteOp::*;
    use Tenant::{A, B};
    let production_path = [
        Register(A, 1, 7),
        Begin(A, 2, 2),
        Drain(A),
        Fence(A, true, true, 1),
        Verify(A, 1),
        Cutover(A),
    ];
    let probes = [
        Resolve("a"),
        Resolve("a-alias"),
        Resolve("b"),
        Resolve("not-configured"),
        Resolve("invalid-tenant"),
        Worker(A, 1, 7),
        Worker(A, 1, 8),
        Worker(A, 2, 7),
        Worker(A, 2, 8),
        Worker(A, 2, 9),
        Worker(A, 9, 7),
        Worker(B, 9, 7),
        Worker(B, 1, 7),
        Worker(B, 2, 8),
        Register(A, 9, 0),
        Begin(A, 3, 0),
        Drain(A),
        Fence(A, false, false, 3),
        Fence(A, true, false, 3),
        Fence(A, false, true, 3),
        Fence(A, true, true, 3),
        Verify(A, 1),
        Verify(A, 2),
        Cutover(A),
    ];
    let mut traces = Vec::new();
    for prefix_len in 0..=production_path.len() {
        for online in [false, true] {
            for probe in probes {
                traces.push(routing_trace(
                    [Register(B, 9, 7)]
                        .into_iter()
                        .chain(production_path[..prefix_len].iter().copied())
                        .chain([Online(online), probe]),
                ));
            }
        }
    }
    traces.push(routing_trace([
        Online(false),
        Resolve("a"),
        Register(A, 1, 7),
        Begin(B, 8, 1),
        Cutover(B),
        Drain(B),
        Fence(B, true, true, 0),
        Verify(B, 0),
        Online(true),
        Register(A, 1, 7),
        Register(A, 1, 7),
        Resolve("a"),
        Begin(A, 2, 2),
        Register(A, 1, 7),
        Resolve("a"),
        Worker(A, 1, 7),
        Online(false),
        Drain(A),
        Fence(A, true, false, 1),
        Fence(A, false, true, 2),
        Verify(A, 2),
        Fence(A, true, true, 3),
        Verify(A, 2),
        Verify(A, 3),
        Resolve("a-alias"),
        Cutover(A),
        Online(true),
        Cutover(A),
        Register(A, 1, 7),
        Worker(A, 1, 7),
        Worker(A, 2, 8),
        Begin(A, 3, 1),
        Drain(A),
        Fence(A, true, true, 4),
        Verify(A, 4),
        Cutover(A),
        Online(false),
        Resolve("a"),
        Worker(A, 2, 8),
        Worker(A, 3, 9),
    ]));
    traces.push(routing_trace([
        Register(A, 1, 0),
        Register(B, 9, u64::MAX - 1),
        Begin(B, 8, 0),
        Begin(A, 2, 3),
        Drain(B),
        Fence(B, true, true, 1),
        Drain(A),
        Fence(A, true, true, 2),
        Verify(B, 1),
        Verify(A, 2),
        Cutover(B),
        Online(false),
        Resolve("a"),
        Resolve("b"),
        Worker(B, 8, u64::MAX),
        Worker(B, 9, u64::MAX - 1),
        Online(true),
        Cutover(A),
        Resolve("a"),
        Begin(B, 7, 1),
        Drain(B),
        Fence(B, true, true, 3),
        Verify(B, 3),
        Cutover(B),
        Resolve("b"),
        Worker(B, 8, u64::MAX),
        Online(false),
        Resolve("b"),
        Online(true),
        Cutover(B),
    ]));
    traces.push(routing_trace([
        Register(A, 1, 7),
        Begin(A, 2, usize::MAX),
        Drain(A),
        Fence(A, true, true, 1),
        Verify(A, 1),
        Cutover(A),
        Begin(A, 3, 1),
        Drain(A),
        Drain(A),
        Fence(A, true, true, 2),
        Verify(A, 2),
        Cutover(A),
        Register(A, 1, 7),
        Online(false),
        Resolve("a"),
        Worker(A, 2, 8),
    ]));
    let matched = compare_traces("routing", &traces, 1);
    println!("Lean/Rust: {matched} matched P4 routing transition vectors.");
}

#[derive(Clone, Copy)]
enum ScheduleOp {
    Admit(usize, usize),
    Reset,
}

fn expected_digest(len: usize) -> &'static str {
    match len {
        0 => "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        1 => "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
        2 => "5dde896887f6754c9b15bfe3a441ae4806df2fde94001311e08bf110622e0bbe",
        20479 => "1fae81c586d6e3fffb8b35368e434cde3cf0e1d2c2d30081dd05e2e24152f424",
        20480 => "9f7c43699b2162d78b1bd59765ff87b1f8d50836451d244478cfa4a6dc5d73f9",
        _ => panic!("unexpected admission of payload length {len}"),
    }
}

fn scheduler_trace(quota: usize, commands: impl IntoIterator<Item = ScheduleOp>) -> Trace {
    let mut scheduler = FairTenantScheduler::new(quota);
    let keys = [Tenant::A.role(), Tenant::B.role(), "third-tenant", ""];
    let mut inputs = vec![quota.to_string()];
    let mut observations = Vec::new();
    for command in commands {
        match command {
            ScheduleOp::Admit(tenant, size) => {
                inputs.push(format!("admit,{tenant},{size}"));
                let raw = vec![b'x'; size];
                observations.push(outcome(scheduler.admit(keys[tenant], &raw), |digest| {
                    assert_eq!(digest, expected_digest(size), "incorrect exact wire digest");
                    ok(())
                }));
            }
            ScheduleOp::Reset => {
                inputs.push("reset".to_owned());
                scheduler.reset_window();
                observations.push(ok(()));
            }
        }
    }
    Trace {
        input: inputs.join(";"),
        observations,
    }
}

#[test]
#[ignore = "requires Lean 4.19.0"]
fn lean_p4_scheduler_trace_matches_rust() {
    use ScheduleOp::*;
    let mut traces = Vec::new();
    for quota in [0, 1, 2, 3, usize::MAX] {
        for existing in 0..=4 {
            for primary in 0..=1 {
                for size in [0, 1, 2, 20479, 20480, 20481] {
                    traces.push(scheduler_trace(
                        quota,
                        std::iter::repeat_n(Admit(primary, 1), existing).chain([
                            Admit(primary, size),
                            Admit(primary, 0),
                            Admit(1 - primary, 1),
                            Admit(2, 1),
                            Admit(3, 1),
                            Reset,
                            Admit(primary, 20480),
                            Admit(1 - primary, 1),
                            Admit(2, 1),
                            Admit(3, 1),
                            Reset,
                            Admit(primary, 1),
                        ]),
                    ));
                }
            }
        }
    }
    let matched = compare_traces("scheduler", &traces, 0);
    println!("Lean/Rust: {matched} matched P4 scheduler transition vectors.");
}
