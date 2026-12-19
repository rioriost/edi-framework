use edi_local::p6_readiness::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

const TOPOLOGIES: [DeploymentTopologyScope; 3] = [
    DeploymentTopologyScope::SingleRegionPrimary,
    DeploymentTopologyScope::SingleRegionJapanEast,
    DeploymentTopologyScope::RegionalDrRequired,
];
const R10: ReviewRequirementId = ReviewRequirementId::R10RegionalDisasterRecovery;
const R18: ReviewRequirementId = ReviewRequirementId::R18GraphTenancyScalingAndIsolation;

fn run_lean(mode: &str, inputs: impl IntoIterator<Item = Value>) -> Vec<Value> {
    let lean = std::env::var_os("LEAN_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").expect("HOME or LEAN_BIN must be set"))
                .join(".elan/toolchains/leanprover--lean4---v4.19.0/bin/lean")
        });
    let version = Command::new(&lean).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert!(
        String::from_utf8(version.stdout)
            .unwrap()
            .starts_with("Lean (version 4.19.0,")
    );
    let mut child = Command::new(&lean)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-DwarningAsError=true",
            "--run",
            "--",
            "spec/lean/LocalRelease.lean",
            mode,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the pinned Lean release oracle");
    let input: String = inputs
        .into_iter()
        .map(|value| format!("{value}\n"))
        .collect();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "Lean {mode} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
            .chars()
            .take(2000)
            .collect::<String>(),
    );
    writer.join().unwrap().unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn digest(c: char) -> String {
    c.to_string().repeat(64)
}

fn bundle(c: char) -> SignedArtifactBundle {
    SignedArtifactBundle {
        image_digest: format!("sha256:{}", digest(c)),
        sbom_spdx_sha256: digest('b'),
        slsa_provenance_sha256: digest('c'),
    }
}

fn cells(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|id| (*id).into()).collect()
}

fn plan(topology_scope: DeploymentTopologyScope, p5_graph_ai_enabled: bool) -> RolloutPlan {
    RolloutPlan {
        target_sha256: digest('a'),
        topology_scope,
        p5_graph_ai_enabled,
        cells: cells(&["c", "b", "a"]),
        canary_cell: "a".into(),
        candidate_bundle: bundle('d'),
        rollback_bundle: bundle('e'),
        thresholds: GuardrailThresholds::default(),
    }
}

fn measurement() -> RegionalDrMeasurement {
    RegionalDrMeasurement {
        primary_region: "east".into(),
        recovery_region: "west".into(),
        recovery_region_ga_confirmed: true,
        rpo_seconds: 900.0,
        rto_seconds: 14_400.0,
        four_system_reconciled: true,
        source_egress_fenced: true,
    }
}

fn evidence() -> Vec<RequirementEvidence> {
    ReviewRequirementId::ALL
        .iter()
        .enumerate()
        .map(|(index, id)| RequirementEvidence {
            requirement: *id,
            status: VerificationStatus::Verified,
            artifact_uri: format!("local://evidence/{}", id.code()),
            artifact_sha256: digest('f'),
            verified_at_epoch_ms: 100 + index as u64,
            regional_dr: (*id == R10).then(measurement),
        })
        .collect()
}

fn evidence_record(
    evidence: &mut [RequirementEvidence],
    id: ReviewRequirementId,
) -> &mut RequirementEvidence {
    evidence
        .iter_mut()
        .find(|entry| entry.requirement == id)
        .unwrap()
}

fn matrix(evidence: &[RequirementEvidence]) -> TraceabilityMatrix {
    let mut matrix = TraceabilityMatrix::new();
    for entry in evidence {
        matrix.record_evidence(entry.clone());
    }
    matrix
}

fn approvals_for(manifest: &str, approved_at_epoch_ms: u64) -> Vec<StakeholderApproval> {
    [
        StakeholderRole::Business,
        StakeholderRole::Security,
        StakeholderRole::Sre,
    ]
    .into_iter()
    .map(|role| StakeholderApproval {
        role,
        approver_principal_id: format!("synthetic-{role:?}"),
        manifest_sha256: manifest.into(),
        approved_at_epoch_ms,
        approved_contract_and_cost: true,
        approved_slo_and_error_budget: true,
        approved_audit_and_worm_retention: true,
        approved_recovery_and_dr_scope: true,
    })
    .collect()
}

fn evidence_json(entry: &RequirementEvidence) -> Value {
    let mut output = json!(entry);
    if let Some(dr) = &entry.regional_dr {
        // Preserve NaN payloads, signed zero and nonfinite values across the JSON transport.
        let object = output["regional_dr"].as_object_mut().unwrap();
        object.remove("rpo_seconds").unwrap();
        object.remove("rto_seconds").unwrap();
        object.insert("rpo_bits".into(), json!(dr.rpo_seconds.to_bits()));
        object.insert("rto_bits".into(), json!(dr.rto_seconds.to_bits()));
    }
    output
}

struct ReadinessCase {
    name: String,
    input: Value,
    report: Value,
    manifest: String,
}

fn readiness_case(
    name: impl Into<String>,
    plan: &RolloutPlan,
    evidence: &[RequirementEvidence],
    approvals: Option<&[StakeholderApproval]>,
) -> ReadinessCase {
    let matrix = matrix(evidence);
    let manifest = matrix.manifest_sha256(plan);
    let default = approvals_for(&manifest, 1000);
    let approvals = approvals.unwrap_or(&default);
    let report = matrix.evaluate_release_readiness(plan, approvals);
    assert_eq!(report.manifest_sha256(), manifest);
    assert_eq!(report.rollout_plan(), plan);
    let plan_error = plan.validate().err();
    assert_eq!(
        StagedRolloutController::new(plan.clone()).err(),
        plan_error.map(P6RolloutError::InvalidPlan)
    );
    ReadinessCase {
        name: name.into(),
        input: json!({
            "plan": plan,
            "evidence": evidence.iter().map(evidence_json).collect::<Vec<_>>(),
            "expected_manifest": manifest,
            "approvals": approvals,
        }),
        report: json!({
            "is_ready": report.is_ready(),
            "plan_error": plan_error,
            "latest_evidence_epoch_ms": report.latest_evidence_epoch_ms,
            "regional_dr_covered": report.regional_dr_covered,
            "p2_backlog_items": report.p2_backlog_items,
            "block_reasons": report.block_reasons(),
        }),
        manifest,
    }
}

fn evidence_cases(out: &mut Vec<ReadinessCase>) {
    for topology in TOPOLOGIES {
        for p5 in [false, true] {
            let plan = plan(topology, p5);
            let base = evidence();
            out.push(readiness_case(
                format!("{topology:?}/{p5}/all"),
                &plan,
                &base,
                None,
            ));
            for id in ReviewRequirementId::ALL {
                for fault in ["missing", "pending", "failed", "invalid-digest"] {
                    let mut records = base.clone();
                    match fault {
                        "missing" => records.retain(|entry| entry.requirement != id),
                        "pending" => {
                            evidence_record(&mut records, id).status =
                                VerificationStatus::PendingExternalTarget
                        }
                        "failed" => {
                            evidence_record(&mut records, id).status = VerificationStatus::Failed
                        }
                        "invalid-digest" => {
                            evidence_record(&mut records, id).artifact_sha256 = digest('F')
                        }
                        _ => unreachable!(),
                    };
                    out.push(readiness_case(
                        format!("{topology:?}/{p5}/{id:?}/{fault}"),
                        &plan,
                        &records,
                        None,
                    ));
                }
            }
        }
    }

    let plan = plan(TOPOLOGIES[0], false);
    let base = evidence();
    for (label, invalid_uri) in [
        ("absent", ""),
        ("ascii-whitespace", " \r\t"),
        ("unicode-whitespace", "\u{0085}\u{2007}\u{3000}"),
    ] {
        let mut records = base.clone();
        evidence_record(&mut records, ReviewRequirementId::ALL[0]).artifact_uri =
            invalid_uri.into();
        out.push(readiness_case(label, &plan, &records, None));
    }
    let mut records = base.clone();
    evidence_record(&mut records, R18).artifact_uri = "evidence:東京\0\u{2007}\n".into();
    records.reverse();
    out.push(readiness_case(
        "UTF-8 length and sorted requirements",
        &plan,
        &records,
        None,
    ));
    for id in [ReviewRequirementId::ALL[0], R10, R18] {
        let mut records = base.clone();
        let mut replacement = evidence_record(&mut records, id).clone();
        replacement.verified_at_epoch_ms = u64::MAX;
        replacement.artifact_sha256 = digest('1');
        records.push(replacement.clone());
        let release = readiness_case(format!("{id:?}/replace With Max"), &plan, &records, None);
        assert_eq!(matrix(&records).get(id), Some(&replacement));
        out.push(release);
        replacement.status = VerificationStatus::Failed;
        records.push(replacement);
        out.push(readiness_case(
            format!("{id:?}/replace With Failure"),
            &plan,
            &records,
            None,
        ));
    }
    out.push(readiness_case("empty matrix", &plan, &[], None));
}

fn dr_cases(out: &mut Vec<ReadinessCase>) {
    let plan = plan(TOPOLOGIES[2], true);
    let mut base = evidence();
    evidence_record(&mut base, R10).regional_dr = None;
    out.push(readiness_case("missing DR measurement", &plan, &base, None));
    let mut measurements = Vec::new();
    for rpo_seconds in [
        -0.0,
        0.0,
        f64::from_bits(1),
        900.0_f64.next_down(),
        900.0,
        900.0_f64.next_up(),
        -f64::from_bits(1),
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::from_bits(0x7ff8_0000_0000_0001),
    ] {
        measurements.push(RegionalDrMeasurement {
            rpo_seconds,
            ..measurement()
        });
    }
    for rto_seconds in [
        -0.0,
        0.0,
        f64::from_bits(1),
        14_400.0_f64.next_down(),
        14_400.0,
        14_400.0_f64.next_up(),
        -f64::from_bits(1),
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::from_bits(0xfff8_0000_0000_0002),
    ] {
        measurements.push(RegionalDrMeasurement {
            rto_seconds,
            ..measurement()
        });
    }
    measurements.extend([
        RegionalDrMeasurement {
            primary_region: "\u{2007}".into(),
            ..measurement()
        },
        RegionalDrMeasurement {
            recovery_region: "".into(),
            ..measurement()
        },
        RegionalDrMeasurement {
            recovery_region_ga_confirmed: false,
            ..measurement()
        },
        RegionalDrMeasurement {
            four_system_reconciled: false,
            ..measurement()
        },
        RegionalDrMeasurement {
            source_egress_fenced: false,
            ..measurement()
        },
    ]);
    for (idx, observed) in measurements.into_iter().enumerate() {
        let mut records = base.clone();
        evidence_record(&mut records, R10).regional_dr = Some(observed.clone());
        let case = readiness_case(format!("DR {idx}"), &plan, &records, None);
        assert_eq!(
            case.report["regional_dr_covered"],
            observed.meets_objectives()
        );
        out.push(case);
    }

    for (label, primary, recovery, eligible) in [
        ("identical DR regions", "east", "east", false),
        ("DR regions differ only in padding", "east", " east ", false),
        (
            "DR regions differ only in ASCII case",
            "east",
            "EAST",
            false,
        ),
        (
            "DR regions differ only in Unicode padding and ASCII case",
            "\u{2007}EasT ",
            "\tEAst\u{3000}",
            false,
        ),
        (
            "distinct padded DR regions",
            " EAST ",
            "\u{2007}WesT\t",
            true,
        ),
    ] {
        let observed = RegionalDrMeasurement {
            primary_region: primary.into(),
            recovery_region: recovery.into(),
            ..measurement()
        };
        assert_eq!(observed.meets_objectives(), eligible, "{label}");
        let mut records = base.clone();
        evidence_record(&mut records, R10).regional_dr = Some(observed);
        let case = readiness_case(label, &plan, &records, None);
        assert_eq!(case.report["regional_dr_covered"], eligible, "{label}");
        assert_eq!(case.report["is_ready"], eligible, "{label}");
        if !eligible {
            assert_eq!(
                case.report["block_reasons"],
                json!([ReadinessBlockReason::RegionalDrUnverified]),
                "{label}"
            );
        }
        out.push(case);
    }

    let original = evidence();
    let manifest = matrix(&original).manifest_sha256(&plan);
    let approvals = approvals_for(&manifest, 118);
    let mut respelled = original;
    evidence_record(&mut respelled, R10)
        .regional_dr
        .as_mut()
        .unwrap()
        .primary_region = " EAST ".into();
    let case = readiness_case(
        "exact region bytes bind approvals",
        &plan,
        &respelled,
        Some(&approvals),
    );
    assert_ne!(case.manifest, manifest);
    assert_eq!(case.report["regional_dr_covered"], true);
    assert_eq!(case.report["is_ready"], false);
    out.push(case);
}

fn approval_cases(out: &mut Vec<ReadinessCase>) {
    let plan = plan(TOPOLOGIES[0], false);
    let verified = evidence();
    let manifest = matrix(&verified).manifest_sha256(&plan);
    let base = approvals_for(&manifest, 118);
    out.push(readiness_case("no approvals", &plan, &verified, Some(&[])));
    for idx in 0..3 {
        let mut subset = base.clone();
        subset.remove(idx);
        out.push(readiness_case(
            format!("missing role {idx}"),
            &plan,
            &verified,
            Some(&subset),
        ));
        let mut duplicate = base.clone();
        duplicate.push(base[idx].clone());
        out.push(readiness_case(
            format!("duplicate approval {idx}"),
            &plan,
            &verified,
            Some(&duplicate),
        ));
    }
    for (name, edit) in [
        (
            "contract",
            (|a: &mut StakeholderApproval| a.approved_contract_and_cost = false)
                as fn(&mut StakeholderApproval),
        ),
        ("slo", |a| a.approved_slo_and_error_budget = false),
        ("retention", |a| a.approved_audit_and_worm_retention = false),
        ("recovery", |a| a.approved_recovery_and_dr_scope = false),
        ("empty-principal", |a| {
            a.approver_principal_id = "\t\u{2007}\u{2028}".into()
        }),
        ("manifest-case", |a| {
            a.manifest_sha256.make_ascii_uppercase()
        }),
        ("manifest-other", |a| a.manifest_sha256 = digest('0')),
        ("manifest-length", |a| {
            a.manifest_sha256.pop();
        }),
        ("time-older", |a| a.approved_at_epoch_ms = 116),
        ("time-equal", |a| a.approved_at_epoch_ms = 117),
        ("time-next", |a| a.approved_at_epoch_ms = 118),
        ("time-max", |a| a.approved_at_epoch_ms = u64::MAX),
    ] {
        let mut approvals = base.clone();
        edit(&mut approvals[1]);
        out.push(readiness_case(name, &plan, &verified, Some(&approvals)));
    }
    for (left, right) in [
        (" Operator ", "\tOpERAtor\u{202f}"),
        ("Ä", "ä"),
        ("A B", "ab"),
        ("\u{200b}", "\u{200b}"),
        ("\t ", "\u{2007}"),
    ] {
        let mut approvals = base.clone();
        approvals[0].approver_principal_id = left.into();
        approvals[1].approver_principal_id = right.into();
        out.push(readiness_case(
            "principal normalization",
            &plan,
            &verified,
            Some(&approvals),
        ));
    }
    let mut reordered = base.clone();
    reordered.reverse();
    out.push(readiness_case(
        "approval order",
        &plan,
        &verified,
        Some(&reordered),
    ));
    let mut duplicate = base.clone();
    let mut stale = duplicate[0].clone();
    stale.manifest_sha256 = digest('2');
    stale.approved_at_epoch_ms = 0;
    stale.approved_contract_and_cost = false;
    duplicate.push(stale);
    out.push(readiness_case(
        "last duplicate is stale",
        &plan,
        &verified,
        Some(&duplicate),
    ));
    duplicate.swap(0, 3);
    out.push(readiness_case(
        "last duplicate is valid",
        &plan,
        &verified,
        Some(&duplicate),
    ));
}

type PlanEdit = (&'static str, fn(&mut RolloutPlan));

const PLAN_EDITS: &[PlanEdit] = &[
    ("target", |p| p.target_sha256 = digest('5')),
    ("topology", |p| p.topology_scope = TOPOLOGIES[1]),
    ("p5", |p| p.p5_graph_ai_enabled = true),
    ("cell inventory", |p| {
        p.cells.insert("d".into());
    }),
    ("canary", |p| p.canary_cell = "b".into()),
    ("candidate image", |p| {
        p.candidate_bundle.image_digest = bundle('5').image_digest
    }),
    ("candidate sbom", |p| {
        p.candidate_bundle.sbom_spdx_sha256 = digest('5')
    }),
    ("candidate provenance", |p| {
        p.candidate_bundle.slsa_provenance_sha256 = digest('5')
    }),
    ("rollback image", |p| {
        p.rollback_bundle.image_digest = bundle('6').image_digest
    }),
    ("rollback sbom", |p| {
        p.rollback_bundle.sbom_spdx_sha256 = digest('6')
    }),
    ("rollback provenance", |p| {
        p.rollback_bundle.slsa_provenance_sha256 = digest('6')
    }),
    ("ingress budget", |p| p.thresholds.max_ingress_p99_ms = 0),
    ("processing budget", |p| {
        p.thresholds.max_processing_p99_ms = u64::MAX
    }),
    ("burn budget", |p| {
        p.thresholds.max_error_budget_burn_rate_milli = 0
    }),
    ("observation floor", |p| {
        p.thresholds.min_canary_observation_ms = 1
    }),
];

fn plan_cases(out: &mut Vec<ReadinessCase>) {
    let base = plan(TOPOLOGIES[0], false);
    let evidence = evidence();
    let approvals = approvals_for(&matrix(&evidence).manifest_sha256(&base), 118);
    for (name, edit) in PLAN_EDITS {
        let mut changed = base.clone();
        edit(&mut changed);
        out.push(readiness_case(*name, &changed, &evidence, Some(&approvals)));
    }
    for (label, edit) in [
        (
            "target uppercase",
            (|p: &mut RolloutPlan| p.target_sha256 = digest('A')) as fn(&mut RolloutPlan),
        ),
        ("target short", |p| {
            p.target_sha256.pop();
        }),
        ("target long", |p| p.target_sha256.push('a')),
        ("target nonhex", |p| p.target_sha256 = digest('g')),
        ("target nonascii", |p| p.target_sha256 = "é".repeat(32)),
        ("empty inventory", |p| p.cells.clear()),
        ("missing canary", |p| p.canary_cell = "z".into()),
        ("cell empty", |p| {
            p.cells.insert("".into());
        }),
        ("cell 64 bytes", |p| {
            p.cells.insert("Az09-_".repeat(10) + "Az0-");
        }),
        ("cell 65 bytes", |p| {
            p.cells.insert("Az09-_".repeat(10) + "Az0-_");
        }),
        ("cell dot", |p| {
            p.cells.insert("a.b".into());
        }),
        ("cell nonascii", |p| {
            p.cells.insert("東京".into());
        }),
        ("candidate image prefix", |p| {
            p.candidate_bundle.image_digest = format!("SHA256:{}", digest('d'))
        }),
        ("candidate sbom malformed", |p| {
            p.candidate_bundle.sbom_spdx_sha256 = digest('G')
        }),
        ("candidate provenance malformed", |p| {
            p.candidate_bundle.slsa_provenance_sha256.pop();
        }),
        ("rollback image malformed", |p| {
            p.rollback_bundle.image_digest = digest('e')
        }),
        ("rollback sbom malformed", |p| {
            p.rollback_bundle.sbom_spdx_sha256.clear()
        }),
        ("rollback provenance malformed", |p| {
            p.rollback_bundle.slsa_provenance_sha256 = digest('C')
        }),
        ("same image", |p| {
            p.rollback_bundle.image_digest = p.candidate_bundle.image_digest.clone()
        }),
        ("zero observation", |p| {
            p.thresholds.min_canary_observation_ms = 0
        }),
        ("first error wins", |p| {
            p.target_sha256.clear();
            p.cells.clear();
            p.thresholds.min_canary_observation_ms = 0;
        }),
    ] {
        let mut changed = base.clone();
        edit(&mut changed);
        out.push(readiness_case(label, &changed, &evidence, None));
    }
}

#[test]
#[ignore = "explicit comparison against the pinned Lean executable"]
fn lean_release_readiness_matches_rust() {
    let base_catalog: Vec<_> = ReviewRequirementId::ALL
        .into_iter()
        .map(|id| json!([id, [id.severity(), id.scope()]]))
        .collect();
    assert_eq!(
        run_lean("catalog", [Value::Null]),
        [json!([base_catalog, GuardrailThresholds::default()])]
    );
    let mut cases = Vec::new();
    evidence_cases(&mut cases);
    dr_cases(&mut cases);
    approval_cases(&mut cases);
    plan_cases(&mut cases);
    let oracle = run_lean("readiness", cases.iter().map(|case| case.input.clone()));
    assert_eq!(oracle.len(), cases.len());
    for (case, mut expected) in cases.iter().zip(oracle) {
        let preimage = expected
            .as_object_mut()
            .unwrap()
            .remove("manifest_preimage")
            .unwrap();
        let preimage: Vec<u8> = serde_json::from_value(preimage).unwrap();
        assert_eq!(
            case.manifest,
            format!("{:x}", Sha256::digest(preimage)),
            "manifest: {}",
            case.name
        );
        assert_eq!(case.report, expected, "{}", case.name);
    }
    println!(
        "Lean/Rust: {} matched release readiness vectors.",
        cases.len()
    );
}

enum Action {
    Start(RolloutPlan, bool, u64),
    Ingest(CellTelemetrySample, u64),
    Expand(BTreeSet<String>),
}

fn sample(cell_id: &str, start: u64, end: u64) -> CellTelemetrySample {
    let t = GuardrailThresholds::default();
    CellTelemetrySample {
        cell_id: cell_id.into(),
        window_start_epoch_ms: start,
        window_end_epoch_ms: end,
        ingress_p99_ms: t.max_ingress_p99_ms,
        processing_p99_ms: t.max_processing_p99_ms,
        error_budget_burn_rate_milli: t.max_error_budget_burn_rate_milli,
        duplicate_business_effects: 0,
        unknown_auto_resends: 0,
        audit_gaps_or_secret_leaks: 0,
        cross_tenant_or_fence_violations: 0,
    }
}

fn error_view(e: P6RolloutError) -> Value {
    match e {
        P6RolloutError::ReadinessNotMet => json!("ReadinessNotMet"),
        P6RolloutError::RolloutPlanMismatch => json!("RolloutPlanMismatch"),
        P6RolloutError::InvalidStageTransition => json!("InvalidStageTransition"),
        P6RolloutError::InvalidTelemetryWindow {
            start_ms,
            end_ms,
            received_ms,
        } => {
            json!({"InvalidTelemetryWindow":{"start_ms":start_ms,"end_ms":end_ms,"received_ms":received_ms}})
        }
        P6RolloutError::TelemetryPredatesCanary {
            start_ms,
            started_at_ms,
        } => json!({"TelemetryPredatesCanary":{"start_ms":start_ms,"started_at_ms":started_at_ms}}),
        P6RolloutError::OverlappingCanaryWindow {
            start_ms,
            observed_through_ms,
        } => {
            json!({"OverlappingCanaryWindow":{"start_ms":start_ms,"observed_through_ms":observed_through_ms}})
        }
        P6RolloutError::InsufficientCanaryObservation {
            observed_ms,
            required_ms,
        } => {
            json!({"InsufficientCanaryObservation":{"observed_ms":observed_ms,"required_ms":required_ms}})
        }
        P6RolloutError::UnknownCell(cell) => json!({"UnknownCell":cell}),
        P6RolloutError::InvalidPlan(_) => panic!("plan validation must precede actions"),
    }
}

struct RolloutCase {
    name: String,
    input: Value,
    snapshots: Vec<Value>,
}

fn rollout_case(name: impl Into<String>, plan: &RolloutPlan, actions: Vec<Action>) -> RolloutCase {
    let mut controller = StagedRolloutController::new(plan.clone()).unwrap();
    let snapshot = |controller: &StagedRolloutController, error: Value| json!({"error": error, "stage": controller.stage(), "image": controller.active_image_digest()});
    let mut snapshots = vec![snapshot(&controller, Value::Null)];
    let matrix = matrix(&evidence());
    let mut inputs = Vec::new();
    for action in actions {
        let (input, result) = match action {
            Action::Start(approved, ready, time) => {
                let approvals = if ready {
                    approvals_for(&matrix.manifest_sha256(&approved), 118)
                } else {
                    vec![]
                };
                let report = matrix.evaluate_release_readiness(&approved, &approvals);
                assert_eq!(report.is_ready(), ready);
                (
                    json!({"Start":{"approved_plan":approved,"is_ready":ready,"time":time}}),
                    controller.start_canary(&report, time),
                )
            }
            Action::Ingest(sample, time) => (
                json!({"Ingest":{"sample":sample,"time":time}}),
                controller.ingest_telemetry(&sample, time),
            ),
            Action::Expand(cells) => (
                json!({"Expand":{"cells":cells}}),
                controller.expand_cells(cells),
            ),
        };
        inputs.push(input);
        snapshots.push(snapshot(
            &controller,
            result.err().map_or(Value::Null, error_view),
        ));
    }
    RolloutCase {
        name: name.into(),
        input: json!({"plan":plan,"actions":inputs}),
        snapshots,
    }
}

type BreachEdit = (&'static str, fn(&mut CellTelemetrySample));

const BREACHES: &[BreachEdit] = &[
    ("ingress +1", |s| s.ingress_p99_ms += 1),
    ("processing +1", |s| s.processing_p99_ms += 1),
    ("burn +1", |s| s.error_budget_burn_rate_milli += 1),
    ("duplicate", |s| s.duplicate_business_effects = 1),
    ("unknown resend", |s| s.unknown_auto_resends = 1),
    ("audit or secret", |s| s.audit_gaps_or_secret_leaks = 1),
    ("tenant or fence", |s| {
        s.cross_tenant_or_fence_violations = 1
    }),
    ("all breaches", |s| {
        for (_, edit) in &BREACHES[..7] {
            edit(s);
        }
    }),
];

fn window_actions(p: &RolloutPlan) -> Vec<Action> {
    use Action::*;
    let min = p.thresholds.min_canary_observation_ms;
    let start = 100;
    let mut mismatched = p.clone();
    PLAN_EDITS[0].1(&mut mismatched);
    let mut actions = vec![
        Ingest(sample("a", 0, 1), 1),
        Expand(cells(&["b"])),
        Start(mismatched, false, start),
    ];
    for (_, edit) in PLAN_EDITS {
        let mut other = p.clone();
        edit(&mut other);
        actions.push(Start(other, true, start));
    }
    actions.extend([
        Start(p.clone(), true, start),
        Start(p.clone(), true, start),
        Ingest(sample("b", start - 1, start), start),
        Ingest(sample("a", start - 1, start), start),
        Ingest(sample("a", start, start), start),
        Ingest(sample("a", start + 1, start), start + 1),
        Ingest(sample("a", start, start + 1), start),
        Expand(cells(&[])),
        Expand(cells(&["b", "unknown"])),
        Expand(cells(&["b"])),
        Ingest(sample("a", start, start + min - 1), start + min),
        Expand(cells(&["b"])),
        Ingest(sample("a", start, start + min - 1), start + min),
        Ingest(sample("a", start + min - 2, start + min), start + min),
        Ingest(sample("a", start + min, start + min + 1), start + min + 1),
        Expand(cells(&["b"])),
        Ingest(
            sample("a", start + min + 1, start + 2 * min),
            start + 2 * min,
        ),
        Expand(cells(&["b"])),
        Ingest(sample("a", start - 1, start), start),
        Ingest(sample("b", start, start + 1), start + 1),
        Ingest(sample("c", start, start + 1), start + 1),
        Expand(cells(&["b"])),
        Expand(cells(&["c"])),
        Expand(cells(&["a"])),
        Ingest(sample("c", start, start + 1), start + 1),
        Ingest(sample("unknown", start, start + 1), start + 1),
    ]);
    actions
}

#[test]
#[ignore = "explicit comparison against the pinned Lean executable"]
fn lean_release_rollout_matches_rust() {
    use Action::*;
    let p = plan(TOPOLOGIES[0], false);
    let min = p.thresholds.min_canary_observation_ms;
    let mut cases = vec![rollout_case(
        "window and promotion state machine",
        &p,
        window_actions(&p),
    )];
    for (name, edit) in BREACHES {
        for target in ["canary", "expanded", "full"] {
            let mut actions = vec![Start(p.clone(), true, 0), Ingest(sample("a", 0, min), min)];
            let mut breached = sample("b", 0, 1);
            edit(&mut breached);
            actions.push(Ingest(breached.clone(), 1)); // inactive even with breaches
            match target {
                "canary" => breached.cell_id = "a".into(),
                "expanded" => actions.push(Expand(cells(&["b"]))),
                "full" => actions.push(Expand(cells(&["b", "c"]))),
                _ => unreachable!(),
            };
            actions.extend([
                Ingest(breached.clone(), 0), // future even with breaches
                Ingest(breached.clone(), 1), // may overlap healthy canary telemetry
                Start(p.clone(), true, min),
                Ingest(breached, 1),
                Expand(cells(&["b"])),
            ]);
            cases.push(rollout_case(format!("{name}/{target}"), &p, actions));
        }
    }
    let mut single = p.clone();
    single.cells = cells(&["a"]);
    single.thresholds.min_canary_observation_ms = 1;
    cases.push(rollout_case(
        "single cell and min=1",
        &single,
        vec![
            Start(single.clone(), true, 0),
            Expand(cells(&["a"])),
            Ingest(sample("a", 0, 1), 1),
            Expand(cells(&["a"])),
        ],
    ));
    let start = 10;
    let mut preactivation_breach = sample("a", start - 1, start);
    preactivation_breach.duplicate_business_effects = 1;
    let canary_only = rollout_case(
        "canary only request and preservation on repeats",
        &p,
        vec![
            Start(p.clone(), true, start),
            Expand(cells(&["a"])),
            Ingest(sample("a", start, start + min), start + min),
            Expand(cells(&["a"])),
            Expand(cells(&["a"])),
            Ingest(preactivation_breach, start + min),
            Ingest(sample("a", start, start + 1), start + min),
            Expand(cells(&["c"])),
            Expand(cells(&["a", "c"])),
            Expand(cells(&["a", "b"])),
        ],
    );
    for (step, error) in [
        (4, P6RolloutError::InvalidStageTransition),
        (5, P6RolloutError::InvalidStageTransition),
        (
            6,
            P6RolloutError::TelemetryPredatesCanary {
                start_ms: start - 1,
                started_at_ms: start,
            },
        ),
        (
            7,
            P6RolloutError::OverlappingCanaryWindow {
                start_ms: start,
                observed_through_ms: start + min,
            },
        ),
    ] {
        assert_eq!(canary_only.snapshots[step]["error"], error_view(error));
        assert_eq!(
            canary_only.snapshots[step]["stage"],
            canary_only.snapshots[3]["stage"]
        );
    }
    assert_eq!(canary_only.snapshots[8], canary_only.snapshots[9]);
    cases.push(canary_only);
    let mut max = p.clone();
    max.thresholds.min_canary_observation_ms = u64::MAX;
    cases.push(rollout_case(
        "maximal contiguous accumulation",
        &max,
        vec![
            Start(max.clone(), true, 0),
            Ingest(sample("a", 0, u64::MAX - 1), u64::MAX - 1),
            Expand(cells(&["b"])),
            Ingest(sample("a", u64::MAX - 1, u64::MAX), u64::MAX),
            Expand(cells(&["b", "c"])),
        ],
    ));
    let mut zero = p.clone();
    zero.thresholds.max_ingress_p99_ms = 0;
    zero.thresholds.max_processing_p99_ms = 0;
    zero.thresholds.max_error_budget_burn_rate_milli = 0;
    let mut healthy = sample("a", 0, 1);
    healthy.ingress_p99_ms = 0;
    healthy.processing_p99_ms = 0;
    healthy.error_budget_burn_rate_milli = 0;
    let mut breached = healthy.clone();
    breached.error_budget_burn_rate_milli = u64::MAX;
    cases.push(rollout_case(
        "zero guardrail limits",
        &zero,
        vec![
            Start(zero.clone(), true, 0),
            Ingest(healthy, 1),
            Ingest(breached, 1),
        ],
    ));
    let oracle = run_lean("rollout", cases.iter().map(|case| case.input.clone()));
    assert_eq!(oracle.len(), cases.len());
    let mut transitions = 0;
    for (case, expected) in cases.iter().zip(oracle) {
        let steps = expected.as_array().unwrap();
        assert_eq!(case.snapshots.len(), steps.len(), "{}", case.name);
        for (index, (observed, expected)) in case.snapshots.iter().zip(steps).enumerate() {
            assert_eq!(observed, expected, "{} step {index}", case.name);
        }
        transitions += steps.len() - 1; // initial state is not a transition
    }
    println!("Lean/Rust: {transitions} matched release rollout transition vectors.");
}
