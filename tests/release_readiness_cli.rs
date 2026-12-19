use edi_local::p6_readiness::{
    DeploymentTopologyScope, GuardrailThresholds, RequirementEvidence, ReviewRequirementId,
    RolloutPlan, SignedArtifactBundle, StakeholderApproval, StakeholderRole, TraceabilityMatrix,
    VerificationStatus,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    process::{Command, Output},
};
use tempfile::TempDir;

struct Fixture {
    dir: TempDir,
    plan: RolloutPlan,
    evidence: Vec<RequirementEvidence>,
    approvals: Vec<StakeholderApproval>,
    manifest: String,
}

impl Fixture {
    fn new() -> Self {
        let bundle = |hex: &str| SignedArtifactBundle {
            image_digest: format!("sha256:{}", hex.repeat(32)),
            sbom_spdx_sha256: "33".repeat(32),
            slsa_provenance_sha256: "44".repeat(32),
        };
        let dir = tempfile::tempdir().unwrap();
        let artifacts = dir.path().join("artifacts");
        fs::create_dir(&artifacts).unwrap();
        let evidence = ReviewRequirementId::ALL
            .into_iter()
            .map(|requirement| {
                let mut artifact = format!("Synthetic artifact for {}\n", requirement.code());
                if requirement == ReviewRequirementId::R12CapacityCellSizingAndAiQuota {
                    artifact.push_str(&"x".repeat(128 * 1024));
                }
                let artifact_sha256 = format!("{:x}", Sha256::digest(artifact.as_bytes()));
                let status =
                    if requirement == ReviewRequirementId::R18GraphTenancyScalingAndIsolation {
                        VerificationStatus::PendingExternalTarget
                    } else {
                        fs::write(artifacts.join(&artifact_sha256), artifact).unwrap();
                        VerificationStatus::Verified
                    };
                RequirementEvidence {
                    requirement,
                    status,
                    artifact_uri: format!("evidence://{}", requirement.code()),
                    artifact_sha256,
                    verified_at_epoch_ms: 1_700_000_000_000,
                    regional_dr: None,
                }
            })
            .collect();
        let mut fixture = Self {
            dir,
            plan: RolloutPlan {
                target_sha256: "55".repeat(32),
                topology_scope: DeploymentTopologyScope::SingleRegionPrimary,
                p5_graph_ai_enabled: false,
                cells: BTreeSet::from(["cell-01".into()]),
                canary_cell: "cell-01".into(),
                candidate_bundle: bundle("11"),
                rollback_bundle: bundle("22"),
                thresholds: GuardrailThresholds::default(),
            },
            evidence,
            approvals: Vec::new(),
            manifest: String::new(),
        };
        fixture.write("plan.json", &fixture.plan);
        fixture.approve_evidence();
        fixture
    }

    fn write(&self, file: &str, value: &impl Serialize) {
        fs::write(
            self.dir.path().join(file),
            serde_json::to_vec(value).unwrap(),
        )
        .unwrap();
    }

    fn approve_evidence(&mut self) {
        let mut matrix = TraceabilityMatrix::new();
        for item in &self.evidence {
            matrix.record_evidence(item.clone());
        }
        self.manifest = matrix.manifest_sha256(&self.plan);
        self.approvals = [
            (StakeholderRole::Business, "BUSINESS"),
            (StakeholderRole::Security, "SECURITY"),
            (StakeholderRole::Sre, "SRE"),
        ]
        .into_iter()
        .map(|(role, principal)| StakeholderApproval {
            role,
            approver_principal_id: principal.into(),
            manifest_sha256: self.manifest.clone(),
            approved_at_epoch_ms: 1_700_000_000_001,
            approved_contract_and_cost: true,
            approved_slo_and_error_budget: true,
            approved_audit_and_worm_retention: true,
            approved_recovery_and_dr_scope: true,
        })
        .collect();
        self.write("evidence.json", &self.evidence);
        self.write("approvals.json", &self.approvals);
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_edi-check-release-readiness"))
            .current_dir(self.dir.path())
            .args(args)
            .output()
            .unwrap()
    }

    fn check(&self, target: &str, manifest: &str) -> Output {
        self.run(&[
            "--check",
            "plan.json",
            "evidence.json",
            "approvals.json",
            "artifacts",
            target,
            manifest,
        ])
    }

    fn digest(&self) -> Output {
        self.run(&[
            "--manifest-sha256",
            "plan.json",
            "evidence.json",
            "artifacts",
        ])
    }

    fn assert_rejected(&self, output: Output, reason: &str) {
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(stderr.contains(reason), "{stderr}");
    }
}

#[test]
fn checks_pinned_plan_evidence_and_approvals_without_deploying() {
    let mut fixture = Fixture::new();
    fixture.evidence.reverse();
    fixture.write("evidence.json", &fixture.evidence);
    let digest = fixture.digest();
    assert!(digest.status.success(), "{:?}", digest.stderr);
    assert_eq!(digest.stdout, format!("{}\n", fixture.manifest).as_bytes());
    let approved = fixture.check(&fixture.plan.target_sha256, &fixture.manifest);
    assert!(approved.status.success(), "{:?}", approved.stderr);
    let report: Value = serde_json::from_slice(&approved.stdout).unwrap();
    assert_eq!(
        report["rollout_plan"],
        serde_json::to_value(&fixture.plan).unwrap()
    );
    assert_eq!(report["manifest_sha256"], fixture.manifest);
    assert_eq!(report["block_reasons"], serde_json::json!([]));

    fixture.assert_rejected(
        fixture.check(&"00".repeat(32), &fixture.manifest),
        "trusted target",
    );
    fixture.evidence[0].artifact_sha256 = "77".repeat(32);
    fixture.write("evidence.json", &fixture.evidence);
    fixture.assert_rejected(
        fixture.check(&fixture.plan.target_sha256, &fixture.manifest),
        "approved SHA-256",
    );
}

#[test]
fn checks_artifact_bytes_before_emitting_a_digest_or_readiness_report() {
    let fixture = Fixture::new();
    let r12 = fixture
        .evidence
        .iter()
        .find(|entry| entry.requirement == ReviewRequirementId::R12CapacityCellSizingAndAiQuota)
        .unwrap();
    let path = fixture
        .dir
        .path()
        .join("artifacts")
        .join(&r12.artifact_sha256);
    let original = fixture.dir.path().join("reviewed-r12");
    fs::rename(&path, &original).unwrap();
    fixture.assert_rejected(fixture.digest(), "R12 artifact");
    let check = || fixture.check(&fixture.plan.target_sha256, &fixture.manifest);
    fixture.assert_rejected(check(), "R12 artifact");

    fs::write(&path, b"not the approved evidence").unwrap();
    for output in [fixture.digest(), check()] {
        fixture.assert_rejected(output, "SHA-256 mismatch");
    }
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    fixture.assert_rejected(check(), "expected a regular file");
    #[cfg(unix)]
    {
        fs::remove_dir(&path).unwrap();
        std::os::unix::fs::symlink(original, &path).unwrap();
        fixture.assert_rejected(check(), "expected a regular file");
    }
}

#[test]
fn refuses_incomplete_ambiguous_or_oversized_inputs_without_a_report() {
    let mut fixture = Fixture::new();
    let check = |fixture: &Fixture| fixture.check(&fixture.plan.target_sha256, &fixture.manifest);
    fixture.approvals[1].approver_principal_id = " business ".into();
    fixture.write("approvals.json", &fixture.approvals);
    fixture.assert_rejected(check(&fixture), "DuplicateApproverPrincipal");
    fixture.approvals[1].approver_principal_id = "SECURITY".into();
    let duplicate = StakeholderApproval {
        approver_principal_id: "another-sre".into(),
        ..fixture.approvals[2].clone()
    };
    fixture.approvals.push(duplicate);
    fixture.write("approvals.json", &fixture.approvals);
    fixture.assert_rejected(check(&fixture), "DuplicateStakeholderRole");

    fixture.evidence.push(fixture.evidence[0].clone());
    fixture.write("evidence.json", &fixture.evidence);
    fixture.assert_rejected(check(&fixture), "duplicate evidence record for R01");
    fixture.evidence.pop();
    fixture
        .evidence
        .retain(|entry| entry.requirement != ReviewRequirementId::R12CapacityCellSizingAndAiQuota);
    fixture.approve_evidence();
    fixture.assert_rejected(check(&fixture), "MissingRequirementRecord(R12");

    let mut plan = serde_json::to_value(&fixture.plan).unwrap();
    plan["thresholds"]["max_processing_p95_ms"] = Value::from(1_000);
    fixture.write("plan.json", &plan);
    fixture.assert_rejected(check(&fixture), "unknown field");
    fs::write(
        fixture.dir.path().join("plan.json"),
        vec![b' '; 64 * 1024 + 1],
    )
    .unwrap();
    fixture.assert_rejected(check(&fixture), "64 KiB limit");
}
