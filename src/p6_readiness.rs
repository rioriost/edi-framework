use crate::domain::valid_key;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const REGIONAL_DR_MAX_RPO_SECONDS: f64 = 900.0;
pub const REGIONAL_DR_MAX_RTO_SECONDS: f64 = 14_400.0;
pub const DEFAULT_MIN_CANARY_OBSERVATION_MS: u64 = 3_600_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReviewRequirementId {
    R01RawReceiptRetireFence,
    R02DedupLedgerAndPartitionUniqueness,
    R03DeliveryUnknownNoAutoResend,
    R04LeaseFencingAndCasRollback,
    R05TenantAndGraphIsolation,
    R06AiPolicyAndRoleBoundary,
    R07FormalSpecAndImplementationEquivalence,
    R08IndependentAckStateAxes,
    R09RelayAndConsumerIdempotence,
    R10RegionalDisasterRecovery,
    R11GraphWatermarkAndRebuild,
    R12CapacityCellSizingAndAiQuota,
    R13FeatureReadinessAndPreviewFallback,
    R14CellMigrationDualFence,
    R15WormRetentionAndLegalHold,
    R16InputBoundsAndResourceExhaustion,
    R17SqlResponsibilityAndOracleParity,
    R18GraphTenancyScalingAndIsolation,
}

impl ReviewRequirementId {
    pub const ALL: [Self; 18] = [
        Self::R01RawReceiptRetireFence,
        Self::R02DedupLedgerAndPartitionUniqueness,
        Self::R03DeliveryUnknownNoAutoResend,
        Self::R04LeaseFencingAndCasRollback,
        Self::R05TenantAndGraphIsolation,
        Self::R06AiPolicyAndRoleBoundary,
        Self::R07FormalSpecAndImplementationEquivalence,
        Self::R08IndependentAckStateAxes,
        Self::R09RelayAndConsumerIdempotence,
        Self::R10RegionalDisasterRecovery,
        Self::R11GraphWatermarkAndRebuild,
        Self::R12CapacityCellSizingAndAiQuota,
        Self::R13FeatureReadinessAndPreviewFallback,
        Self::R14CellMigrationDualFence,
        Self::R15WormRetentionAndLegalHold,
        Self::R16InputBoundsAndResourceExhaustion,
        Self::R17SqlResponsibilityAndOracleParity,
        Self::R18GraphTenancyScalingAndIsolation,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Self::R01RawReceiptRetireFence => "R01",
            Self::R02DedupLedgerAndPartitionUniqueness => "R02",
            Self::R03DeliveryUnknownNoAutoResend => "R03",
            Self::R04LeaseFencingAndCasRollback => "R04",
            Self::R05TenantAndGraphIsolation => "R05",
            Self::R06AiPolicyAndRoleBoundary => "R06",
            Self::R07FormalSpecAndImplementationEquivalence => "R07",
            Self::R08IndependentAckStateAxes => "R08",
            Self::R09RelayAndConsumerIdempotence => "R09",
            Self::R10RegionalDisasterRecovery => "R10",
            Self::R11GraphWatermarkAndRebuild => "R11",
            Self::R12CapacityCellSizingAndAiQuota => "R12",
            Self::R13FeatureReadinessAndPreviewFallback => "R13",
            Self::R14CellMigrationDualFence => "R14",
            Self::R15WormRetentionAndLegalHold => "R15",
            Self::R16InputBoundsAndResourceExhaustion => "R16",
            Self::R17SqlResponsibilityAndOracleParity => "R17",
            Self::R18GraphTenancyScalingAndIsolation => "R18",
        }
    }

    pub fn severity(self) -> ReviewSeverity {
        match self {
            Self::R01RawReceiptRetireFence
            | Self::R02DedupLedgerAndPartitionUniqueness
            | Self::R03DeliveryUnknownNoAutoResend
            | Self::R04LeaseFencingAndCasRollback
            | Self::R05TenantAndGraphIsolation
            | Self::R06AiPolicyAndRoleBoundary
            | Self::R08IndependentAckStateAxes
            | Self::R09RelayAndConsumerIdempotence
            | Self::R14CellMigrationDualFence
            | Self::R15WormRetentionAndLegalHold => ReviewSeverity::P0,
            Self::R07FormalSpecAndImplementationEquivalence
            | Self::R10RegionalDisasterRecovery
            | Self::R11GraphWatermarkAndRebuild
            | Self::R12CapacityCellSizingAndAiQuota
            | Self::R13FeatureReadinessAndPreviewFallback
            | Self::R16InputBoundsAndResourceExhaustion
            | Self::R17SqlResponsibilityAndOracleParity => ReviewSeverity::P1,
            Self::R18GraphTenancyScalingAndIsolation => ReviewSeverity::P2,
        }
    }

    pub fn scope(self) -> RequirementScope {
        match self {
            Self::R10RegionalDisasterRecovery => RequirementScope::RegionalDrDependent,
            Self::R06AiPolicyAndRoleBoundary
            | Self::R11GraphWatermarkAndRebuild
            | Self::R13FeatureReadinessAndPreviewFallback
            | Self::R18GraphTenancyScalingAndIsolation => RequirementScope::P5GraphAiOptional,
            _ => RequirementScope::CoreEdiMandatory,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ReviewSeverity {
    P0,
    P1,
    P2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequirementScope {
    CoreEdiMandatory,
    P5GraphAiOptional,
    RegionalDrDependent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeploymentTopologyScope {
    /// Region-agnostic single-region primary deployment (e.g., East US 2, West Europe, UK South, Japan East).
    SingleRegionPrimary,
    /// Alias retained for Japan East single-region deployments and backward compatibility.
    SingleRegionJapanEast,
    /// Multi-region active/passive or active/active topology requiring verified R10 Regional DR evidence.
    RegionalDrRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationStatus {
    Verified,
    PendingExternalTarget,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegionalDrMeasurement {
    pub primary_region: String,
    pub recovery_region: String,
    pub recovery_region_ga_confirmed: bool,
    pub rpo_seconds: f64,
    pub rto_seconds: f64,
    pub four_system_reconciled: bool,
    pub source_egress_fenced: bool,
}

impl RegionalDrMeasurement {
    pub fn meets_objectives(&self) -> bool {
        let primary = self.primary_region.trim();
        let recovery = self.recovery_region.trim();
        !primary.is_empty()
            && !recovery.is_empty()
            && !primary.eq_ignore_ascii_case(recovery)
            && self.recovery_region_ga_confirmed
            && self.four_system_reconciled
            && self.source_egress_fenced
            && self.rpo_seconds >= 0.0
            && self.rpo_seconds <= REGIONAL_DR_MAX_RPO_SECONDS
            && self.rto_seconds > 0.0
            && self.rto_seconds <= REGIONAL_DR_MAX_RTO_SECONDS
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementEvidence {
    pub requirement: ReviewRequirementId,
    pub status: VerificationStatus,
    pub artifact_uri: String,
    pub artifact_sha256: String,
    pub verified_at_epoch_ms: u64,
    pub regional_dr: Option<RegionalDrMeasurement>,
}

impl RequirementEvidence {
    pub fn has_valid_digest(&self) -> bool {
        is_canonical_sha256(&self.artifact_sha256) && !self.artifact_uri.trim().is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StakeholderRole {
    Business,
    Security,
    Sre,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakeholderApproval {
    pub role: StakeholderRole,
    pub approver_principal_id: String,
    pub manifest_sha256: String,
    pub approved_at_epoch_ms: u64,
    pub approved_contract_and_cost: bool,
    pub approved_slo_and_error_budget: bool,
    pub approved_audit_and_worm_retention: bool,
    pub approved_recovery_and_dr_scope: bool,
}

impl StakeholderApproval {
    pub fn covers_all_domains(&self) -> bool {
        !self.approver_principal_id.trim().is_empty()
            && is_canonical_sha256(&self.manifest_sha256)
            && self.approved_contract_and_cost
            && self.approved_slo_and_error_budget
            && self.approved_audit_and_worm_retention
            && self.approved_recovery_and_dr_scope
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadinessBlockReason {
    MissingRequirementRecord(ReviewRequirementId),
    UnmetMandatoryRequirement {
        requirement: ReviewRequirementId,
        severity: ReviewSeverity,
        status: VerificationStatus,
    },
    InvalidEvidenceDigest(ReviewRequirementId),
    RegionalDrUnverified,
    InvalidRolloutPlan(RolloutPlanError),
    MissingStakeholderApproval(StakeholderRole),
    DuplicateStakeholderRole(StakeholderRole),
    ApprovalManifestMismatch {
        role: StakeholderRole,
        expected_sha256: String,
        actual_sha256: String,
    },
    ApprovalPredatesEvidence {
        role: StakeholderRole,
        approved_at_epoch_ms: u64,
        latest_evidence_epoch_ms: u64,
    },
    IncompleteDomainSignOff(StakeholderRole),
    DuplicateApproverPrincipal(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReleaseReadinessReport {
    rollout_plan: RolloutPlan,
    manifest_sha256: String,
    pub latest_evidence_epoch_ms: u64,
    pub regional_dr_covered: bool,
    pub p2_backlog_items: Vec<ReviewRequirementId>,
    block_reasons: Vec<ReadinessBlockReason>,
}

impl ReleaseReadinessReport {
    pub fn is_ready(&self) -> bool {
        self.block_reasons.is_empty()
    }

    pub fn block_reasons(&self) -> &[ReadinessBlockReason] {
        &self.block_reasons
    }

    pub fn rollout_plan(&self) -> &RolloutPlan {
        &self.rollout_plan
    }

    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }
}

#[derive(Clone, Debug, Default)]
pub struct TraceabilityMatrix {
    evidence: BTreeMap<ReviewRequirementId, RequirementEvidence>,
}

impl TraceabilityMatrix {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_evidence(&mut self, entry: RequirementEvidence) {
        self.evidence.insert(entry.requirement, entry);
    }

    pub fn get(&self, id: ReviewRequirementId) -> Option<&RequirementEvidence> {
        self.evidence.get(&id)
    }

    pub fn manifest_sha256(&self, plan: &RolloutPlan) -> String {
        let mut hasher = Sha256::new();
        // Versioned binary framing keeps arbitrary evidence strings and raw f64 bits unambiguous.
        hasher.update(b"edi-local:p6-readiness:v3\0");
        let topology = match plan.topology_scope {
            DeploymentTopologyScope::SingleRegionPrimary => 0,
            DeploymentTopologyScope::SingleRegionJapanEast => 1,
            DeploymentTopologyScope::RegionalDrRequired => 2,
        };
        hasher.update([topology, u8::from(plan.p5_graph_ai_enabled)]);
        hash_manifest_string(&mut hasher, &plan.target_sha256);
        hasher.update((plan.cells.len() as u64).to_be_bytes());
        for cell in &plan.cells {
            hash_manifest_string(&mut hasher, cell);
        }
        hash_manifest_string(&mut hasher, &plan.canary_cell);
        for bundle in [&plan.candidate_bundle, &plan.rollback_bundle] {
            hash_manifest_string(&mut hasher, &bundle.image_digest);
            hash_manifest_string(&mut hasher, &bundle.sbom_spdx_sha256);
            hash_manifest_string(&mut hasher, &bundle.slsa_provenance_sha256);
        }
        for threshold in [
            plan.thresholds.max_ingress_p99_ms,
            plan.thresholds.max_processing_p99_ms,
            plan.thresholds.max_error_budget_burn_rate_milli,
            plan.thresholds.min_canary_observation_ms,
        ] {
            hasher.update(threshold.to_be_bytes());
        }

        for id in ReviewRequirementId::ALL {
            hasher.update(id.code().as_bytes());
            let Some(ev) = self.evidence.get(&id) else {
                hasher.update([0]);
                continue;
            };
            let status = match ev.status {
                VerificationStatus::Verified => 0,
                VerificationStatus::PendingExternalTarget => 1,
                VerificationStatus::Failed => 2,
            };
            hasher.update([1, status]);
            hash_manifest_string(&mut hasher, &ev.artifact_uri);
            hash_manifest_string(&mut hasher, &ev.artifact_sha256);
            hasher.update(ev.verified_at_epoch_ms.to_be_bytes());

            let Some(dr) = &ev.regional_dr else {
                hasher.update([0]);
                continue;
            };
            hasher.update([1]);
            hash_manifest_string(&mut hasher, &dr.primary_region);
            hash_manifest_string(&mut hasher, &dr.recovery_region);
            hasher.update([u8::from(dr.recovery_region_ga_confirmed)]);
            hasher.update(dr.rpo_seconds.to_bits().to_be_bytes());
            hasher.update(dr.rto_seconds.to_bits().to_be_bytes());
            hasher.update([
                u8::from(dr.four_system_reconciled),
                u8::from(dr.source_egress_fenced),
            ]);
        }
        format!("{:x}", hasher.finalize())
    }

    pub fn evaluate_release_readiness(
        &self,
        plan: &RolloutPlan,
        approvals: &[StakeholderApproval],
    ) -> ReleaseReadinessReport {
        let mut block_reasons = Vec::new();
        let mut p2_backlog_items = Vec::new();
        let mut latest_evidence_epoch_ms = 0_u64;
        let mut regional_dr_covered = false;

        if let Err(error) = plan.validate() {
            block_reasons.push(ReadinessBlockReason::InvalidRolloutPlan(error));
        }

        for id in ReviewRequirementId::ALL {
            let severity = id.severity();
            let scope = id.scope();
            let required_for_release = match scope {
                RequirementScope::CoreEdiMandatory => {
                    matches!(severity, ReviewSeverity::P0 | ReviewSeverity::P1)
                }
                RequirementScope::P5GraphAiOptional => {
                    plan.p5_graph_ai_enabled
                        && matches!(severity, ReviewSeverity::P0 | ReviewSeverity::P1)
                }
                RequirementScope::RegionalDrDependent => {
                    plan.topology_scope == DeploymentTopologyScope::RegionalDrRequired
                }
            };

            if severity == ReviewSeverity::P2 {
                let is_verified = self.evidence.get(&id).is_some_and(|e| {
                    e.status == VerificationStatus::Verified && e.has_valid_digest()
                });
                if !is_verified {
                    p2_backlog_items.push(id);
                }
            }

            match self.evidence.get(&id) {
                None => {
                    if required_for_release {
                        block_reasons.push(ReadinessBlockReason::MissingRequirementRecord(id));
                    }
                }
                Some(entry) => {
                    if entry.status == VerificationStatus::Verified {
                        if !entry.has_valid_digest() {
                            if required_for_release {
                                block_reasons.push(ReadinessBlockReason::InvalidEvidenceDigest(id));
                            }
                        } else {
                            latest_evidence_epoch_ms =
                                latest_evidence_epoch_ms.max(entry.verified_at_epoch_ms);
                        }
                    } else if required_for_release {
                        block_reasons.push(ReadinessBlockReason::UnmetMandatoryRequirement {
                            requirement: id,
                            severity,
                            status: entry.status,
                        });
                    }

                    if id == ReviewRequirementId::R10RegionalDisasterRecovery {
                        let dr_ok = entry.status == VerificationStatus::Verified
                            && entry.has_valid_digest()
                            && entry
                                .regional_dr
                                .as_ref()
                                .is_some_and(RegionalDrMeasurement::meets_objectives);
                        regional_dr_covered = dr_ok;
                        if plan.topology_scope == DeploymentTopologyScope::RegionalDrRequired
                            && !dr_ok
                        {
                            block_reasons.push(ReadinessBlockReason::RegionalDrUnverified);
                        }
                    }
                }
            }
        }

        let manifest_sha256 = self.manifest_sha256(plan);
        let mut by_role: BTreeMap<StakeholderRole, &StakeholderApproval> = BTreeMap::new();
        let mut seen_principals: BTreeSet<String> = BTreeSet::new();

        for approval in approvals {
            let principal = approval.approver_principal_id.trim().to_ascii_lowercase();
            if !principal.is_empty() && !seen_principals.insert(principal.clone()) {
                block_reasons.push(ReadinessBlockReason::DuplicateApproverPrincipal(principal));
            }
            if by_role.insert(approval.role, approval).is_some() {
                block_reasons.push(ReadinessBlockReason::DuplicateStakeholderRole(
                    approval.role,
                ));
            }
        }

        for role in [
            StakeholderRole::Business,
            StakeholderRole::Security,
            StakeholderRole::Sre,
        ] {
            match by_role.get(&role) {
                None => block_reasons.push(ReadinessBlockReason::MissingStakeholderApproval(role)),
                Some(approval) => {
                    if !approval.covers_all_domains() {
                        block_reasons.push(ReadinessBlockReason::IncompleteDomainSignOff(role));
                    }
                    if approval.manifest_sha256 != manifest_sha256 {
                        block_reasons.push(ReadinessBlockReason::ApprovalManifestMismatch {
                            role,
                            expected_sha256: manifest_sha256.clone(),
                            actual_sha256: approval.manifest_sha256.clone(),
                        });
                    }
                    if approval.approved_at_epoch_ms <= latest_evidence_epoch_ms {
                        block_reasons.push(ReadinessBlockReason::ApprovalPredatesEvidence {
                            role,
                            approved_at_epoch_ms: approval.approved_at_epoch_ms,
                            latest_evidence_epoch_ms,
                        });
                    }
                }
            }
        }

        ReleaseReadinessReport {
            rollout_plan: plan.clone(),
            manifest_sha256,
            latest_evidence_epoch_ms,
            regional_dr_covered,
            p2_backlog_items,
            block_reasons,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedArtifactBundle {
    pub image_digest: String,
    pub sbom_spdx_sha256: String,
    pub slsa_provenance_sha256: String,
}

impl SignedArtifactBundle {
    pub fn is_valid(&self) -> bool {
        self.image_digest
            .strip_prefix("sha256:")
            .is_some_and(is_canonical_sha256)
            && is_canonical_sha256(&self.sbom_spdx_sha256)
            && is_canonical_sha256(&self.slsa_provenance_sha256)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardrailThresholds {
    pub max_ingress_p99_ms: u64,
    pub max_processing_p99_ms: u64,
    pub max_error_budget_burn_rate_milli: u64,
    pub min_canary_observation_ms: u64,
}

impl Default for GuardrailThresholds {
    fn default() -> Self {
        Self {
            max_ingress_p99_ms: 500,
            max_processing_p99_ms: 5_000,
            max_error_budget_burn_rate_milli: 1_000,
            min_canary_observation_ms: DEFAULT_MIN_CANARY_OBSERVATION_MS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutPlan {
    pub target_sha256: String,
    pub topology_scope: DeploymentTopologyScope,
    pub p5_graph_ai_enabled: bool,
    pub cells: BTreeSet<String>,
    pub canary_cell: String,
    pub candidate_bundle: SignedArtifactBundle,
    pub rollback_bundle: SignedArtifactBundle,
    pub thresholds: GuardrailThresholds,
}

impl RolloutPlan {
    pub fn validate(&self) -> Result<(), RolloutPlanError> {
        if !is_canonical_sha256(&self.target_sha256) {
            return Err(RolloutPlanError::InvalidTargetDigest);
        }
        if !self.cells.contains(&self.canary_cell) || self.cells.iter().any(|cell| !valid_key(cell))
        {
            return Err(RolloutPlanError::InvalidCells);
        }
        if !self.candidate_bundle.is_valid() {
            return Err(RolloutPlanError::InvalidCandidateBundle);
        }
        if !self.rollback_bundle.is_valid() {
            return Err(RolloutPlanError::InvalidRollbackBundle);
        }
        if self.candidate_bundle.image_digest == self.rollback_bundle.image_digest {
            return Err(RolloutPlanError::IdenticalCandidateAndRollbackDigest);
        }
        if self.thresholds.min_canary_observation_ms == 0 {
            return Err(RolloutPlanError::InvalidCanaryObservationDuration);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum RolloutPlanError {
    #[error("rollout target must have a lowercase SHA-256 fingerprint")]
    InvalidTargetDigest,
    #[error("rollout cells must have valid IDs and include the designated canary cell")]
    InvalidCells,
    #[error("candidate artifact bundle is invalid")]
    InvalidCandidateBundle,
    #[error("rollback artifact bundle is invalid")]
    InvalidRollbackBundle,
    #[error("candidate image digest must differ from rollback image digest")]
    IdenticalCandidateAndRollbackDigest,
    #[error("minimum canary observation duration must be positive")]
    InvalidCanaryObservationDuration,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellTelemetrySample {
    pub cell_id: String,
    pub window_start_epoch_ms: u64,
    pub window_end_epoch_ms: u64,
    pub ingress_p99_ms: u64,
    pub processing_p99_ms: u64,
    pub error_budget_burn_rate_milli: u64,
    pub duplicate_business_effects: u64,
    pub unknown_auto_resends: u64,
    pub audit_gaps_or_secret_leaks: u64,
    pub cross_tenant_or_fence_violations: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardrailBreach {
    IngressLatencyExceeded {
        cell_id: String,
        observed_ms: u64,
        limit_ms: u64,
    },
    ProcessingLatencyExceeded {
        cell_id: String,
        observed_ms: u64,
        limit_ms: u64,
    },
    ErrorBudgetBurnExceeded {
        cell_id: String,
        observed_milli: u64,
        limit_milli: u64,
    },
    DuplicateBusinessEffectDetected {
        cell_id: String,
        count: u64,
    },
    UnknownAutoResendDetected {
        cell_id: String,
        count: u64,
    },
    AuditGapOrSecretLeakDetected {
        cell_id: String,
        count: u64,
    },
    CrossTenantOrFenceViolationDetected {
        cell_id: String,
        count: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RolloutStage {
    Blocked,
    CanarySingleCell {
        canary_cell: String,
        started_at_epoch_ms: u64,
        observed_through_epoch_ms: u64,
        observed_healthy_ms: u64,
    },
    ExpandedMultiCell {
        active_cells: BTreeSet<String>,
    },
    FullProduction {
        active_cells: BTreeSet<String>,
    },
    HaltedAndRolledBack {
        breaches: Vec<GuardrailBreach>,
        rolled_back_to_digest: String,
        fenced_cells: BTreeSet<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum P6RolloutError {
    #[error("release readiness check has unmet mandatory requirements")]
    ReadinessNotMet,
    #[error("release readiness report is bound to a different rollout plan")]
    RolloutPlanMismatch,
    #[error("invalid rollout plan: {0}")]
    InvalidPlan(#[from] RolloutPlanError),
    #[error("invalid rollout transition from current stage")]
    InvalidStageTransition,
    #[error(
        "telemetry window [{start_ms}, {end_ms}) must have positive duration and end by receipt at {received_ms}"
    )]
    InvalidTelemetryWindow {
        start_ms: u64,
        end_ms: u64,
        received_ms: u64,
    },
    #[error("telemetry starts at {start_ms}, before canary activation at {started_at_ms}")]
    TelemetryPredatesCanary { start_ms: u64, started_at_ms: u64 },
    #[error(
        "healthy canary telemetry starts at {start_ms}, before observed cutoff {observed_through_ms}"
    )]
    OverlappingCanaryWindow {
        start_ms: u64,
        observed_through_ms: u64,
    },
    #[error(
        "canary observation window ({observed_ms} ms) is shorter than required ({required_ms} ms)"
    )]
    InsufficientCanaryObservation { observed_ms: u64, required_ms: u64 },
    #[error("unknown or inactive cell: {0}")]
    UnknownCell(String),
}

pub struct StagedRolloutController {
    plan: RolloutPlan,
    stage: RolloutStage,
}

impl StagedRolloutController {
    pub fn new(plan: RolloutPlan) -> Result<Self, P6RolloutError> {
        plan.validate()?;
        Ok(Self {
            plan,
            stage: RolloutStage::Blocked,
        })
    }

    pub fn stage(&self) -> &RolloutStage {
        &self.stage
    }

    pub fn active_image_digest(&self) -> &str {
        match &self.stage {
            RolloutStage::Blocked | RolloutStage::HaltedAndRolledBack { .. } => {
                &self.plan.rollback_bundle.image_digest
            }
            RolloutStage::CanarySingleCell { .. }
            | RolloutStage::ExpandedMultiCell { .. }
            | RolloutStage::FullProduction { .. } => &self.plan.candidate_bundle.image_digest,
        }
    }

    pub fn start_canary(
        &mut self,
        readiness: &ReleaseReadinessReport,
        started_at_epoch_ms: u64,
    ) -> Result<(), P6RolloutError> {
        if !readiness.is_ready() {
            return Err(P6RolloutError::ReadinessNotMet);
        }
        if readiness.rollout_plan() != &self.plan {
            return Err(P6RolloutError::RolloutPlanMismatch);
        }
        if !matches!(self.stage, RolloutStage::Blocked) {
            return Err(P6RolloutError::InvalidStageTransition);
        }
        self.stage = RolloutStage::CanarySingleCell {
            canary_cell: self.plan.canary_cell.clone(),
            started_at_epoch_ms,
            observed_through_epoch_ms: started_at_epoch_ms,
            observed_healthy_ms: 0,
        };
        Ok(())
    }

    pub fn ingest_telemetry(
        &mut self,
        sample: &CellTelemetrySample,
        received_at_epoch_ms: u64,
    ) -> Result<(), P6RolloutError> {
        let start = sample.window_start_epoch_ms;
        let end = sample.window_end_epoch_ms;
        match &self.stage {
            RolloutStage::CanarySingleCell {
                canary_cell,
                started_at_epoch_ms,
                ..
            } if *canary_cell == sample.cell_id => {
                if start < *started_at_epoch_ms {
                    return Err(P6RolloutError::TelemetryPredatesCanary {
                        start_ms: start,
                        started_at_ms: *started_at_epoch_ms,
                    });
                }
            }
            RolloutStage::ExpandedMultiCell { active_cells }
            | RolloutStage::FullProduction { active_cells }
                if active_cells.contains(&sample.cell_id) => {}
            RolloutStage::Blocked | RolloutStage::HaltedAndRolledBack { .. } => {
                return Err(P6RolloutError::InvalidStageTransition);
            }
            _ => return Err(P6RolloutError::UnknownCell(sample.cell_id.clone())),
        }
        if end <= start || end > received_at_epoch_ms {
            return Err(P6RolloutError::InvalidTelemetryWindow {
                start_ms: start,
                end_ms: end,
                received_ms: received_at_epoch_ms,
            });
        }
        let breaches = self.evaluate_sample(sample);
        if !breaches.is_empty() {
            let fenced_cells = match &self.stage {
                RolloutStage::CanarySingleCell { canary_cell, .. } => {
                    BTreeSet::from([canary_cell.clone()])
                }
                RolloutStage::ExpandedMultiCell { active_cells }
                | RolloutStage::FullProduction { active_cells } => active_cells.clone(),
                RolloutStage::Blocked | RolloutStage::HaltedAndRolledBack { .. } => {
                    return Err(P6RolloutError::InvalidStageTransition);
                }
            };
            self.stage = RolloutStage::HaltedAndRolledBack {
                breaches,
                rolled_back_to_digest: self.plan.rollback_bundle.image_digest.clone(),
                fenced_cells,
            };
            return Ok(());
        }

        if let RolloutStage::CanarySingleCell {
            observed_through_epoch_ms,
            observed_healthy_ms,
            ..
        } = &mut self.stage
        {
            if start < *observed_through_epoch_ms {
                return Err(P6RolloutError::OverlappingCanaryWindow {
                    start_ms: start,
                    observed_through_ms: *observed_through_epoch_ms,
                });
            }
            if start > *observed_through_epoch_ms {
                *observed_healthy_ms = 0;
            }
            *observed_healthy_ms += end - start;
            *observed_through_epoch_ms = end;
        }
        Ok(())
    }

    pub fn expand_cells(&mut self, next_cells: BTreeSet<String>) -> Result<(), P6RolloutError> {
        if next_cells.is_empty() || !next_cells.is_subset(&self.plan.cells) {
            return Err(P6RolloutError::InvalidStageTransition);
        }
        match &self.stage {
            RolloutStage::CanarySingleCell {
                canary_cell,
                observed_healthy_ms,
                ..
            } => {
                if *observed_healthy_ms < self.plan.thresholds.min_canary_observation_ms {
                    return Err(P6RolloutError::InsufficientCanaryObservation {
                        observed_ms: *observed_healthy_ms,
                        required_ms: self.plan.thresholds.min_canary_observation_ms,
                    });
                }
                let mut active_cells = BTreeSet::from([canary_cell.clone()]);
                active_cells.extend(next_cells);
                if active_cells.len() == self.plan.cells.len() {
                    self.stage = RolloutStage::FullProduction { active_cells };
                } else if active_cells.len() > 1 {
                    self.stage = RolloutStage::ExpandedMultiCell { active_cells };
                } else {
                    return Err(P6RolloutError::InvalidStageTransition);
                }
                Ok(())
            }
            RolloutStage::ExpandedMultiCell { active_cells } => {
                let mut combined = active_cells.clone();
                combined.extend(next_cells);
                if combined.len() == self.plan.cells.len() {
                    self.stage = RolloutStage::FullProduction {
                        active_cells: combined,
                    };
                } else {
                    self.stage = RolloutStage::ExpandedMultiCell {
                        active_cells: combined,
                    };
                }
                Ok(())
            }
            _ => Err(P6RolloutError::InvalidStageTransition),
        }
    }

    fn evaluate_sample(&self, sample: &CellTelemetrySample) -> Vec<GuardrailBreach> {
        let mut breaches = Vec::new();
        let thresholds = &self.plan.thresholds;
        if sample.ingress_p99_ms > thresholds.max_ingress_p99_ms {
            breaches.push(GuardrailBreach::IngressLatencyExceeded {
                cell_id: sample.cell_id.clone(),
                observed_ms: sample.ingress_p99_ms,
                limit_ms: thresholds.max_ingress_p99_ms,
            });
        }
        if sample.processing_p99_ms > thresholds.max_processing_p99_ms {
            breaches.push(GuardrailBreach::ProcessingLatencyExceeded {
                cell_id: sample.cell_id.clone(),
                observed_ms: sample.processing_p99_ms,
                limit_ms: thresholds.max_processing_p99_ms,
            });
        }
        if sample.error_budget_burn_rate_milli > thresholds.max_error_budget_burn_rate_milli {
            breaches.push(GuardrailBreach::ErrorBudgetBurnExceeded {
                cell_id: sample.cell_id.clone(),
                observed_milli: sample.error_budget_burn_rate_milli,
                limit_milli: thresholds.max_error_budget_burn_rate_milli,
            });
        }
        if sample.duplicate_business_effects > 0 {
            breaches.push(GuardrailBreach::DuplicateBusinessEffectDetected {
                cell_id: sample.cell_id.clone(),
                count: sample.duplicate_business_effects,
            });
        }
        if sample.unknown_auto_resends > 0 {
            breaches.push(GuardrailBreach::UnknownAutoResendDetected {
                cell_id: sample.cell_id.clone(),
                count: sample.unknown_auto_resends,
            });
        }
        if sample.audit_gaps_or_secret_leaks > 0 {
            breaches.push(GuardrailBreach::AuditGapOrSecretLeakDetected {
                cell_id: sample.cell_id.clone(),
                count: sample.audit_gaps_or_secret_leaks,
            });
        }
        if sample.cross_tenant_or_fence_violations > 0 {
            breaches.push(GuardrailBreach::CrossTenantOrFenceViolationDetected {
                cell_id: sample.cell_id.clone(),
                count: sample.cross_tenant_or_fence_violations,
            });
        }
        breaches
    }
}

fn hash_manifest_string(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

fn is_canonical_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANARY_START_MS: u64 = 1_700_000_020_000;

    fn sample_digest(byte: u8) -> String {
        format!("{:02x}", byte).repeat(32)
    }

    fn sample_bundle(image: u8, sbom: u8, provenance: u8) -> SignedArtifactBundle {
        SignedArtifactBundle {
            image_digest: format!("sha256:{}", sample_digest(image)),
            sbom_spdx_sha256: sample_digest(sbom),
            slsa_provenance_sha256: sample_digest(provenance),
        }
    }

    fn sample_plan(
        topology_scope: DeploymentTopologyScope,
        p5_graph_ai_enabled: bool,
    ) -> RolloutPlan {
        RolloutPlan {
            target_sha256: sample_digest(0x55),
            topology_scope,
            p5_graph_ai_enabled,
            cells: BTreeSet::from([
                "cell-je-01".to_owned(),
                "cell-je-02".to_owned(),
                "cell-je-03".to_owned(),
            ]),
            canary_cell: "cell-je-01".to_owned(),
            candidate_bundle: sample_bundle(0x11, 0x22, 0x33),
            rollback_bundle: sample_bundle(0x99, 0x88, 0x77),
            thresholds: GuardrailThresholds::default(),
        }
    }

    fn populate_verified_matrix(include_r10_dr: bool) -> TraceabilityMatrix {
        let mut matrix = TraceabilityMatrix::new();
        for (idx, req) in ReviewRequirementId::ALL.into_iter().enumerate() {
            if req == ReviewRequirementId::R10RegionalDisasterRecovery && !include_r10_dr {
                matrix.record_evidence(RequirementEvidence {
                    requirement: req,
                    status: VerificationStatus::PendingExternalTarget,
                    artifact_uri: "pending://japanwest-ga".to_owned(),
                    artifact_sha256: sample_digest(0xaa),
                    verified_at_epoch_ms: 1_700_000_000_000,
                    regional_dr: None,
                });
                continue;
            }
            if req == ReviewRequirementId::R18GraphTenancyScalingAndIsolation {
                // Keep P2 item in backlog to verify P2 items are tracked without blocking P0/P1 readiness
                matrix.record_evidence(RequirementEvidence {
                    requirement: req,
                    status: VerificationStatus::PendingExternalTarget,
                    artifact_uri: "backlog://r18-scaling".to_owned(),
                    artifact_sha256: sample_digest(0xbb),
                    verified_at_epoch_ms: 1_700_000_000_000,
                    regional_dr: None,
                });
                continue;
            }
            let regional_dr =
                (req == ReviewRequirementId::R10RegionalDisasterRecovery).then(|| {
                    RegionalDrMeasurement {
                        primary_region: "japaneast".to_owned(),
                        recovery_region: "japanwest".to_owned(),
                        recovery_region_ga_confirmed: true,
                        rpo_seconds: 420.0,
                        rto_seconds: 5_400.0,
                        four_system_reconciled: true,
                        source_egress_fenced: true,
                    }
                });
            matrix.record_evidence(RequirementEvidence {
                requirement: req,
                status: VerificationStatus::Verified,
                artifact_uri: format!("evidence://{}.json", req.code()),
                artifact_sha256: sample_digest((idx as u8) + 1),
                verified_at_epoch_ms: 1_700_000_000_000 + (idx as u64) * 100,
                regional_dr,
            });
        }
        matrix
    }

    fn valid_approvals(
        manifest_sha256: &str,
        approved_at_epoch_ms: u64,
    ) -> Vec<StakeholderApproval> {
        vec![
            StakeholderApproval {
                role: StakeholderRole::Business,
                approver_principal_id: "00000000-0000-0000-0000-000000000101".to_owned(),
                manifest_sha256: manifest_sha256.to_owned(),
                approved_at_epoch_ms,
                approved_contract_and_cost: true,
                approved_slo_and_error_budget: true,
                approved_audit_and_worm_retention: true,
                approved_recovery_and_dr_scope: true,
            },
            StakeholderApproval {
                role: StakeholderRole::Security,
                approver_principal_id: "00000000-0000-0000-0000-000000000202".to_owned(),
                manifest_sha256: manifest_sha256.to_owned(),
                approved_at_epoch_ms,
                approved_contract_and_cost: true,
                approved_slo_and_error_budget: true,
                approved_audit_and_worm_retention: true,
                approved_recovery_and_dr_scope: true,
            },
            StakeholderApproval {
                role: StakeholderRole::Sre,
                approver_principal_id: "00000000-0000-0000-0000-000000000303".to_owned(),
                manifest_sha256: manifest_sha256.to_owned(),
                approved_at_epoch_ms,
                approved_contract_and_cost: true,
                approved_slo_and_error_budget: true,
                approved_audit_and_worm_retention: true,
                approved_recovery_and_dr_scope: true,
            },
        ]
    }

    fn approvals_for(matrix: &TraceabilityMatrix, plan: &RolloutPlan) -> Vec<StakeholderApproval> {
        valid_approvals(&matrix.manifest_sha256(plan), 1_700_000_010_000)
    }

    #[test]
    fn regional_dr_requires_distinct_region_identifiers() {
        let mut matrix = populate_verified_matrix(true);
        let plan = sample_plan(DeploymentTopologyScope::RegionalDrRequired, true);
        let mut evidence = matrix
            .get(ReviewRequirementId::R10RegionalDisasterRecovery)
            .unwrap()
            .clone();
        evidence.regional_dr.as_mut().unwrap().recovery_region = " JAPANEAST\u{2007}".to_owned();
        matrix.record_evidence(evidence);
        let report = matrix.evaluate_release_readiness(&plan, &approvals_for(&matrix, &plan));
        assert!(!report.regional_dr_covered);
        assert_eq!(
            report.block_reasons(),
            [ReadinessBlockReason::RegionalDrUnverified]
        );
    }

    fn assert_manifest_mismatches(
        report: &ReleaseReadinessReport,
        approvals: &[StakeholderApproval],
    ) {
        let expected: Vec<_> = approvals
            .iter()
            .map(|approval| ReadinessBlockReason::ApprovalManifestMismatch {
                role: approval.role,
                expected_sha256: report.manifest_sha256().to_owned(),
                actual_sha256: approval.manifest_sha256.clone(),
            })
            .collect();
        assert_eq!(report.block_reasons(), expected);
    }

    #[test]
    fn blocks_unmet_p0_p1_and_regional_dr_when_required_while_allowing_approved_single_region() {
        let matrix = populate_verified_matrix(false);
        let primary = sample_plan(DeploymentTopologyScope::SingleRegionPrimary, true);
        let japan_east = sample_plan(DeploymentTopologyScope::SingleRegionJapanEast, true);
        let regional = sample_plan(DeploymentTopologyScope::RegionalDrRequired, true);

        // Single-region primary scope (region-agnostic: US/EU/UK/APAC) and Japan East alias both pass when all P0/P1 (except R10) are verified
        let primary_region_report =
            matrix.evaluate_release_readiness(&primary, &approvals_for(&matrix, &primary));
        assert!(primary_region_report.is_ready());
        assert!(!primary_region_report.regional_dr_covered);

        let single_region_report =
            matrix.evaluate_release_readiness(&japan_east, &approvals_for(&matrix, &japan_east));
        assert!(single_region_report.is_ready());
        assert!(!single_region_report.regional_dr_covered);
        assert_eq!(
            single_region_report.p2_backlog_items,
            vec![ReviewRequirementId::R18GraphTenancyScalingAndIsolation]
        );

        // Regional-DR-required scope is strictly blocked because R10 is PendingExternalTarget
        let regional_dr_report =
            matrix.evaluate_release_readiness(&regional, &approvals_for(&matrix, &regional));
        assert!(!regional_dr_report.is_ready());
        assert!(
            regional_dr_report
                .block_reasons()
                .contains(&ReadinessBlockReason::RegionalDrUnverified)
        );

        // If a P0 requirement (e.g., R15 WORM retention) is pending, even single-region is blocked
        let mut incomplete_matrix = matrix;
        incomplete_matrix.record_evidence(RequirementEvidence {
            requirement: ReviewRequirementId::R15WormRetentionAndLegalHold,
            status: VerificationStatus::PendingExternalTarget,
            artifact_uri: "pending://worm-prod".to_owned(),
            artifact_sha256: sample_digest(0xcc),
            verified_at_epoch_ms: 1_700_000_005_000,
            regional_dr: None,
        });
        let blocked_report = incomplete_matrix.evaluate_release_readiness(
            &japan_east,
            &approvals_for(&incomplete_matrix, &japan_east),
        );
        assert!(!blocked_report.is_ready());
        assert!(blocked_report.block_reasons().contains(
            &ReadinessBlockReason::UnmetMandatoryRequirement {
                requirement: ReviewRequirementId::R15WormRetentionAndLegalHold,
                severity: ReviewSeverity::P0,
                status: VerificationStatus::PendingExternalTarget,
            }
        ));
    }

    fn assert_plan_replay_blocked(
        approved: &RolloutPlan,
        changed_plans: impl IntoIterator<Item = RolloutPlan>,
    ) {
        let matrix = populate_verified_matrix(true);
        let approvals = approvals_for(&matrix, approved);
        let ready_report = matrix.evaluate_release_readiness(approved, &approvals);
        assert!(ready_report.is_ready());

        for changed in changed_plans {
            let report = matrix.evaluate_release_readiness(&changed, &approvals);
            assert_manifest_mismatches(&report, &approvals);
            let rollback_digest = changed.rollback_bundle.image_digest.clone();
            let mut controller = StagedRolloutController::new(changed).unwrap();
            assert_eq!(
                controller.start_canary(&ready_report, CANARY_START_MS),
                Err(P6RolloutError::RolloutPlanMismatch)
            );
            assert_eq!(controller.stage(), &RolloutStage::Blocked);
            assert_eq!(controller.active_image_digest(), rollback_digest);
        }
    }

    #[test]
    fn rejects_approval_replay_across_topology_and_p5_scope() {
        let plan = sample_plan(DeploymentTopologyScope::SingleRegionPrimary, false);
        assert_plan_replay_blocked(
            &plan,
            [
                RolloutPlan {
                    topology_scope: DeploymentTopologyScope::SingleRegionJapanEast,
                    ..plan.clone()
                },
                RolloutPlan {
                    topology_scope: DeploymentTopologyScope::RegionalDrRequired,
                    ..plan.clone()
                },
                RolloutPlan {
                    p5_graph_ai_enabled: true,
                    ..plan.clone()
                },
            ],
        );
    }

    #[test]
    fn rejects_approvals_for_changed_or_missing_regional_dr_measurements() {
        let matrix = populate_verified_matrix(true);
        let plan = sample_plan(DeploymentTopologyScope::RegionalDrRequired, true);
        let r10 = matrix
            .get(ReviewRequirementId::R10RegionalDisasterRecovery)
            .unwrap();
        let dr = r10.regional_dr.as_ref().unwrap();

        for regional_dr in [
            None,
            Some(RegionalDrMeasurement {
                primary_region: "eastus2".to_owned(),
                ..dr.clone()
            }),
            Some(RegionalDrMeasurement {
                recovery_region: "westus2".to_owned(),
                ..dr.clone()
            }),
            Some(RegionalDrMeasurement {
                recovery_region_ga_confirmed: false,
                ..dr.clone()
            }),
            Some(RegionalDrMeasurement {
                rpo_seconds: dr.rpo_seconds + 1.0,
                ..dr.clone()
            }),
            Some(RegionalDrMeasurement {
                rto_seconds: dr.rto_seconds + 1.0,
                ..dr.clone()
            }),
            Some(RegionalDrMeasurement {
                four_system_reconciled: false,
                ..dr.clone()
            }),
            Some(RegionalDrMeasurement {
                source_egress_fenced: false,
                ..dr.clone()
            }),
        ] {
            let mut prior_matrix = matrix.clone();
            prior_matrix.record_evidence(RequirementEvidence {
                regional_dr,
                ..r10.clone()
            });
            let approvals = approvals_for(&prior_matrix, &plan);
            let report = matrix.evaluate_release_readiness(&plan, &approvals);
            assert!(report.regional_dr_covered);
            assert_manifest_mismatches(&report, &approvals);
        }
    }

    #[test]
    fn rejects_approval_and_report_replay_for_either_bundle() {
        let plan = sample_plan(DeploymentTopologyScope::SingleRegionPrimary, true);
        let candidate_changes = [
            sample_bundle(0x44, 0x22, 0x33),
            sample_bundle(0x11, 0x44, 0x33),
            sample_bundle(0x11, 0x22, 0x44),
        ]
        .map(|candidate_bundle| RolloutPlan {
            candidate_bundle,
            ..plan.clone()
        });
        let rollback_changes = [
            sample_bundle(0x44, 0x88, 0x77),
            sample_bundle(0x99, 0x44, 0x77),
            sample_bundle(0x99, 0x88, 0x44),
        ]
        .map(|rollback_bundle| RolloutPlan {
            rollback_bundle,
            ..plan.clone()
        });
        assert_plan_replay_blocked(&plan, candidate_changes.into_iter().chain(rollback_changes));
    }

    #[test]
    fn rejects_approval_and_report_replay_after_target_cell_or_threshold_changes() {
        let plan = sample_plan(DeploymentTopologyScope::SingleRegionPrimary, true);
        let mut fewer_cells = plan.cells.clone();
        fewer_cells.remove("cell-je-03");
        let target_changes = [
            RolloutPlan {
                target_sha256: sample_digest(0x44),
                ..plan.clone()
            },
            RolloutPlan {
                cells: fewer_cells,
                ..plan.clone()
            },
            RolloutPlan {
                canary_cell: "cell-je-02".to_owned(),
                ..plan.clone()
            },
        ];
        let threshold_changes = [
            GuardrailThresholds {
                max_ingress_p99_ms: 501,
                ..plan.thresholds.clone()
            },
            GuardrailThresholds {
                max_processing_p99_ms: 5_001,
                ..plan.thresholds.clone()
            },
            GuardrailThresholds {
                max_error_budget_burn_rate_milli: 1_001,
                ..plan.thresholds.clone()
            },
            GuardrailThresholds {
                min_canary_observation_ms: 1,
                ..plan.thresholds.clone()
            },
        ]
        .map(|thresholds| RolloutPlan {
            thresholds,
            ..plan.clone()
        });
        assert_plan_replay_blocked(&plan, target_changes.into_iter().chain(threshold_changes));
    }

    #[test]
    fn blocks_invalid_rollout_plans_even_with_matching_approvals() {
        let matrix = populate_verified_matrix(true);
        let plan = sample_plan(DeploymentTopologyScope::SingleRegionPrimary, true);
        let mut invalid_candidate = plan.clone();
        invalid_candidate.candidate_bundle.sbom_spdx_sha256 = "not-a-sha256".to_owned();
        let mut invalid_target = plan.clone();
        invalid_target.target_sha256 = sample_digest(0xAA).to_uppercase();
        let mut unknown_canary = plan.clone();
        unknown_canary.canary_cell = "cell-not-in-plan".to_owned();
        let mut invalid_cell = plan.clone();
        invalid_cell.cells.insert(" bad cell ".to_owned());
        let mut invalid_rollback = plan.clone();
        invalid_rollback.rollback_bundle = invalid_candidate.candidate_bundle.clone();
        let mut same_image = plan.clone();
        same_image.rollback_bundle.image_digest = plan.candidate_bundle.image_digest.clone();
        let mut no_observation = plan;
        no_observation.thresholds.min_canary_observation_ms = 0;
        for (invalid, error) in [
            (invalid_candidate, RolloutPlanError::InvalidCandidateBundle),
            (invalid_target, RolloutPlanError::InvalidTargetDigest),
            (unknown_canary, RolloutPlanError::InvalidCells),
            (invalid_cell, RolloutPlanError::InvalidCells),
            (invalid_rollback, RolloutPlanError::InvalidRollbackBundle),
            (
                same_image,
                RolloutPlanError::IdenticalCandidateAndRollbackDigest,
            ),
            (
                no_observation,
                RolloutPlanError::InvalidCanaryObservationDuration,
            ),
        ] {
            let report =
                matrix.evaluate_release_readiness(&invalid, &approvals_for(&matrix, &invalid));
            assert_eq!(
                report.block_reasons(),
                &[ReadinessBlockReason::InvalidRolloutPlan(error)]
            );
            assert!(matches!(
                StagedRolloutController::new(invalid),
                Err(P6RolloutError::InvalidPlan(actual)) if actual == error
            ));
        }
    }

    #[test]
    fn approvals_must_be_strictly_later_than_the_latest_verified_evidence() {
        let matrix = populate_verified_matrix(true);
        let plan = sample_plan(DeploymentTopologyScope::RegionalDrRequired, true);
        let unsigned_report = matrix.evaluate_release_readiness(&plan, &[]);
        let latest = unsigned_report.latest_evidence_epoch_ms;
        let mut approvals = valid_approvals(unsigned_report.manifest_sha256(), latest);
        let report = matrix.evaluate_release_readiness(&plan, &approvals);
        let expected: Vec<_> = approvals
            .iter()
            .map(|approval| ReadinessBlockReason::ApprovalPredatesEvidence {
                role: approval.role,
                approved_at_epoch_ms: latest,
                latest_evidence_epoch_ms: latest,
            })
            .collect();
        assert_eq!(report.block_reasons(), expected);

        for approval in &mut approvals {
            approval.approved_at_epoch_ms += 1;
        }
        assert!(
            matrix
                .evaluate_release_readiness(&plan, &approvals)
                .is_ready()
        );
    }

    fn healthy_window(cell: &str, start: u64, end: u64) -> CellTelemetrySample {
        CellTelemetrySample {
            cell_id: cell.to_owned(),
            window_start_epoch_ms: CANARY_START_MS + start,
            window_end_epoch_ms: CANARY_START_MS + end,
            ingress_p99_ms: 210,
            processing_p99_ms: 1_450,
            error_budget_burn_rate_milli: 250,
            duplicate_business_effects: 0,
            unknown_auto_resends: 0,
            audit_gaps_or_secret_leaks: 0,
            cross_tenant_or_fence_violations: 0,
        }
    }

    #[test]
    fn rejects_invalid_windows_and_requires_new_contiguous_coverage_after_gap() {
        let plan = sample_plan(DeploymentTopologyScope::SingleRegionPrimary, false);
        let matrix = populate_verified_matrix(false);
        let readiness = matrix.evaluate_release_readiness(&plan, &approvals_for(&matrix, &plan));
        let additional_cells = BTreeSet::from(["cell-je-02".to_owned()]);
        let mut controller = StagedRolloutController::new(plan).expect("valid controller");
        controller
            .start_canary(&readiness, CANARY_START_MS)
            .expect("canary starts");

        let first = healthy_window("cell-je-01", 0, 1_800_000);
        controller
            .ingest_telemetry(&first, first.window_end_epoch_ms)
            .expect("first half-window");
        let overlap = healthy_window("cell-je-01", 900_000, 2_700_000);
        assert_eq!(
            controller.ingest_telemetry(&overlap, overlap.window_end_epoch_ms),
            Err(P6RolloutError::OverlappingCanaryWindow {
                start_ms: overlap.window_start_epoch_ms,
                observed_through_ms: first.window_end_epoch_ms,
            })
        );
        let mut too_early = first.clone();
        too_early.window_start_epoch_ms -= 1;
        assert_eq!(
            controller.ingest_telemetry(&too_early, first.window_end_epoch_ms),
            Err(P6RolloutError::TelemetryPredatesCanary {
                start_ms: too_early.window_start_epoch_ms,
                started_at_ms: CANARY_START_MS,
            })
        );
        let future = healthy_window("cell-je-01", 1_800_000, 3_600_000);
        let empty = healthy_window("cell-je-01", 1_800_000, 1_800_000);
        for (invalid, received_at) in [
            (future, first.window_end_epoch_ms),
            (empty, first.window_end_epoch_ms),
        ] {
            assert_eq!(
                controller.ingest_telemetry(&invalid, received_at),
                Err(P6RolloutError::InvalidTelemetryWindow {
                    start_ms: invalid.window_start_epoch_ms,
                    end_ms: invalid.window_end_epoch_ms,
                    received_ms: received_at,
                })
            );
        }

        let after_gap = healthy_window("cell-je-01", 1_800_001, 3_600_001);
        controller
            .ingest_telemetry(&after_gap, after_gap.window_end_epoch_ms)
            .expect("begin a new continuous window");
        assert_eq!(
            controller.expand_cells(additional_cells.clone()),
            Err(P6RolloutError::InsufficientCanaryObservation {
                observed_ms: 1_800_000,
                required_ms: 3_600_000,
            })
        );
        let contiguous = healthy_window("cell-je-01", 3_600_001, 5_400_001);
        controller
            .ingest_telemetry(&contiguous, contiguous.window_end_epoch_ms)
            .expect("complete the new continuous window");
        controller
            .expand_cells(additional_cells)
            .expect("contiguous 60-minute observation allows expansion");
    }

    #[test]
    fn enforces_staged_single_cell_canary_promotion_and_auto_rollback_on_threshold_breach() {
        let matrix = populate_verified_matrix(true);
        let plan = sample_plan(DeploymentTopologyScope::RegionalDrRequired, true);
        let readiness = matrix.evaluate_release_readiness(&plan, &approvals_for(&matrix, &plan));
        assert!(readiness.is_ready());
        assert!(readiness.regional_dr_covered);

        let candidate_digest = plan.candidate_bundle.image_digest.clone();
        let rollback_digest = plan.rollback_bundle.image_digest.clone();
        let mut controller = StagedRolloutController::new(plan).expect("valid controller");

        // Cannot expand cells before starting canary
        assert_eq!(
            controller.expand_cells(BTreeSet::from(["cell-je-02".to_owned()])),
            Err(P6RolloutError::InvalidStageTransition)
        );
        let mut breach = healthy_window("cell-je-02", 0, 60_000);
        breach.ingress_p99_ms = 680;
        breach.error_budget_burn_rate_milli = 1_800;
        breach.unknown_auto_resends = 1;
        assert_eq!(
            controller.ingest_telemetry(&breach, breach.window_end_epoch_ms),
            Err(P6RolloutError::InvalidStageTransition)
        );

        controller
            .start_canary(&readiness, CANARY_START_MS)
            .expect("canary starts");
        assert_eq!(controller.active_image_digest(), candidate_digest);
        assert_eq!(
            controller.ingest_telemetry(&breach, breach.window_end_epoch_ms),
            Err(P6RolloutError::UnknownCell(breach.cell_id.clone()))
        );

        // Partial observation window (30 min < 60 min required) blocks expansion
        let first = healthy_window("cell-je-01", 0, 1_800_000);
        controller
            .ingest_telemetry(&first, first.window_end_epoch_ms)
            .expect("healthy sample");
        assert!(matches!(
            controller.expand_cells(BTreeSet::from(["cell-je-02".to_owned()])),
            Err(P6RolloutError::InsufficientCanaryObservation { .. })
        ));

        // Complete the 60-minute canary window and expand to cell-je-02
        let second = healthy_window("cell-je-01", 1_800_000, 3_600_000);
        controller
            .ingest_telemetry(&second, second.window_end_epoch_ms)
            .expect("second healthy sample");
        let canary = controller.stage().clone();
        assert_eq!(
            controller.expand_cells(BTreeSet::from(["cell-je-01".to_owned()])),
            Err(P6RolloutError::InvalidStageTransition)
        );
        assert_eq!(controller.stage(), &canary);
        controller
            .expand_cells(BTreeSet::from(["cell-je-02".to_owned()]))
            .expect("expand to multi-cell");
        assert!(matches!(
            controller.stage(),
            RolloutStage::ExpandedMultiCell { active_cells } if active_cells.len() == 2
        ));

        // Inject threshold deviation on cell-je-02 -> immediate halt, fence, and rollback to known-good digest
        breach.window_start_epoch_ms += 3_600_000;
        breach.window_end_epoch_ms += 3_600_000;
        let inactive = CellTelemetrySample {
            cell_id: "cell-je-03".to_owned(),
            ..breach.clone()
        };
        assert_eq!(
            controller.ingest_telemetry(&inactive, inactive.window_end_epoch_ms),
            Err(P6RolloutError::UnknownCell(inactive.cell_id.clone()))
        );
        controller
            .ingest_telemetry(&breach, breach.window_end_epoch_ms)
            .expect("breach handled");

        assert_eq!(controller.active_image_digest(), rollback_digest);
        match controller.stage() {
            RolloutStage::HaltedAndRolledBack {
                breaches,
                rolled_back_to_digest,
                fenced_cells,
            } => {
                assert_eq!(rolled_back_to_digest, &rollback_digest);
                assert_eq!(fenced_cells.len(), 2);
                assert_eq!(breaches.len(), 3);
            }
            other => panic!("expected HaltedAndRolledBack, got {other:?}"),
        }
        let halted = controller.stage().clone();
        breach.unknown_auto_resends = 2;
        assert_eq!(
            controller.ingest_telemetry(&breach, breach.window_end_epoch_ms),
            Err(P6RolloutError::InvalidStageTransition)
        );
        assert_eq!(controller.stage(), &halted);
    }
}
