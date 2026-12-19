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
        !self.primary_region.trim().is_empty()
            && !self.recovery_region.trim().is_empty()
            && self.primary_region != self.recovery_region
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
    InvalidCandidateBundle,
    MissingStakeholderApproval(StakeholderRole),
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseReadinessReport {
    pub topology_scope: DeploymentTopologyScope,
    pub p5_graph_ai_enabled: bool,
    pub candidate_bundle: SignedArtifactBundle,
    pub manifest_sha256: String,
    pub latest_evidence_epoch_ms: u64,
    pub regional_dr_covered: bool,
    pub p2_backlog_items: Vec<ReviewRequirementId>,
    pub block_reasons: Vec<ReadinessBlockReason>,
}

impl ReleaseReadinessReport {
    pub fn is_ready(&self) -> bool {
        self.block_reasons.is_empty()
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

    pub fn manifest_sha256(
        &self,
        topology_scope: DeploymentTopologyScope,
        p5_graph_ai_enabled: bool,
        candidate_bundle: &SignedArtifactBundle,
    ) -> String {
        let mut hasher = Sha256::new();
        // Versioned binary framing keeps arbitrary evidence strings and raw f64 bits unambiguous.
        hasher.update(b"edi-local:p6-readiness:v2\0");
        let topology = match topology_scope {
            DeploymentTopologyScope::SingleRegionPrimary => 0,
            DeploymentTopologyScope::SingleRegionJapanEast => 1,
            DeploymentTopologyScope::RegionalDrRequired => 2,
        };
        hasher.update([topology, u8::from(p5_graph_ai_enabled)]);
        hash_manifest_string(&mut hasher, &candidate_bundle.image_digest);
        hash_manifest_string(&mut hasher, &candidate_bundle.sbom_spdx_sha256);
        hash_manifest_string(&mut hasher, &candidate_bundle.slsa_provenance_sha256);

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
        topology_scope: DeploymentTopologyScope,
        p5_graph_ai_enabled: bool,
        candidate_bundle: &SignedArtifactBundle,
        approvals: &[StakeholderApproval],
    ) -> ReleaseReadinessReport {
        let mut block_reasons = Vec::new();
        let mut p2_backlog_items = Vec::new();
        let mut latest_evidence_epoch_ms = 0_u64;
        let mut regional_dr_covered = false;

        if !candidate_bundle.is_valid() {
            block_reasons.push(ReadinessBlockReason::InvalidCandidateBundle);
        }

        for id in ReviewRequirementId::ALL {
            let severity = id.severity();
            let scope = id.scope();
            let required_for_release = match scope {
                RequirementScope::CoreEdiMandatory => {
                    matches!(severity, ReviewSeverity::P0 | ReviewSeverity::P1)
                }
                RequirementScope::P5GraphAiOptional => {
                    p5_graph_ai_enabled
                        && matches!(severity, ReviewSeverity::P0 | ReviewSeverity::P1)
                }
                RequirementScope::RegionalDrDependent => {
                    topology_scope == DeploymentTopologyScope::RegionalDrRequired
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
                        if topology_scope == DeploymentTopologyScope::RegionalDrRequired && !dr_ok {
                            block_reasons.push(ReadinessBlockReason::RegionalDrUnverified);
                        }
                    }
                }
            }
        }

        let manifest_sha256 =
            self.manifest_sha256(topology_scope, p5_graph_ai_enabled, candidate_bundle);
        let mut by_role: BTreeMap<StakeholderRole, &StakeholderApproval> = BTreeMap::new();
        let mut seen_principals: BTreeSet<String> = BTreeSet::new();

        for approval in approvals {
            let principal = approval.approver_principal_id.trim().to_owned();
            if !principal.is_empty() && !seen_principals.insert(principal.clone()) {
                block_reasons.push(ReadinessBlockReason::DuplicateApproverPrincipal(principal));
            }
            by_role.insert(approval.role, approval);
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
            topology_scope,
            p5_graph_ai_enabled,
            candidate_bundle: candidate_bundle.clone(),
            manifest_sha256,
            latest_evidence_epoch_ms,
            regional_dr_covered,
            p2_backlog_items,
            block_reasons,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    #[error("release readiness report is bound to a different candidate artifact bundle")]
    CandidateBundleMismatch,
    #[error("candidate or rollback artifact bundle is invalid")]
    InvalidArtifactBundle,
    #[error("candidate image digest must differ from rollback image digest")]
    IdenticalCandidateAndRollbackDigest,
    #[error("minimum canary observation duration must be positive")]
    InvalidCanaryObservationDuration,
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
    all_cells: BTreeSet<String>,
    thresholds: GuardrailThresholds,
    candidate_bundle: SignedArtifactBundle,
    rollback_bundle: SignedArtifactBundle,
    stage: RolloutStage,
}

impl StagedRolloutController {
    pub fn new(
        all_cells: BTreeSet<String>,
        thresholds: GuardrailThresholds,
        candidate_bundle: SignedArtifactBundle,
        rollback_bundle: SignedArtifactBundle,
    ) -> Result<Self, P6RolloutError> {
        if all_cells.is_empty() || !candidate_bundle.is_valid() || !rollback_bundle.is_valid() {
            return Err(P6RolloutError::InvalidArtifactBundle);
        }
        if candidate_bundle.image_digest == rollback_bundle.image_digest {
            return Err(P6RolloutError::IdenticalCandidateAndRollbackDigest);
        }
        if thresholds.min_canary_observation_ms == 0 {
            return Err(P6RolloutError::InvalidCanaryObservationDuration);
        }
        Ok(Self {
            all_cells,
            thresholds,
            candidate_bundle,
            rollback_bundle,
            stage: RolloutStage::Blocked,
        })
    }

    pub fn stage(&self) -> &RolloutStage {
        &self.stage
    }

    pub fn active_image_digest(&self) -> &str {
        match &self.stage {
            RolloutStage::Blocked | RolloutStage::HaltedAndRolledBack { .. } => {
                &self.rollback_bundle.image_digest
            }
            RolloutStage::CanarySingleCell { .. }
            | RolloutStage::ExpandedMultiCell { .. }
            | RolloutStage::FullProduction { .. } => &self.candidate_bundle.image_digest,
        }
    }

    pub fn start_canary(
        &mut self,
        readiness: &ReleaseReadinessReport,
        canary_cell: &str,
        started_at_epoch_ms: u64,
    ) -> Result<(), P6RolloutError> {
        if !readiness.is_ready() {
            return Err(P6RolloutError::ReadinessNotMet);
        }
        if readiness.candidate_bundle != self.candidate_bundle {
            return Err(P6RolloutError::CandidateBundleMismatch);
        }
        if !matches!(self.stage, RolloutStage::Blocked) {
            return Err(P6RolloutError::InvalidStageTransition);
        }
        if !self.all_cells.contains(canary_cell) {
            return Err(P6RolloutError::UnknownCell(canary_cell.to_owned()));
        }
        self.stage = RolloutStage::CanarySingleCell {
            canary_cell: canary_cell.to_owned(),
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
                rolled_back_to_digest: self.rollback_bundle.image_digest.clone(),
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
        if next_cells.is_empty() || !next_cells.is_subset(&self.all_cells) {
            return Err(P6RolloutError::InvalidStageTransition);
        }
        match &self.stage {
            RolloutStage::CanarySingleCell {
                canary_cell,
                observed_healthy_ms,
                ..
            } => {
                if *observed_healthy_ms < self.thresholds.min_canary_observation_ms {
                    return Err(P6RolloutError::InsufficientCanaryObservation {
                        observed_ms: *observed_healthy_ms,
                        required_ms: self.thresholds.min_canary_observation_ms,
                    });
                }
                let mut active_cells = BTreeSet::from([canary_cell.clone()]);
                active_cells.extend(next_cells);
                if active_cells.len() == self.all_cells.len() {
                    self.stage = RolloutStage::FullProduction { active_cells };
                } else {
                    self.stage = RolloutStage::ExpandedMultiCell { active_cells };
                }
                Ok(())
            }
            RolloutStage::ExpandedMultiCell { active_cells } => {
                let mut combined = active_cells.clone();
                combined.extend(next_cells);
                if combined.len() == self.all_cells.len() {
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
        if sample.ingress_p99_ms > self.thresholds.max_ingress_p99_ms {
            breaches.push(GuardrailBreach::IngressLatencyExceeded {
                cell_id: sample.cell_id.clone(),
                observed_ms: sample.ingress_p99_ms,
                limit_ms: self.thresholds.max_ingress_p99_ms,
            });
        }
        if sample.processing_p99_ms > self.thresholds.max_processing_p99_ms {
            breaches.push(GuardrailBreach::ProcessingLatencyExceeded {
                cell_id: sample.cell_id.clone(),
                observed_ms: sample.processing_p99_ms,
                limit_ms: self.thresholds.max_processing_p99_ms,
            });
        }
        if sample.error_budget_burn_rate_milli > self.thresholds.max_error_budget_burn_rate_milli {
            breaches.push(GuardrailBreach::ErrorBudgetBurnExceeded {
                cell_id: sample.cell_id.clone(),
                observed_milli: sample.error_budget_burn_rate_milli,
                limit_milli: self.thresholds.max_error_budget_burn_rate_milli,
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

    fn approvals_for(
        matrix: &TraceabilityMatrix,
        topology: DeploymentTopologyScope,
        p5_enabled: bool,
        candidate: &SignedArtifactBundle,
    ) -> Vec<StakeholderApproval> {
        valid_approvals(
            &matrix.manifest_sha256(topology, p5_enabled, candidate),
            1_700_000_010_000,
        )
    }

    fn assert_manifest_mismatches(
        report: &ReleaseReadinessReport,
        approvals: &[StakeholderApproval],
    ) {
        let expected: Vec<_> = approvals
            .iter()
            .map(|approval| ReadinessBlockReason::ApprovalManifestMismatch {
                role: approval.role,
                expected_sha256: report.manifest_sha256.clone(),
                actual_sha256: approval.manifest_sha256.clone(),
            })
            .collect();
        assert_eq!(report.block_reasons, expected);
    }

    #[test]
    fn blocks_unmet_p0_p1_and_regional_dr_when_required_while_allowing_approved_single_region() {
        let matrix = populate_verified_matrix(false);
        let candidate = sample_bundle(0x11, 0x22, 0x33);
        let primary = DeploymentTopologyScope::SingleRegionPrimary;
        let japan_east = DeploymentTopologyScope::SingleRegionJapanEast;
        let regional = DeploymentTopologyScope::RegionalDrRequired;

        // Single-region primary scope (region-agnostic: US/EU/UK/APAC) and Japan East alias both pass when all P0/P1 (except R10) are verified
        let primary_region_report = matrix.evaluate_release_readiness(
            primary,
            true,
            &candidate,
            &approvals_for(&matrix, primary, true, &candidate),
        );
        assert!(primary_region_report.is_ready());
        assert!(!primary_region_report.regional_dr_covered);

        let single_region_report = matrix.evaluate_release_readiness(
            japan_east,
            true,
            &candidate,
            &approvals_for(&matrix, japan_east, true, &candidate),
        );
        assert!(single_region_report.is_ready());
        assert!(!single_region_report.regional_dr_covered);
        assert_eq!(
            single_region_report.p2_backlog_items,
            vec![ReviewRequirementId::R18GraphTenancyScalingAndIsolation]
        );

        // Regional-DR-required scope is strictly blocked because R10 is PendingExternalTarget
        let regional_dr_report = matrix.evaluate_release_readiness(
            regional,
            true,
            &candidate,
            &approvals_for(&matrix, regional, true, &candidate),
        );
        assert!(!regional_dr_report.is_ready());
        assert!(
            regional_dr_report
                .block_reasons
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
            japan_east,
            true,
            &candidate,
            &approvals_for(&incomplete_matrix, japan_east, true, &candidate),
        );
        assert!(!blocked_report.is_ready());
        assert!(blocked_report.block_reasons.contains(
            &ReadinessBlockReason::UnmetMandatoryRequirement {
                requirement: ReviewRequirementId::R15WormRetentionAndLegalHold,
                severity: ReviewSeverity::P0,
                status: VerificationStatus::PendingExternalTarget,
            }
        ));
    }

    #[test]
    fn rejects_approval_replay_across_topology_and_p5_scope() {
        let matrix = populate_verified_matrix(true);
        let candidate = sample_bundle(0x11, 0x22, 0x33);
        let topology = DeploymentTopologyScope::SingleRegionPrimary;
        let approvals = approvals_for(&matrix, topology, false, &candidate);
        assert!(
            matrix
                .evaluate_release_readiness(topology, false, &candidate, &approvals)
                .is_ready()
        );

        for (changed_topology, p5_enabled) in [
            (DeploymentTopologyScope::SingleRegionJapanEast, false),
            (DeploymentTopologyScope::RegionalDrRequired, false),
            (topology, true),
        ] {
            let report = matrix.evaluate_release_readiness(
                changed_topology,
                p5_enabled,
                &candidate,
                &approvals,
            );
            assert_manifest_mismatches(&report, &approvals);
        }
    }

    #[test]
    fn rejects_approvals_for_changed_or_missing_regional_dr_measurements() {
        let matrix = populate_verified_matrix(true);
        let candidate = sample_bundle(0x11, 0x22, 0x33);
        let topology = DeploymentTopologyScope::RegionalDrRequired;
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
            let approvals = approvals_for(&prior_matrix, topology, true, &candidate);
            let report = matrix.evaluate_release_readiness(topology, true, &candidate, &approvals);
            assert!(report.regional_dr_covered);
            assert_manifest_mismatches(&report, &approvals);
        }
    }

    #[test]
    fn rejects_approval_and_ready_report_replays_for_any_candidate_bundle_change() {
        let matrix = populate_verified_matrix(true);
        let approved_candidate = sample_bundle(0x11, 0x22, 0x33);
        let rollback = sample_bundle(0x99, 0x88, 0x77);
        let topology = DeploymentTopologyScope::SingleRegionPrimary;
        let approvals = approvals_for(&matrix, topology, true, &approved_candidate);
        let ready_report =
            matrix.evaluate_release_readiness(topology, true, &approved_candidate, &approvals);
        assert!(ready_report.is_ready());

        for candidate in [
            sample_bundle(0x44, 0x22, 0x33),
            sample_bundle(0x11, 0x44, 0x33),
            sample_bundle(0x11, 0x22, 0x44),
        ] {
            let report = matrix.evaluate_release_readiness(topology, true, &candidate, &approvals);
            assert_manifest_mismatches(&report, &approvals);

            let mut controller = StagedRolloutController::new(
                BTreeSet::from(["cell-je-01".to_owned()]),
                GuardrailThresholds::default(),
                candidate,
                rollback.clone(),
            )
            .unwrap();
            assert_eq!(
                controller.start_canary(&ready_report, "cell-je-01", CANARY_START_MS),
                Err(P6RolloutError::CandidateBundleMismatch)
            );
            assert_eq!(controller.stage(), &RolloutStage::Blocked);
            assert_eq!(controller.active_image_digest(), rollback.image_digest);
        }
    }

    #[test]
    fn blocks_invalid_candidate_bundle_even_with_matching_approvals() {
        let matrix = populate_verified_matrix(true);
        let mut candidate = sample_bundle(0x11, 0x22, 0x33);
        candidate.sbom_spdx_sha256 = "not-a-sha256".to_owned();
        let topology = DeploymentTopologyScope::SingleRegionPrimary;
        let approvals = approvals_for(&matrix, topology, true, &candidate);
        let report = matrix.evaluate_release_readiness(topology, true, &candidate, &approvals);
        assert_eq!(
            report.block_reasons,
            vec![ReadinessBlockReason::InvalidCandidateBundle]
        );
    }

    #[test]
    fn approvals_must_be_strictly_later_than_the_latest_verified_evidence() {
        let matrix = populate_verified_matrix(true);
        let candidate = sample_bundle(0x11, 0x22, 0x33);
        let topology = DeploymentTopologyScope::RegionalDrRequired;
        let unsigned_report = matrix.evaluate_release_readiness(topology, true, &candidate, &[]);
        let latest = unsigned_report.latest_evidence_epoch_ms;
        let mut approvals = valid_approvals(&unsigned_report.manifest_sha256, latest);
        let report = matrix.evaluate_release_readiness(topology, true, &candidate, &approvals);
        let expected: Vec<_> = approvals
            .iter()
            .map(|approval| ReadinessBlockReason::ApprovalPredatesEvidence {
                role: approval.role,
                approved_at_epoch_ms: latest,
                latest_evidence_epoch_ms: latest,
            })
            .collect();
        assert_eq!(report.block_reasons, expected);

        for approval in &mut approvals {
            approval.approved_at_epoch_ms += 1;
        }
        assert!(
            matrix
                .evaluate_release_readiness(topology, true, &candidate, &approvals)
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
        let candidate = sample_bundle(0x11, 0x22, 0x33);
        let rollback = sample_bundle(0x99, 0x88, 0x77);
        let topology = DeploymentTopologyScope::SingleRegionPrimary;
        let matrix = populate_verified_matrix(false);
        let approvals = approvals_for(&matrix, topology, false, &candidate);
        let readiness = matrix.evaluate_release_readiness(topology, false, &candidate, &approvals);
        let additional_cells = BTreeSet::from(["cell-je-02".to_owned()]);
        let all_cells = BTreeSet::from(["cell-je-01".to_owned(), "cell-je-02".to_owned()]);
        assert!(matches!(
            StagedRolloutController::new(
                all_cells.clone(),
                GuardrailThresholds {
                    min_canary_observation_ms: 0,
                    ..GuardrailThresholds::default()
                },
                candidate.clone(),
                rollback.clone(),
            ),
            Err(P6RolloutError::InvalidCanaryObservationDuration)
        ));
        let mut controller = StagedRolloutController::new(
            all_cells,
            GuardrailThresholds::default(),
            candidate,
            rollback,
        )
        .expect("valid controller");
        controller
            .start_canary(&readiness, "cell-je-01", CANARY_START_MS)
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
        let candidate = sample_bundle(0x11, 0x22, 0x33);
        let rollback = sample_bundle(0x99, 0x88, 0x77);
        let topology = DeploymentTopologyScope::RegionalDrRequired;
        let approvals = approvals_for(&matrix, topology, true, &candidate);
        let readiness = matrix.evaluate_release_readiness(topology, true, &candidate, &approvals);
        assert!(readiness.is_ready());
        assert!(readiness.regional_dr_covered);

        let all_cells = BTreeSet::from([
            "cell-je-01".to_owned(),
            "cell-je-02".to_owned(),
            "cell-je-03".to_owned(),
        ]);
        let mut controller = StagedRolloutController::new(
            all_cells,
            GuardrailThresholds::default(),
            candidate.clone(),
            rollback.clone(),
        )
        .expect("valid controller");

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
            .start_canary(&readiness, "cell-je-01", CANARY_START_MS)
            .expect("canary starts");
        assert_eq!(controller.active_image_digest(), candidate.image_digest);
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

        assert_eq!(controller.active_image_digest(), rollback.image_digest);
        match controller.stage() {
            RolloutStage::HaltedAndRolledBack {
                breaches,
                rolled_back_to_digest,
                fenced_cells,
            } => {
                assert_eq!(rolled_back_to_digest, &rollback.image_digest);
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
