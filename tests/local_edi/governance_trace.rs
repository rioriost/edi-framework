use super::run_lean;
use edi_local::Tenant;
use edi_local::p5_graph_ai::{
    AdvisoryEnrichmentOutcome, AiGovernanceBoundary, CandidateClaim, CopilotToolAction,
    CrossCompanyGrant, EdgeKind, P5Error, PreviewFeatureState, ProjectionDeltaEvent,
    ReviewerApproval, SupplyChainGraphEngine, VertexKind,
};

const PARTITION: &str = "partition";
const LOT: &str = "lot";
const FLAGS: [bool; 2] = [false, true];

fn check_cases(cases: Vec<(String, String)>, subject: &str) {
    let oracle = run_lean(
        "spec/lean/LocalGovernance.lean",
        cases.iter().map(|(input, _)| input.clone()),
    );
    assert_eq!(oracle.lines().count(), cases.len());
    for ((input, observed), expected) in cases.iter().zip(oracle.lines()) {
        assert_eq!(observed, expected, "{subject} vector {input}");
    }
    println!("Lean/Rust: {} matched {subject} vectors.", cases.len());
}

fn event(sequence: u64, version: u64) -> ProjectionDeltaEvent {
    ProjectionDeltaEvent {
        tenant: Tenant::A,
        partition_id: PARTITION.into(),
        sequence_no: sequence,
        event_id: format!("event-{sequence}"),
        source_document_id: sequence.to_string(),
        canonical_vertex_id: LOT.into(),
        vertex_kind: VertexKind::Lot,
        entity_version: version,
        committed_at_ms: sequence,
        tombstone: false,
        edges: vec![],
    }
}

fn graph_snapshot(graph: &SupplyChainGraphEngine) -> String {
    let result = graph
        .recall_lot_impact(Tenant::A, PARTITION, LOT, 1, 10)
        .unwrap();
    let [document] = result.evidence_document_ids.as_slice() else {
        panic!("expected the current lot's evidence only");
    };
    format!(
        "{},{document},{}",
        result.watermark_sequence_no,
        graph.buffered_gap_count(Tenant::A, PARTITION)
    )
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_graph_trace_matches_rust() {
    let mut cases = Vec::new();
    for sequence in 0..=4 {
        for version in 0..=4 {
            let mut graph = SupplyChainGraphEngine::new();
            assert!(graph.ingest_committed_event(event(1, 1)).unwrap());
            let decision = match graph.ingest_committed_event(event(sequence, version)) {
                Ok(true) => "applied",
                Ok(false) if graph.buffered_gap_count(Tenant::A, PARTITION) != 0 => "parked",
                Ok(false) => "ignored",
                Err(P5Error::StaleEntityVersion) => "stale",
                Err(error) => panic!("unexpected projection error: {error}"),
            };
            cases.push((
                format!("event:{sequence}:{version}"),
                format!("{decision},{}", graph_snapshot(&graph)),
            ));
        }
    }
    for version in 3..=5 {
        let mut graph = SupplyChainGraphEngine::new();
        assert!(graph.ingest_committed_event(event(1, 1)).unwrap());
        assert!(!graph.ingest_committed_event(event(3, version)).unwrap());
        assert!(graph.ingest_committed_event(event(2, 2)).unwrap());
        cases.push((format!("drain:{version}"), graph_snapshot(&graph)));
    }
    for own in FLAGS {
        for tombstoned in FLAGS {
            for granted in FLAGS {
                for revoked in FLAGS {
                    let mut graph = SupplyChainGraphEngine::new();
                    let mut update = event(1, 1);
                    update.tombstone = tombstoned;
                    assert!(graph.ingest_committed_event(update).unwrap());
                    graph.upsert_cross_company_grant(CrossCompanyGrant {
                        grant_id: "grant".into(),
                        from_tenant: Tenant::A.role().into(),
                        to_tenant: Tenant::B.role().into(),
                        allowed_canonical_ids: [if granted { LOT } else { "other" }.into()].into(),
                        grant_version: 7,
                        revoked: false,
                    });
                    if revoked {
                        assert_eq!(graph.revoke_cross_company_grant("grant"), Ok(8));
                    }
                    let caller = if own { Tenant::A } else { Tenant::B };
                    let observed = match graph.recall_lot_impact(caller, PARTITION, LOT, 1, 10) {
                        Ok(result) => {
                            assert_eq!(result.evidence_document_ids, ["1"]);
                            if !own {
                                assert_eq!(result.grant_versions_used.get("grant"), Some(&7));
                            }
                            true
                        }
                        Err(P5Error::UnauthorizedAccess) => false,
                        Err(error) => panic!("unexpected traversal error: {error}"),
                    };
                    cases.push((
                        format!(
                            "read:{}:{}:{}:{}",
                            u8::from(own),
                            u8::from(tombstoned),
                            u8::from(granted),
                            u8::from(revoked)
                        ),
                        observed.to_string(),
                    ));
                }
            }
        }
    }
    check_cases(cases, "graph");
}

fn candidate(tenant: Tenant, id: &str) -> CandidateClaim {
    CandidateClaim {
        claim_id: id.into(),
        tenant: tenant.role().into(),
        proposed_from_id: LOT.into(),
        proposed_to_id: "product".into(),
        proposed_edge_kind: EdgeKind::RefersTo,
        source_document_id: "1".into(),
        model_id: "model".into(),
        model_version: "1".into(),
        confidence_bps: 8_000,
    }
}

fn brain(enabled: bool) -> AiGovernanceBoundary {
    let state = if enabled {
        PreviewFeatureState::ApprovedEnabled
    } else {
        PreviewFeatureState::Disabled
    };
    AiGovernanceBoundary::new(state, "model", "1", 1)
}

fn propose(ai: &mut AiGovernanceBoundary, tenant: Tenant, id: &str) {
    ai.set_tenant_token_budget(tenant, 1);
    assert!(matches!(
        ai.try_advisory_enrichment(tenant, 1, candidate(tenant, id)),
        Ok(AdvisoryEnrichmentOutcome::CandidateProposed { claim_id }) if claim_id == id
    ));
}

fn approval(expected: u64, reviewer: bool, validated: bool) -> ReviewerApproval {
    ReviewerApproval {
        reviewer_id: if reviewer { "human" } else { " \t" }.into(),
        schema_and_golden_valid: validated,
        expected_config_version: expected,
        approved_at_ms: 1,
    }
}

fn check_approvals(cases: &mut Vec<(String, String)>) {
    for current in 0..=1 {
        for expected in 0..=2 {
            for reviewer in FLAGS {
                for validated in FLAGS {
                    for pending in FLAGS {
                        let mut ai = brain(true);
                        if current == 1 {
                            propose(&mut ai, Tenant::A, "baseline");
                            assert_eq!(
                                ai.approve_candidate_claim(
                                    Tenant::A,
                                    "baseline",
                                    &approval(0, true, true)
                                ),
                                Ok(1)
                            );
                        }
                        let owner = if pending { Tenant::A } else { Tenant::B };
                        propose(&mut ai, owner, "claim");
                        let decision = match ai.approve_candidate_claim(
                            Tenant::A,
                            "claim",
                            &approval(expected, reviewer, validated),
                        ) {
                            Ok(version) => {
                                let config = ai.approved_config(Tenant::A).unwrap();
                                assert_eq!(version, config.config_version);
                                assert_eq!(
                                    config.approved_claims.last().unwrap().claim_id,
                                    "claim"
                                );
                                assert_eq!(
                                    ai.approve_candidate_claim(
                                        Tenant::A,
                                        "claim",
                                        &approval(version, true, true)
                                    ),
                                    Err(P5Error::ApprovalValidationFailed)
                                );
                                "approved"
                            }
                            Err(P5Error::ApprovalValidationFailed) => "denied",
                            Err(error) => panic!("unexpected approval error: {error}"),
                        };
                        let version = ai
                            .approved_config(Tenant::A)
                            .map_or(0, |c| c.config_version);
                        assert!(ai.approved_config(Tenant::B).is_none());
                        cases.push((
                            format!(
                                "approve:{current}:{expected}:{}:{}:{}",
                                u8::from(reviewer),
                                u8::from(validated),
                                u8::from(pending)
                            ),
                            format!("{decision},{version}"),
                        ));
                    }
                }
            }
        }
    }
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_ai_trace_matches_rust() {
    let mut cases = Vec::new();
    check_approvals(&mut cases);
    for owner in FLAGS {
        for enabled in FLAGS {
            for open in FLAGS {
                for enough in FLAGS {
                    let mut ai = brain(enabled);
                    ai.set_circuit_breaker_open(open);
                    ai.set_tenant_token_budget(Tenant::A, u64::from(enough));
                    let tenant = if owner { Tenant::A } else { Tenant::B };
                    let outcome = match ai.try_advisory_enrichment(
                        Tenant::A,
                        1,
                        candidate(tenant, "advisory"),
                    ) {
                        Ok(AdvisoryEnrichmentOutcome::SkippedFeatureDisabled) => "disabled",
                        Ok(AdvisoryEnrichmentOutcome::SkippedCircuitOpenOrBudgetExhausted) => {
                            "unavailable"
                        }
                        Ok(AdvisoryEnrichmentOutcome::CandidateProposed { .. }) => "candidate",
                        Err(P5Error::UnauthorizedAccess) => "denied",
                        Err(error) => panic!("unexpected advisory error: {error}"),
                    };
                    assert!(ai.approved_config(Tenant::A).is_none());
                    cases.push((
                        format!(
                            "advisory:{}:{}:{}:{}",
                            u8::from(owner),
                            u8::from(enabled),
                            u8::from(open),
                            u8::from(enough)
                        ),
                        outcome.into(),
                    ));
                }
            }
        }
    }
    for (name, action) in [
        ("graph", CopilotToolAction::ReadAuthorizedGraph),
        ("runbooks", CopilotToolAction::SearchAuthorizedRunbooks),
        ("propose", CopilotToolAction::ProposeCandidateMapping),
        ("mutate", CopilotToolAction::MutateBusinessOrder),
        ("route", CopilotToolAction::ChangeRoutingEpoch),
        ("send", CopilotToolAction::TriggerPartnerEgressSend),
    ] {
        let allowed = match AiGovernanceBoundary::authorize_copilot_tool(action) {
            Ok(()) => true,
            Err(P5Error::ForbiddenCopilotToolAction) => false,
            Err(error) => panic!("unexpected tool authorization error: {error}"),
        };
        cases.push((format!("tool:{name}"), allowed.to_string()));
    }
    check_cases(cases, "AI");
}
