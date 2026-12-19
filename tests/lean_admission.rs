use edi_local::as2_mdn::{valid_as2_id, valid_message_id};
use edi_local::domain::Order;
use edi_local::p4_protocol::{
    As2InboundRequest, As2Mdn, MdnDisposition, P4Error, PartnerAgreement, format_edifact_orders,
    verify_as2_and_parse_edifact,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

mod lean_support;

#[test]
#[ignore = "requires explicit comparison against Lean 4.19.0"]
fn lean_as2_admission_ids_match() {
    let mut cases = Vec::new();
    for value in [
        "".into(),
        ".".into(),
        "AS2_Partner-1.local".into(),
        "AS2 Partner".into(),
        "AS2+Partner".into(),
        "\"AS2-Partner\"".into(),
        "取引先".into(),
        "bare\r\n".into(),
        "A".repeat(128),
        "A".repeat(129),
    ] {
        cases.push((
            json!(["as2-id", value]).to_string(),
            valid_as2_id(&value).to_string(),
        ));
    }
    for value in [
        "<user@partner.test>".into(),
        "<!#$%&'*+-/=?^_`{|}~.local@partner.test>".into(),
        "<A@B>".into(),
        "user@partner.test".into(),
        "<<user@partner.test>>".into(),
        "<user@@partner.test>".into(),
        "<user@>".into(),
        "<@partner>".into(),
        "<user@.partner>".into(),
        "<user..name@partner>".into(),
        "<user@partner.>".into(),
        "<über@partner>".into(),
        "<user name@partner>".into(),
        "<user@partner>\r\n".into(),
        format!("<{}@p>", "a".repeat(251)),
        format!("<{}@p>", "a".repeat(252)),
    ] {
        cases.push((
            json!(["message-id", value]).to_string(),
            valid_message_id(&value).to_string(),
        ));
    }
    lean_support::compare("spec/lean/LocalAdmission.lean", cases, "AS2 IDs");
}

fn partner_verdict(
    agreements: &BTreeMap<String, PartnerAgreement>,
    req: &As2InboundRequest,
) -> Value {
    match verify_as2_and_parse_edifact(agreements, req) {
        Ok(envelope) => json!([
            "ok",
            envelope.tenant().role(),
            envelope.agreement_id(),
            envelope.wire_sha256()
        ]),
        Err((error, mdn)) => match (error, mdn) {
            (P4Error::EnvelopeTooLarge, None) => json!(["size"]),
            (P4Error::UnknownAgreement, None) => json!(["agreement"]),
            (P4Error::InvalidEdifact(_), None) => json!(["order"]),
            (P4Error::AuthenticationFailed, Some(mdn))
                if mdn.disposition == MdnDisposition::ErrorAuthenticationFailed =>
            {
                negative_mdn("peer", &mdn)
            }
            (P4Error::MicMismatch, Some(mdn))
                if mdn.disposition == MdnDisposition::ErrorIntegrityCheckFailed =>
            {
                negative_mdn("mic", &mdn)
            }
            (error, mdn) => panic!("unexpected AS2 verification result: {error}, {mdn:?}"),
        },
    }
}

fn negative_mdn(cause: &str, mdn: &As2Mdn) -> Value {
    json!([
        cause,
        [
            mdn.as2_from,
            mdn.as2_to,
            mdn.original_message_id,
            mdn.computed_mic_sha256,
            mdn.durable_receipt_committed
        ]
    ])
}

#[test]
#[ignore = "requires explicit comparison against Lean 4.19.0"]
fn lean_as2_partner_agreement_matches() {
    let order = Order {
        message_key: "agreement-case".into(),
        order_id: "purchase-order".into(),
        quantity: 3,
        unit_price_minor: 100,
        total_minor: 300,
        currency: "JPY".into(),
    };
    let wire = format_edifact_orders("SENDER", "RECIPIENT", "reference", &order, None).unwrap();
    let configured_fingerprint = format!("{:x}", Sha256::digest(b"synthetic peer fingerprint"));
    let other_fingerprint = format!("{:x}", Sha256::digest(b"other synthetic fingerprint"));
    let wrong_mic = format!("{:x}", Sha256::digest(b"different wire bytes"));
    let mut cases = Vec::new();
    for size in [wire.len(), 20_480, 20_481] {
        for tenant in [
            Some("edi_tenant_a"),
            Some("edi_tenant_b"),
            Some("unknown"),
            None,
        ] {
            for change in [
                "valid",
                "agreement",
                "sender",
                "recipient",
                "peer",
                "mic",
                "order",
                "peer-mic",
            ] {
                let mut raw = wire.clone();
                raw.resize(size, b' ');
                if change == "order" {
                    raw[0] = b'+';
                }
                let measured_mic = format!("{:x}", Sha256::digest(&raw));
                let agreement = tenant.map(|tenant| PartnerAgreement {
                    agreement_id: if change == "agreement" {
                        "other"
                    } else {
                        "partner"
                    }
                    .into(),
                    tenant: tenant.into(),
                    as2_from: "SENDER".into(),
                    as2_to: "RECIPIENT".into(),
                    expected_cert_sha256: configured_fingerprint.clone(),
                    partner_supports_idempotent_retry: false,
                });
                let model_agreement = agreement.as_ref().map(|a| {
                    json!({
                        "id": a.agreement_id, "tenant": a.tenant, "sender": a.as2_from,
                        "recipient": a.as2_to, "fingerprint": a.expected_cert_sha256,
                    })
                });
                let agreements = agreement
                    .into_iter()
                    .map(|a| ("partner".into(), a))
                    .collect();
                for hint in [
                    None,
                    Some(if tenant == Some("edi_tenant_b") {
                        "edi_tenant_a"
                    } else {
                        "edi_tenant_b"
                    }),
                ] {
                    let req = As2InboundRequest {
                        agreement_id: "partner",
                        as2_from: if change == "sender" {
                            "OTHER-SENDER"
                        } else {
                            "SENDER"
                        },
                        as2_to: if change == "recipient" {
                            "OTHER-RECIPIENT"
                        } else {
                            "RECIPIENT"
                        },
                        message_id: "<as2-agreement@example.invalid>",
                        cert_sha256: if matches!(change, "peer" | "peer-mic") {
                            &other_fingerprint
                        } else {
                            &configured_fingerprint
                        },
                        claimed_mic_sha256: if matches!(change, "mic" | "peer-mic") {
                            &wrong_mic
                        } else {
                            &measured_mic
                        },
                        unauthenticated_tenant_hint: hint,
                        raw_wire_bytes: &raw,
                    };
                    let model_request = json!({
                        "size": size, "id": req.agreement_id, "sender": req.as2_from,
                        "recipient": req.as2_to, "fingerprint": req.cert_sha256,
                        "messageId": req.message_id, "claimedMic": req.claimed_mic_sha256,
                        "measuredMic": measured_mic, "orderValid": change != "order",
                    });
                    cases.push((
                        json!([
                            "as2-agreement",
                            json!(model_agreement).to_string(),
                            model_request.to_string(),
                            json!(hint).to_string()
                        ])
                        .to_string(),
                        partner_verdict(&agreements, &req).to_string(),
                    ));
                }
            }
        }
    }
    lean_support::compare(
        "spec/lean/LocalAdmission.lean",
        cases,
        "AS2 partner agreement",
    );
}
