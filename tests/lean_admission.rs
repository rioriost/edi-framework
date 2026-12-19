use edi_local::as2_mdn::{valid_as2_id, valid_message_id};
use serde_json::json;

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
