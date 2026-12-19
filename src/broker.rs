use crate::{Error, Event, Tenant, domain::valid_key};
use serde::{Deserialize, Serialize};

const AGREEMENT: &str = "order-v1";
const MAX_BODY_BYTES: usize = 256;

pub enum BrokerDelivery {
    Envelope { message_id: String, body: Vec<u8> },
    Malformed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsumeOutcome {
    Empty,
    Created,
    Duplicate,
    DeadLettered,
}

/// A receiver for this session's tenant queue, using Peek-Lock settlement.
pub trait BrokerReceiver {
    /// Receives at most one locked message, retaining it for settlement. Transport
    /// uncertainty is an error, not a malformed delivery.
    fn receive(&mut self) -> Result<Option<BrokerDelivery>, Error>;

    fn complete(&mut self) -> Result<(), Error>;

    /// Dead-letters the locked message using the adapter's fixed reason.
    fn dead_letter(&mut self) -> Result<(), Error>;
}

pub struct OutboxMessage {
    message_id: String,
    body: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    tenant: &'a str,
    agreement: &'a str,
    message_key: &'a str,
}

impl OutboxMessage {
    fn id(tenant: Tenant, key: &str) -> String {
        format!("{}:{AGREEMENT}:{key}", tenant.role())
    }

    pub(crate) fn encode(event: &Event) -> Result<Self, Error> {
        let envelope = Envelope {
            tenant: event.tenant.role(),
            agreement: AGREEMENT,
            message_key: &event.key,
        };
        Ok(Self {
            message_id: Self::id(event.tenant, &event.key),
            body: serde_json::to_vec(&envelope)?,
        })
    }

    pub(crate) fn decode(tenant: Tenant, message_id: &str, body: &[u8]) -> Result<Event, Error> {
        if body.len() > MAX_BODY_BYTES || body.trim_ascii_start().first() != Some(&b'{') {
            return Err(Error::InvalidBrokerMessage);
        }
        let envelope: Envelope<'_> =
            serde_json::from_slice(body).map_err(|_| Error::InvalidBrokerMessage)?;
        if envelope.tenant != tenant.role() {
            return Err(Error::WrongTenant);
        }
        if envelope.agreement != AGREEMENT
            || !valid_key(envelope.message_key)
            || message_id != Self::id(tenant, envelope.message_key)
        {
            return Err(Error::InvalidBrokerMessage);
        }
        Ok(Event {
            tenant,
            key: envelope.message_key.to_owned(),
        })
    }

    pub fn message_id(&self) -> &str {
        &self.message_id
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lean_support;
    use serde_json::json;
    use std::fmt::Write as _;

    #[test]
    #[ignore = "requires explicit comparison against Lean 4.19.0"]
    fn lean_broker_envelope_matches() {
        let mut cases = Vec::new();
        for (tenant, partition) in [(Tenant::A, "a"), (Tenant::B, "b")] {
            let mut inputs = Vec::new();
            for key in ["k".into(), "Key_01-a".into(), "X".repeat(64)] {
                let event = Event {
                    tenant,
                    key: key.clone(),
                };
                let encoded = OutboxMessage::encode(&event).unwrap();
                let id = encoded.message_id();
                let body = std::str::from_utf8(encoded.body()).unwrap();
                cases.push((
                    json!(["broker-out", partition, key]).to_string(),
                    json!([id, body]).to_string(),
                ));
                inputs.push((id.to_owned(), body.as_bytes().to_vec()));
            }
            let role = tenant.role();
            let alien = if tenant == Tenant::A {
                Tenant::B
            } else {
                Tenant::A
            }
            .role();
            let id = format!("{role}:order-v1:k");
            let canonical =
                format!(r#"{{"tenant":"{role}","agreement":"order-v1","message_key":"k"}}"#);
            let bodies = [
                format!(
                    "\n\t{{\"message_key\":\"k\", \"agreement\":\"order-v1\", \"tenant\":\"{role}\"}}\r\n "
                ),
                format!(r#"{{"ten\u0061nt":"{role}","agreement":"order-v1","message_key":"k"}}"#),
                format!(r#"["{role}","order-v1","k"]"#),
                format!(r#"{{"tenant":"{role}","agreement":"order-v1"}}"#),
                format!(r#"{{"tenant":"{role}","agreement":"order-v1","message_key":123}}"#),
                canonical.replace("\"k\"", "\"\\u006b\""),
                canonical.replace("\"k\"", "\"a\\nb\""),
                canonical.replace("\"k\"", "\"a\nb\""),
                canonical.replace("\"k\"", "\"\""),
                canonical.replace("\"k\"", "\"k/other\""),
                canonical.replace("\"k\"", "\"é\""),
                canonical.replace("\"k\"", &format!("\"{}\"", "a".repeat(65))),
                canonical.replace("order-v1", "order-v2"),
                canonical.replace(role, alien),
                canonical.replace(role, "異なるテナント"),
                canonical
                    .replace(role, alien)
                    .replace("order-v1", "order-v2"),
                canonical.replace("\"k\"", "\"k\",\"message_key\":\"k\""),
                canonical.replace("\"k\"", "\"k\",\"message_\\u006bey\":\"k\""),
                canonical.replace("\"k\"", "\"k\",\"extra\":42"),
                format!("{canonical}{{}}"),
                format!("\u{b}{canonical}"),
                format!("{}{canonical}", " ".repeat(256 - canonical.len())),
                format!("{}{canonical}", " ".repeat(257 - canonical.len())),
                String::new(),
            ];
            inputs.extend(bodies.map(|body| (id.clone(), body.into_bytes())));
            inputs.push((format!("{alien}:order-v1:k"), canonical.as_bytes().to_vec()));
            inputs.push((format!("{role}:order-v1:K"), canonical.as_bytes().to_vec()));
            inputs.push((format!("{role}:order-v2:k"), canonical.as_bytes().to_vec()));
            let mut bad_utf8 = canonical.into_bytes();
            let key_byte = bad_utf8.len() - 3;
            bad_utf8[key_byte] = 0xFF;
            inputs.push((id, bad_utf8));
            for (message_id, body) in inputs {
                let mut raw = String::with_capacity(2 * body.len());
                for byte in &body {
                    write!(raw, "{byte:02x}").unwrap();
                }
                let outcome = match OutboxMessage::decode(tenant, &message_id, &body) {
                    Ok(event) => json!([event.tenant.role(), event.key]),
                    Err(Error::WrongTenant) => json!("foreign"),
                    Err(Error::InvalidBrokerMessage) => json!("invalid"),
                    Err(error) => panic!("unexpected broker receipt: {error}"),
                };
                cases.push((
                    json!(["broker-in", partition, message_id, raw]).to_string(),
                    outcome.to_string(),
                ));
            }
        }
        lean_support::compare("spec/lean/LocalAdmission.lean", cases, "broker envelope");
    }

    #[test]
    fn broker_envelope_rejects_noncanonical_shape_and_unbounded_fields() {
        let id = "edi_tenant_a:order-v1:k";
        for body in [
            br#"["edi_tenant_a","order-v1","k"]"#.as_slice(),
            br#"{"tenant":"edi_tenant_a","agreement":"order-v1","message_key":"k","amount":42}"#,
            br#"{"tenant":"edi_tenant_a","agreement":"order-v1","message_key":"k","message_key":"k"}"#,
            br#"{"tenant":"edi_tenant_a","agreement":"order-v2","message_key":"k"}"#,
            br#"{"tenant":"edi_tenant_a","agreement":"order-v1","message_key":"k/other"}"#,
        ] {
            assert!(matches!(
                OutboxMessage::decode(Tenant::A, id, body),
                Err(Error::InvalidBrokerMessage)
            ));
        }
        let mut too_large = vec![b' '; MAX_BODY_BYTES];
        too_large.extend(br#"{"tenant":"edi_tenant_a","agreement":"order-v1","message_key":"k"}"#);
        assert!(matches!(
            OutboxMessage::decode(Tenant::A, id, &too_large),
            Err(Error::InvalidBrokerMessage)
        ));
    }
}
