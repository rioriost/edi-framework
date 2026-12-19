use super::{
    Backend, Gateway, TOKEN_BYTES, TokenPair, bearer, body_bytes, private_regular_file,
    single_header, token, unauthorized,
};
use axum::{
    extract::{Request, State},
    http::{
        HeaderMap, StatusCode,
        header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderName},
    },
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use edi_local::{
    Receipt, Session, Tenant,
    as2_mdn::{
        As2OrderFormat, LocalMdnSigner, MdnError, SignedMdn, valid_as2_id, valid_message_id,
    },
    domain::MAX_ENVELOPE_BYTES,
    p4_protocol::P4Error,
};
use serde::Deserialize;
use std::{collections::HashSet, fs, path::PathBuf, sync::Arc};
use subtle::ConstantTimeEq;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    tenant: String,
    token: String,
    as2_from: String,
    as2_to: String,
    openssl: PathBuf,
    certificate: PathBuf,
    private_key: PathBuf,
}

pub(super) struct Route {
    tenant: Tenant,
    token: [u8; TOKEN_BYTES],
    sender: String,
    recipient: String,
    signer: LocalMdnSigner,
}

impl Config {
    pub(super) fn into_route(
        self,
        orders: &TokenPair,
        partners: Option<&TokenPair>,
    ) -> Option<Route> {
        let tenant = match self.tenant.as_str() {
            "a" => Tenant::A,
            "b" => Tenant::B,
            _ => return None,
        };
        let token = token(self.token)?;
        if orders.tenant(&token).is_some()
            || partners.is_some_and(|partners| partners.tenant(&token).is_some())
            || !valid_as2_id(&self.as2_from)
            || !fs::metadata(&self.openssl).ok()?.is_file()
            || !fs::metadata(&self.certificate).ok()?.is_file()
            || !private_regular_file(&self.private_key.symlink_metadata().ok()?)
        {
            return None;
        }
        let signer = LocalMdnSigner::new(
            self.openssl,
            self.certificate,
            self.private_key,
            tenant,
            &self.as2_to,
        )
        .ok()?;
        Some(Route {
            tenant,
            token,
            sender: self.as2_from,
            recipient: self.as2_to,
            signer,
        })
    }
}

fn field<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a str> {
    let value = single_header(headers, HeaderName::from_static(name))?
        .to_str()
        .ok()?
        .trim_matches([' ', '\t']);
    (!value.is_empty()).then_some(value)
}

fn as2_identifier<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a str> {
    let value = field(headers, name)?;
    let id = match value.strip_prefix('"') {
        Some(quoted) => quoted.strip_suffix('"')?,
        None => value,
    };
    valid_as2_id(id).then_some(id)
}

fn mime_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
}

fn requests_sha256_receipt(value: &str) -> bool {
    let mut seen = HashSet::new();
    let (mut protocol, mut micalg) = (false, false);
    for field in value.split(';') {
        let Some((name, option)) = field.split_once('=') else {
            return false;
        };
        let Some((importance, values)) = option.split_once(',') else {
            return false;
        };
        let name = name.trim().to_ascii_lowercase();
        let importance = importance.trim();
        let required = importance.eq_ignore_ascii_case("required");
        let mut values = values.split(',').map(str::trim);
        if !mime_token(&name)
            || (!required && !importance.eq_ignore_ascii_case("optional"))
            || !values.clone().all(mime_token)
        {
            return false;
        }
        // Each list offers alternatives; this agreement supports only CMS with SHA-256.
        match name.as_str() {
            "signed-receipt-protocol" => {
                protocol = values.any(|value| value.eq_ignore_ascii_case("pkcs7-signature"));
            }
            "signed-receipt-micalg" => {
                micalg = values.any(|value| value.eq_ignore_ascii_case("sha-256"));
            }
            _ if required => return false,
            _ => {}
        }
        if !seen.insert(name) {
            return false;
        }
    }
    protocol && micalg
}

fn order_format(headers: &HeaderMap) -> Option<As2OrderFormat> {
    const TRANSFER_ENCODING: &str = "content-transfer-encoding";
    // Explicit binary transfer encoding, like an absent header, leaves the MIC bytes unchanged.
    if headers.contains_key(CONTENT_ENCODING)
        || (headers.contains_key(TRANSFER_ENCODING)
            && !field(headers, TRANSFER_ENCODING)
                .is_some_and(|value| value.eq_ignore_ascii_case("binary")))
    {
        return None;
    }
    let value = single_header(headers, CONTENT_TYPE)?.to_str().ok()?;
    if value.eq_ignore_ascii_case("application/edifact") {
        Some(As2OrderFormat::Edifact)
    } else if value.eq_ignore_ascii_case("application/edi-x12") {
        Some(As2OrderFormat::X12)
    } else {
        None
    }
}

fn admission<'a>(
    route: Option<&Route>,
    headers: &'a HeaderMap,
) -> Result<(As2OrderFormat, &'a str), StatusCode> {
    let route = route.ok_or(StatusCode::NOT_FOUND)?;
    if !bearer(headers).is_some_and(|supplied| bool::from(route.token.ct_eq(supplied))) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if as2_identifier(headers, "as2-from") != Some(&route.sender)
        || as2_identifier(headers, "as2-to") != Some(&route.recipient)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let format = order_format(headers).ok_or(StatusCode::UNSUPPORTED_MEDIA_TYPE)?;
    if field(headers, "as2-version") != Some("1.0")
        || field(headers, "disposition-notification-to").is_none()
        || !field(headers, "disposition-notification-options").is_some_and(requests_sha256_receipt)
        || headers.contains_key("receipt-delivery-option")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let original_id = field(headers, "message-id")
        .filter(|id| valid_message_id(id))
        .ok_or(StatusCode::BAD_REQUEST)?;
    Ok((format, original_id))
}

pub(super) async fn receive(State(state): State<Arc<Gateway>>, request: Request) -> Response {
    let (format, original_id) = match admission(state.credentials.as2.as_ref(), request.headers()) {
        Ok((format, id)) => (format, id.to_owned()),
        Err(StatusCode::UNAUTHORIZED) => return unauthorized(),
        Err(status) => return status.into_response(),
    };
    let bytes = match body_bytes(request, MAX_ENVELOPE_BYTES).await {
        Ok(bytes) => bytes,
        Err(status) => return status.into_response(),
    };
    let mut id = [0; 16];
    if getrandom::fill(&mut id).is_err() {
        eprintln!("edi-local-gateway: cannot generate AS2 response Message-ID");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let response_id = format!("<mdn-{}@edi-local.invalid>", URL_SAFE_NO_PAD.encode(id));
    let result = tokio::task::spawn_blocking(move || {
        let (socket_dir, raw_root) = match &state.backend {
            Backend::Local {
                socket_dir,
                raw_root,
            } => (socket_dir, raw_root),
            _ => return Err(MdnError::Receive(edi_local::Error::InvalidInput)),
        };
        let route = state
            .credentials
            .as2
            .as_ref()
            .ok_or(MdnError::InvalidInput)?;
        let mut session = Session::connect(socket_dir, route.tenant)?;
        route.signer.receive_authenticated_unsigned_order(
            &mut session,
            raw_root.as_path(),
            &route.sender,
            (&original_id, &response_id),
            format,
            &bytes,
        )
    })
    .await;
    match result {
        Ok(result) => receipt_response(result),
        Err(_) => receipt_failure(),
    }
}

fn receipt_response(result: Result<(Receipt, Option<SignedMdn>), MdnError>) -> Response {
    match result {
        Ok((Receipt::Stored | Receipt::Duplicate, Some(mdn))) => {
            (StatusCode::OK, mdn.headers, mdn.body).into_response()
        }
        Ok((Receipt::Quarantined, None)) => StatusCode::CONFLICT.into_response(),
        Err(MdnError::InvalidOrder(P4Error::EnvelopeTooLarge)) => {
            StatusCode::PAYLOAD_TOO_LARGE.into_response()
        }
        Err(MdnError::InvalidInput | MdnError::InvalidOrder(_)) => {
            StatusCode::BAD_REQUEST.into_response()
        }
        _ => receipt_failure(),
    }
}

fn receipt_failure() -> Response {
    eprintln!("edi-local-gateway: AS2 receipt or signing failed");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

#[cfg(test)]
#[path = "../../../tests/lean_support/mod.rs"]
mod lean_support;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::HeaderValue};
    use serde_json::{Value, json};

    const OPTIONS: &str = "signed-receipt-protocol=required, x-other, PKCS7-SIGNATURE; \
                           SIGNED-RECEIPT-MICALG=optional, sha-512, SHA-256, sha1; \
                           x-extension=optional, value";

    fn test_route() -> Route {
        let unused = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("not-used-by-header-test");
        Route {
            tenant: Tenant::A,
            token: [b'c'; TOKEN_BYTES],
            sender: "Sender-1".into(),
            recipient: "Receiver-1".into(),
            signer: LocalMdnSigner::new(
                unused.clone(),
                unused.clone(),
                unused,
                Tenant::A,
                "Receiver-1",
            )
            .unwrap(),
        }
    }

    fn header_case(
        cases: &mut Vec<(String, String)>,
        route: Option<&Route>,
        inputs: Vec<(&str, &str)>,
    ) {
        let mut headers = HeaderMap::new();
        for (name, value) in &inputs {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        let result = match admission(route, &headers) {
            Ok((As2OrderFormat::Edifact, id)) => json!(["edifact", id]),
            Ok((As2OrderFormat::X12, id)) => json!(["x12", id]),
            Err(status) => json!(status.as_u16()),
        };
        let route = route.map(|route| {
            json!({
                "token": std::str::from_utf8(&route.token).unwrap(),
                "sender": route.sender,
                "recipient": route.recipient,
            })
        });
        cases.push((
            json!([
                "as2-headers",
                json!(route).to_string(),
                json!(inputs).to_string()
            ])
            .to_string(),
            result.to_string(),
        ));
    }

    #[test]
    #[ignore = "requires explicit comparison against Lean 4.19.0"]
    fn lean_as2_gateway_headers_match() {
        let route = test_route();
        let credential = format!("Bearer {}", "c".repeat(TOKEN_BYTES));
        let wrong_credential = format!("Bearer {}", "a".repeat(TOKEN_BYTES));
        let wrong_scheme = format!("bearer {}", "c".repeat(TOKEN_BYTES));
        let baseline = [
            ("authorization", credential.as_str()),
            ("AS2-From", "\"Sender-1\""),
            ("as2-to", "Receiver-1"),
            ("as2-version", "1.0"),
            ("content-type", "application/edifact"),
            ("content-transfer-encoding", "binary"),
            ("disposition-notification-to", "receipts@partner.test"),
            ("disposition-notification-options", OPTIONS),
            ("message-id", "<order@partner.test>"),
        ];
        let mut cases = Vec::new();
        header_case(&mut cases, None, baseline.to_vec());
        header_case(&mut cases, Some(&route), Vec::new());
        header_case(&mut cases, Some(&route), baseline.to_vec());
        for (index, field) in baseline.iter().copied().enumerate() {
            let mut missing = baseline.to_vec();
            missing.remove(index);
            header_case(&mut cases, Some(&route), missing);
            let mut duplicate = baseline.to_vec();
            duplicate.push(field);
            header_case(&mut cases, Some(&route), duplicate);
        }
        let options = [
            OPTIONS.replace("x-extension=optional", "x-extension=required"),
            format!("{OPTIONS}; Signed-Receipt-Micalg=optional, sha-256"),
            format!("{OPTIONS}; X-extension=optional, duplicate"),
            format!("{OPTIONS},"),
            format!("{OPTIONS};"),
            OPTIONS.replace("SHA-256", "sha-384"),
            OPTIONS.replace("SHA-256", "\"sha-256\""),
            OPTIONS.replace("PKCS7-SIGNATURE", "application/pkcs7-signature"),
            OPTIONS.replace("required", "preferred"),
            OPTIONS.replace("protocol=", "protocol:"),
            "signed-receipt-micalg=required, sha-256".into(),
            "signed-receipt-protocol=required, pkcs7-signature".into(),
            " signed-receipt-micalg \t=Optional,\tSHA-256 ; signed-receipt-protocol=REQUIRED,PKCS7-SIGNATURE ".into(),
        ];
        for (name, value) in [
            ("authorization", wrong_credential.as_str()),
            ("authorization", wrong_scheme.as_str()),
            ("authorization", "Bearer short"),
            ("AS2-From", "\"sender-1\""),
            ("AS2-From", "Sender-1\""),
            ("AS2-From", "\"Sender-1"),
            ("AS2-From", "\""),
            ("AS2-From", "\"\""),
            ("AS2-From", "\t \"Sender-1\" \t"),
            ("AS2-From", "Ｓｅｎｄｅｒ"),
            ("as2-to", "Receiver-2"),
            ("as2-to", "\"Receiver-1\""),
            ("as2-version", "1.1"),
            ("as2-version", " \t1.0\t "),
            ("content-type", "Application/EDI-X12"),
            ("content-type", "application/edi-x12; charset=us-ascii"),
            ("content-type", " application/edifact"),
            ("content-type", "application/pkcs7-mime"),
            ("content-type", "application/json"),
            ("content-transfer-encoding", " \tBiNaRy \t"),
            ("content-transfer-encoding", "base64"),
            ("content-transfer-encoding", ""),
            ("disposition-notification-to", " \t"),
            ("disposition-notification-to", "not-validated-as-an-address"),
            ("message-id", " <order@partner.test> "),
            ("message-id", "<order..version@partner.test>"),
            ("message-id", "<order@partner.test>,<other@partner.test>"),
        ]
        .into_iter()
        .chain(
            options
                .iter()
                .map(|options| ("disposition-notification-options", options.as_str())),
        ) {
            let mut mutated = baseline.to_vec();
            mutated.iter_mut().find(|field| field.0 == name).unwrap().1 = value;
            header_case(&mut cases, Some(&route), mutated);
        }
        for field in [
            ("content-encoding", "identity"),
            ("content-encoding", ""),
            ("content-encoding", "gzip"),
            ("receipt-delivery-option", ""),
            ("receipt-delivery-option", "https://partner.test/mdn"),
        ] {
            let mut mutated = baseline.to_vec();
            mutated.push(field);
            header_case(&mut cases, Some(&route), mutated);
        }
        for first in 0..5 {
            let mut mutated = baseline.to_vec();
            for name in [
                "authorization",
                "AS2-From",
                "content-type",
                "disposition-notification-options",
                "message-id",
            ]
            .into_iter()
            .skip(first)
            {
                mutated.retain(|field| field.0 != name);
            }
            header_case(&mut cases, Some(&route), mutated);
        }
        lean_support::compare("spec/lean/LocalAdmission.lean", cases, "AS2 admission");
    }

    #[tokio::test]
    #[ignore = "requires explicit comparison against Lean 4.19.0"]
    async fn lean_as2_gateway_receipts_match() {
        const BODY: &str = "synthetic MDN content, not a cryptographic fixture";
        let mut cases = Vec::new();
        let mut record = |kind, body, actual: Value| {
            cases.push((
                json!(["as2-receipt", kind, json!(body).to_string()]).to_string(),
                actual.to_string(),
            ));
        };
        for (receipt, kind) in [
            (Receipt::Stored, "stored"),
            (Receipt::Duplicate, "duplicate"),
            (Receipt::Quarantined, "quarantined"),
        ] {
            for body in [None, Some(BODY)] {
                let mdn = body.map(|body| SignedMdn {
                    headers: HeaderMap::from_iter([(
                        CONTENT_TYPE,
                        HeaderValue::from_static("multipart/signed"),
                    )]),
                    body: body.as_bytes().to_vec(),
                });
                let response = receipt_response(Ok((receipt, mdn)));
                let (parts, reply) = response.into_parts();
                let bytes = axum::body::to_bytes(reply, 1024).await.unwrap();
                let returned = (!bytes.is_empty()).then(|| std::str::from_utf8(&bytes).unwrap());
                assert_eq!(
                    parts.headers.get(CONTENT_TYPE).map(|v| v.to_str().unwrap()),
                    returned.map(|_| "multipart/signed")
                );
                record(kind, body, json!([parts.status.as_u16(), returned]));
            }
        }
        for (result, kind) in [
            (MdnError::InvalidInput, "invalid"),
            (
                MdnError::InvalidOrder(P4Error::InvalidEdifact("invalid fixture")),
                "invalid",
            ),
            (
                MdnError::InvalidOrder(P4Error::EnvelopeTooLarge),
                "oversized",
            ),
            (MdnError::WrongSigningIdentity, "internal"),
            (
                MdnError::Receive(edi_local::Error::InvalidInput),
                "internal",
            ),
            (
                MdnError::SignerIo(std::io::Error::other("fixture")),
                "internal",
            ),
        ] {
            let response = receipt_response(Err(result));
            let (parts, reply) = response.into_parts();
            assert!(axum::body::to_bytes(reply, 1024).await.unwrap().is_empty());
            record(
                kind,
                None::<&str>,
                json!([parts.status.as_u16(), Value::Null]),
            );
        }
        lean_support::compare("spec/lean/LocalAdmission.lean", cases, "AS2 receipt");
    }

    #[test]
    fn requires_supported_as2_receipt_options_without_ambiguity() {
        assert!(requests_sha256_receipt(OPTIONS));
        for options in [
            OPTIONS.replace("x-extension=optional", "x-extension=required"),
            format!("{OPTIONS}; Signed-Receipt-Micalg=optional, sha-256"),
            format!("{OPTIONS},"),
            OPTIONS.replace("SHA-256", "sha-384"),
            OPTIONS.replace("SHA-256", "\"sha-256\""),
        ] {
            assert!(!requests_sha256_receipt(&options), "{options}");
        }
    }

    #[test]
    fn rejects_encoded_or_ambiguous_as2_bodies() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/edi-x12"),
        );
        let encoding = "content-transfer-encoding";
        headers.insert(encoding, HeaderValue::from_static("Binary"));
        assert!(matches!(order_format(&headers), Some(As2OrderFormat::X12)));
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert!(order_format(&headers).is_none());
        headers.remove(CONTENT_ENCODING);
        headers.append(encoding, HeaderValue::from_static("binary"));
        assert!(order_format(&headers).is_none());
        headers.insert(encoding, HeaderValue::from_static("base64"));
        assert!(order_format(&headers).is_none());
    }

    #[tokio::test]
    async fn validates_signed_as2_request_headers_before_reading_the_body() {
        let unused = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("not-used-by-header-test");
        let state = Arc::new(Gateway {
            backend: Backend::Local {
                socket_dir: unused.clone(),
                raw_root: unused.clone(),
            },
            credentials: super::super::Credentials {
                orders: TokenPair {
                    tenant_a: [b'a'; TOKEN_BYTES],
                    tenant_b: [b'b'; TOKEN_BYTES],
                },
                partners: None,
                as2: Some(test_route()),
            },
            capacity_trace: None,
            #[cfg(feature = "p3-edi-ha-diagnostics")]
            held: None,
        });
        for (sender, message_id, expected) in [
            (
                "\"Sender-1\"",
                "<order@partner.test>",
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                "\"Sender-1\"",
                "<invalid id@partner.test>",
                StatusCode::BAD_REQUEST,
            ),
            (
                "\"sender-1\"",
                "<order@partner.test>",
                StatusCode::FORBIDDEN,
            ),
        ] {
            let request = axum::http::Request::builder()
                .header(
                    "authorization",
                    format!("Bearer {}", "c".repeat(TOKEN_BYTES)),
                )
                .header(CONTENT_TYPE, "application/edifact")
                .header("content-transfer-encoding", "binary")
                .header("as2-version", "1.0")
                .header("as2-from", sender)
                .header("as2-to", "\"Receiver-1\"")
                .header("message-id", message_id)
                .header("disposition-notification-to", "receipts@partner.test")
                .header("disposition-notification-options", OPTIONS)
                .body(Body::from(vec![b'X'; MAX_ENVELOPE_BYTES + 1]))
                .unwrap();
            assert_eq!(
                receive(State(state.clone()), request).await.status(),
                expected
            );
        }
    }
}
