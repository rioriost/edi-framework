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
    as2_mdn::{As2OrderFormat, LocalMdnSigner, MdnError, valid_as2_id, valid_message_id},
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

pub(super) async fn receive(State(state): State<Arc<Gateway>>, request: Request) -> Response {
    let Some(route) = state.credentials.as2.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let headers = request.headers();
    if !bearer(headers).is_some_and(|supplied| bool::from(route.token.ct_eq(supplied))) {
        return unauthorized();
    }
    if as2_identifier(headers, "as2-from") != Some(&route.sender)
        || as2_identifier(headers, "as2-to") != Some(&route.recipient)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(format) = order_format(headers) else {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    };
    if field(headers, "as2-version") != Some("1.0")
        || field(headers, "disposition-notification-to").is_none()
        || !field(headers, "disposition-notification-options").is_some_and(requests_sha256_receipt)
        || headers.contains_key("receipt-delivery-option")
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(original_id) = field(headers, "message-id")
        .filter(|id| valid_message_id(id))
        .map(str::to_owned)
    else {
        return StatusCode::BAD_REQUEST.into_response();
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
        Ok(Ok((Receipt::Stored | Receipt::Duplicate, Some(mdn)))) => {
            (StatusCode::OK, mdn.headers, mdn.body).into_response()
        }
        Ok(Ok((Receipt::Quarantined, None))) => StatusCode::CONFLICT.into_response(),
        Ok(Err(MdnError::InvalidOrder(P4Error::EnvelopeTooLarge))) => {
            StatusCode::PAYLOAD_TOO_LARGE.into_response()
        }
        Ok(Err(MdnError::InvalidInput | MdnError::InvalidOrder(_))) => {
            StatusCode::BAD_REQUEST.into_response()
        }
        _ => {
            eprintln!("edi-local-gateway: AS2 receipt or signing failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::HeaderValue};

    const OPTIONS: &str = "signed-receipt-protocol=required, x-other, PKCS7-SIGNATURE; \
                           SIGNED-RECEIPT-MICALG=optional, sha-512, SHA-256, sha1; \
                           x-extension=optional, value";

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
                as2: Some(Route {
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
                }),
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
