//! Synchronous signed MDNs for the authenticated, unsigned and unencrypted AS2 profile.

use crate::{
    RawStore, Receipt, Session, Tenant,
    domain::MAX_ENVELOPE_BYTES,
    p4_protocol::{
        P4Error, VerifiedAs2Envelope, compute_mic_sha256, parse_edifact_orders, parse_x12_850,
    },
};
use axum::http::{HeaderMap, HeaderValue, header};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Write},
    path::PathBuf,
    process::{Command, ExitStatus, Stdio},
};
use thiserror::Error;

const REPORT_BOUNDARY: &str = "edi-framework-report";
const SIGNED_BOUNDARY: &str = "edi-framework-signed";

#[derive(Debug, Error)]
pub enum MdnError {
    #[error("invalid AS2 identifier, message ID, or signing configuration")]
    InvalidInput,
    #[error("signing identity does not match the verified AS2 recipient and tenant")]
    WrongSigningIdentity,
    #[error(transparent)]
    InvalidOrder(#[from] P4Error),
    #[error(transparent)]
    Receive(#[from] crate::Error),
    #[error("could not run the configured OpenSSL signer: {0}")]
    SignerIo(#[from] io::Error),
    #[error("OpenSSL did not produce a CMS signature (status {0})")]
    SigningFailed(ExitStatus),
}

/// HTTP headers and body for a `200 OK` after durable intake, not business acceptance.
pub struct SignedMdn {
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

pub enum As2OrderFormat {
    Edifact,
    X12,
}

/// Local PEM signer bound to one recipient and tenant. Paths are trusted process configuration.
pub struct LocalMdnSigner {
    openssl: PathBuf,
    certificate: PathBuf,
    private_key: PathBuf,
    tenant: Tenant,
    recipient: String,
}

impl LocalMdnSigner {
    pub fn new(
        openssl: PathBuf,
        certificate: PathBuf,
        private_key: PathBuf,
        tenant: Tenant,
        recipient: &str,
    ) -> Result<Self, MdnError> {
        if !valid_as2_id(recipient)
            || [&openssl, &certificate, &private_key]
                .iter()
                .any(|path| !path.is_absolute())
        {
            return Err(MdnError::InvalidInput);
        }
        Ok(Self {
            openssl,
            certificate,
            private_key,
            tenant,
            recipient: recipient.to_owned(),
        })
    }

    /// For a trusted HTTPS adapter that has already authenticated `sender` for this signer
    /// and checked the unsigned, unencrypted, uncompressed synchronous SHA-256 profile.
    /// An unsigned AS2 request supplies no MIC to verify; compute it over the received payload.
    pub fn receive_authenticated_unsigned_order(
        &self,
        session: &mut Session,
        store: &(impl RawStore + ?Sized),
        sender: &str,
        (original_id, response_id): (&str, &str),
        format: As2OrderFormat,
        payload: &[u8],
    ) -> Result<(Receipt, Option<SignedMdn>), MdnError> {
        if payload.len() > MAX_ENVELOPE_BYTES {
            return Err(P4Error::EnvelopeTooLarge.into());
        }
        let envelope = VerifiedAs2Envelope::parse(
            self.tenant,
            "order-v1",
            (sender, &self.recipient, original_id),
            payload,
            compute_mic_sha256(payload),
            match format {
                As2OrderFormat::Edifact => parse_edifact_orders,
                As2OrderFormat::X12 => parse_x12_850,
            },
        )?;
        self.receive_unsigned_order(session, store, &envelope, response_id)
    }

    /// The HTTP adapter must authenticate the peer, select the agreement, and require an
    /// unsigned, unencrypted, uncompressed payload with a synchronous SHA-256 MDN contract.
    /// This path cannot compute the MIC for a signed or encrypted inbound MIME entity.
    ///
    /// If signing fails after commit, no MDN is returned. A retry of the same bytes can
    /// obtain a signed receipt through the existing deduplication path.
    pub fn receive_unsigned_order(
        &self,
        session: &mut Session,
        store: &(impl RawStore + ?Sized),
        envelope: &VerifiedAs2Envelope<'_>,
        response_message_id: &str,
    ) -> Result<(Receipt, Option<SignedMdn>), MdnError> {
        let (sender, recipient, original_id) = envelope.as2_identifiers();
        if recipient != self.recipient || envelope.tenant() != self.tenant {
            return Err(MdnError::WrongSigningIdentity);
        }
        if !valid_as2_id(sender)
            || !valid_message_id(original_id)
            || !valid_message_id(response_message_id)
            || original_id == response_message_id
        {
            return Err(MdnError::InvalidInput);
        }
        let mut headers = HeaderMap::new();
        let content_type = format!(
            "multipart/signed; protocol=\"application/pkcs7-signature\"; \
             micalg=sha-256; boundary=\"{SIGNED_BOUNDARY}\""
        );
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::try_from(content_type).map_err(|_| MdnError::InvalidInput)?,
        );
        headers.insert("mime-version", HeaderValue::from_static("1.0"));
        headers.insert("as2-version", HeaderValue::from_static("1.0"));
        for (name, value) in [
            ("as2-from", recipient),
            ("as2-to", sender),
            ("message-id", response_message_id),
        ] {
            headers.insert(
                name,
                HeaderValue::from_str(value).map_err(|_| MdnError::InvalidInput)?,
            );
        }

        let (receipt, disposition) = session.receive_verified_as2(store, envelope)?;
        if disposition.is_none() {
            return Ok((receipt, None));
        }
        // RFC 4130 §7.3.1 excludes MIME headers for unsigned and unencrypted messages.
        let mic = STANDARD.encode(Sha256::digest(envelope.raw_wire_bytes()));
        let report = report_entity(recipient, original_id, &mic);
        let cms = self.sign(report.as_bytes())?;

        let mut body = format!(
            "--{SIGNED_BOUNDARY}\r\n{report}\r\n--{SIGNED_BOUNDARY}\r\n\
            Content-Type: application/pkcs7-signature; name=smime.p7s\r\n\
            Content-Transfer-Encoding: base64\r\n\
            Content-Disposition: attachment; filename=smime.p7s\r\n\r\n"
        )
        .into_bytes();
        for line in STANDARD.encode(cms).as_bytes().chunks(64) {
            body.extend_from_slice(line);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{SIGNED_BOUNDARY}--\r\n").as_bytes());
        Ok((receipt, Some(SignedMdn { headers, body })))
    }

    fn sign(&self, report: &[u8]) -> Result<Vec<u8>, MdnError> {
        let mut child = Command::new(&self.openssl)
            .args([
                "cms", "-sign", "-binary", "-md", "sha256", "-outform", "DER", "-passin", "pass:",
                "-signer",
            ])
            .arg(&self.certificate)
            .arg("-inkey")
            .arg(&self.private_key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let written = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing CMS input pipe"))
            .and_then(|mut input| input.write_all(report));
        let output = child.wait_with_output()?;
        if !output.status.success() || output.stdout.is_empty() {
            return Err(MdnError::SigningFailed(output.status));
        }
        written?;
        Ok(output.stdout)
    }
}

pub fn valid_as2_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// The supported AS2 profile uses bracketed Message-IDs with a dot-atom on each side.
pub fn valid_message_id(value: &str) -> bool {
    let Some((left, right)) = value
        .strip_prefix('<')
        .and_then(|id| id.strip_suffix('>'))
        .and_then(|id| id.split_once('@'))
    else {
        return false;
    };
    value.len() <= 255
        && [left, right].into_iter().all(|part| {
            part.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
        })
}

fn report_entity(recipient: &str, original_id: &str, mic: &str) -> String {
    format!(
        "Content-Type: multipart/report; report-type=disposition-notification;\r\n\
         \x20boundary=\"{REPORT_BOUNDARY}\"\r\n\r\n\
         --{REPORT_BOUNDARY}\r\n\
         Content-Type: text/plain; charset=us-ascii\r\n\r\n\
         EDI payload received and durably recorded.\r\n\
         --{REPORT_BOUNDARY}\r\n\
         Content-Type: message/disposition-notification\r\n\r\n\
         Reporting-UA: edi-framework\r\n\
         Original-Recipient: rfc822; {recipient}\r\n\
         Final-Recipient: rfc822; {recipient}\r\n\
         Original-Message-ID: {original_id}\r\n\
         Disposition: automatic-action/MDN-sent-automatically; processed\r\n\
         Received-content-MIC: {mic}, sha-256\r\n\r\n\
         --{REPORT_BOUNDARY}--"
    )
}
