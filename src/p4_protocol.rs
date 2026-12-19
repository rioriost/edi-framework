use crate::{
    Tenant,
    domain::{self, DomainError, MAX_ENVELOPE_BYTES, Order},
    raw,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum P4Error {
    #[error("AS2, EDIFACT, or X12 payload exceeds 20 KiB")]
    EnvelopeTooLarge,
    #[error("unknown or inactive partner agreement")]
    UnknownAgreement,
    #[error("partner authentication or certificate fingerprint mismatch")]
    AuthenticationFailed,
    #[error("AS2 message integrity check (MIC) mismatch")]
    MicMismatch,
    #[error("invalid EDIFACT interchange syntax: {0}")]
    InvalidEdifact(&'static str),
    #[error("invalid ANSI X12 interchange syntax: {0}")]
    InvalidX12(&'static str),
    #[error(transparent)]
    InvalidOrder(#[from] DomainError),
    #[error("acknowledgment conflicts with an existing recorded outcome on the same axis")]
    AckConflict,
    #[error("transport acknowledgment does not match the current delivery attempt")]
    StaleDeliveryAttempt,
    #[error("invalid or insufficient capacity benchmark evidence: {0}")]
    InvalidCapacityBenchmark(&'static str),
    #[error("cannot automatically resend an uncertain delivery to a non-idempotent partner")]
    UnsafeAutoResend,
    #[error("control plane unavailable and agreement is not present in verified cache")]
    ControlPlaneUnavailable,
    #[error("tenant already has a cell route; use migration to change it")]
    TenantCellAlreadyRegistered,
    #[error("cell migration transition is invalid from the current phase")]
    InvalidMigrationPhase,
    #[error("source cell write and egress fences must both be confirmed before cutover")]
    SourceFenceIncomplete,
    #[error("in-flight deliveries must be drained or parked as UNKNOWN before fencing")]
    InFlightDeliveriesRemain,
    #[error("parking in-flight deliveries would overflow the UNKNOWN delivery count")]
    ParkedDeliveryCountOverflow,
    #[error("delta copy digest or count does not match source cell ledger")]
    DeltaVerificationFailed,
    #[error("operation rejected due to stale routing epoch or fenced cell")]
    StaleRoutingEpoch,
    #[error("routing epoch exhausted; cannot cut over")]
    RoutingEpochExhausted,
    #[error("tenant rate limit exceeded in fair scheduler")]
    RateLimited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartnerAgreement {
    pub agreement_id: String,
    pub tenant: String,
    pub as2_from: String,
    pub as2_to: String,
    pub expected_cert_sha256: String,
    pub partner_supports_idempotent_retry: bool,
}

impl PartnerAgreement {
    pub fn resolved_tenant(&self) -> Result<Tenant, P4Error> {
        match self.tenant.as_str() {
            "edi_tenant_a" => Ok(Tenant::A),
            "edi_tenant_b" => Ok(Tenant::B),
            _ => Err(P4Error::UnknownAgreement),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct As2InboundRequest<'a> {
    pub agreement_id: &'a str,
    pub as2_from: &'a str,
    pub as2_to: &'a str,
    pub message_id: &'a str,
    /// Peer fingerprint from the authenticated transport or verified CMS signer, never a request header.
    pub cert_sha256: &'a str,
    pub claimed_mic_sha256: &'a str,
    /// Optional unauthenticated header/query hint; must be ignored in favor of agreement resolution.
    pub unauthenticated_tenant_hint: Option<&'a str>,
    pub raw_wire_bytes: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MdnDisposition {
    Processed,
    ErrorAuthenticationFailed,
    ErrorIntegrityCheckFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Unsigned disposition data. AS2 MIME/CMS handling belongs to the transport adapter.
pub struct As2Mdn {
    pub as2_from: String,
    pub as2_to: String,
    pub original_message_id: String,
    pub computed_mic_sha256: String,
    pub disposition: MdnDisposition,
    pub durable_receipt_committed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAs2Envelope<'a> {
    tenant: Tenant,
    agreement_id: String,
    as2_from: String,
    as2_to: String,
    message_id: String,
    wire_sha256: String,
    order: Order,
    raw_wire_bytes: &'a [u8],
}

impl<'a> VerifiedAs2Envelope<'a> {
    pub(crate) fn parse(
        tenant: Tenant,
        agreement_id: &str,
        (sender, recipient, message_id): (&str, &str, &str),
        raw_wire_bytes: &'a [u8],
        wire_sha256: String,
        parser: impl FnOnce(&[u8]) -> Result<Order, P4Error>,
    ) -> Result<Self, P4Error> {
        Ok(Self {
            tenant,
            agreement_id: agreement_id.to_owned(),
            as2_from: sender.to_owned(),
            as2_to: recipient.to_owned(),
            message_id: message_id.to_owned(),
            wire_sha256,
            order: parser(raw_wire_bytes)?,
            raw_wire_bytes,
        })
    }

    pub fn tenant(&self) -> Tenant {
        self.tenant
    }

    pub fn agreement_id(&self) -> &str {
        &self.agreement_id
    }

    pub fn order(&self) -> &Order {
        &self.order
    }

    pub fn wire_sha256(&self) -> &str {
        &self.wire_sha256
    }

    pub(crate) fn raw_wire_bytes(&self) -> &'a [u8] {
        self.raw_wire_bytes
    }

    pub(crate) fn as2_identifiers(&self) -> (&str, &str, &str) {
        (&self.as2_from, &self.as2_to, &self.message_id)
    }

    pub(crate) fn committed_disposition(&self) -> As2Mdn {
        As2Mdn {
            as2_from: self.as2_to.clone(),
            as2_to: self.as2_from.clone(),
            original_message_id: self.message_id.clone(),
            computed_mic_sha256: self.wire_sha256.clone(),
            disposition: MdnDisposition::Processed,
            durable_receipt_committed: true,
        }
    }
}

/// Computes the exact SHA-256 Message Integrity Check (MIC) over the unmodified wire bytes.
pub fn compute_mic_sha256(raw_wire_bytes: &[u8]) -> String {
    let digest = Sha256::digest(raw_wire_bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Checks agreement and MIC over exact wire bytes before parsing. Does not issue a positive MDN.
/// Never trusts `unauthenticated_tenant_hint`; resolves `Tenant` solely from the authenticated agreement.
#[allow(
    clippy::result_large_err,
    reason = "AS2 verification returns an optional error disposition alongside P4Error"
)]
pub fn verify_as2_and_parse_edifact<'a>(
    agreements: &BTreeMap<String, PartnerAgreement>,
    req: &As2InboundRequest<'a>,
) -> Result<VerifiedAs2Envelope<'a>, (P4Error, Option<As2Mdn>)> {
    verify_as2_with_parser(agreements, req, parse_edifact_orders)
}

/// Verifies the AS2 envelope against the partner agreement over exact wire bytes and parses an
/// ANSI ASC X12 `850` Purchase Order interchange into a canonical `domain::Order`.
#[allow(
    clippy::result_large_err,
    reason = "AS2 verification returns an optional error disposition alongside P4Error"
)]
pub fn verify_as2_and_parse_x12_850<'a>(
    agreements: &BTreeMap<String, PartnerAgreement>,
    req: &As2InboundRequest<'a>,
) -> Result<VerifiedAs2Envelope<'a>, (P4Error, Option<As2Mdn>)> {
    verify_as2_with_parser(agreements, req, parse_x12_850)
}

/// Verifies the AS2 envelope over exact wire bytes and auto-detects UN/EDIFACT (`UNB+`) or
/// ANSI ASC X12 (`ISA*`) purchase order interchanges, normalizing either into `domain::Order`.
#[allow(
    clippy::result_large_err,
    reason = "AS2 verification returns an optional error disposition alongside P4Error"
)]
pub fn verify_as2_and_parse_order<'a>(
    agreements: &BTreeMap<String, PartnerAgreement>,
    req: &As2InboundRequest<'a>,
) -> Result<VerifiedAs2Envelope<'a>, (P4Error, Option<As2Mdn>)> {
    verify_as2_with_parser(agreements, req, |raw_bytes| {
        match interchange_format(raw_bytes) {
            Some(parse) => parse(raw_bytes),
            None => Err(P4Error::InvalidEdifact("unknown interchange header")),
        }
    })
}

type InterchangeParser = fn(&[u8]) -> Result<Order, P4Error>;

pub(crate) fn interchange_format(bytes: &[u8]) -> Option<InterchangeParser> {
    let first = bytes.trim_ascii_start();
    if first.starts_with(b"ISA*") {
        Some(parse_x12_850)
    } else if first.starts_with(b"UNB+") {
        Some(parse_edifact_orders)
    } else {
        None
    }
}

#[allow(
    clippy::result_large_err,
    reason = "AS2 verification returns an optional error disposition alongside P4Error"
)]
fn verify_as2_with_parser<'a, F>(
    agreements: &BTreeMap<String, PartnerAgreement>,
    req: &As2InboundRequest<'a>,
    parser: F,
) -> Result<VerifiedAs2Envelope<'a>, (P4Error, Option<As2Mdn>)>
where
    F: FnOnce(&[u8]) -> Result<Order, P4Error>,
{
    if req.raw_wire_bytes.len() > MAX_ENVELOPE_BYTES {
        return Err((P4Error::EnvelopeTooLarge, None));
    }
    let Some(agreement) = agreements
        .get(req.agreement_id)
        .filter(|agreement| agreement.agreement_id == req.agreement_id)
    else {
        return Err((P4Error::UnknownAgreement, None));
    };
    let tenant = agreement.resolved_tenant().map_err(|e| (e, None))?;
    let computed_mic = compute_mic_sha256(req.raw_wire_bytes);

    let auth_ok = req.as2_from == agreement.as2_from
        && req.as2_to == agreement.as2_to
        && bool::from(
            req.cert_sha256
                .as_bytes()
                .ct_eq(agreement.expected_cert_sha256.as_bytes()),
        );
    if !auth_ok {
        return Err((
            P4Error::AuthenticationFailed,
            Some(As2Mdn {
                as2_from: req.as2_to.to_owned(),
                as2_to: req.as2_from.to_owned(),
                original_message_id: req.message_id.to_owned(),
                computed_mic_sha256: computed_mic,
                disposition: MdnDisposition::ErrorAuthenticationFailed,
                durable_receipt_committed: false,
            }),
        ));
    }

    let mic_ok = bool::from(
        computed_mic
            .as_bytes()
            .ct_eq(req.claimed_mic_sha256.as_bytes()),
    );
    if !mic_ok {
        return Err((
            P4Error::MicMismatch,
            Some(As2Mdn {
                as2_from: agreement.as2_to.clone(),
                as2_to: agreement.as2_from.clone(),
                original_message_id: req.message_id.to_owned(),
                computed_mic_sha256: computed_mic,
                disposition: MdnDisposition::ErrorIntegrityCheckFailed,
                durable_receipt_committed: false,
            }),
        ));
    }

    VerifiedAs2Envelope::parse(
        tenant,
        &agreement.agreement_id,
        (&agreement.as2_from, &agreement.as2_to, req.message_id),
        req.raw_wire_bytes,
        computed_mic,
        parser,
    )
    .map_err(|e| (e, None))
}

/// Parses a bounded synthetic EDIFACT ORDERS D.96A interchange into a canonical `domain::Order`.
///
/// Expected segments (separated by `'` with optional ASCII whitespace/newlines between segments):
/// - `UNB+UNOA:3+<sender>+<recipient>+<date>:<time>+<interchange_ref>'`
/// - `UNH+<message_key>+ORDERS:D:96A:UN'`
fn validate_order_for_format(
    order: &Order,
    invalid: fn(&'static str) -> P4Error,
) -> Result<(), P4Error> {
    if !domain::valid_key(&order.message_key) || !domain::valid_key(&order.order_id) {
        return Err(invalid("message_key and order_id must satisfy valid_key"));
    }
    if order.quantity <= 0 {
        return Err(invalid("quantity must be > 0"));
    }
    if order.unit_price_minor < 0 {
        return Err(invalid("unit_price_minor must be >= 0"));
    }
    if order.currency.len() != 3 || !order.currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(invalid("currency must be 3 uppercase ASCII letters"));
    }
    let expected_total = i64::from(order.quantity)
        .checked_mul(order.unit_price_minor)
        .ok_or_else(|| invalid("total overflow"))?;
    if order.total_minor != expected_total {
        return Err(invalid("total_minor != quantity * unit_price_minor"));
    }
    Ok(())
}

/// - `BGM+220+<order_id>+9'`
/// - `CUX+2:<currency>:9'`
/// - `QTY+21:<quantity>'`
/// - `PRI+AAA:<unit_price_minor>'`
/// - `UNT+6+<message_key>'`
/// - `UNZ+1+<interchange_ref>'`
pub fn parse_edifact_orders(raw_bytes: &[u8]) -> Result<Order, P4Error> {
    if raw_bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(P4Error::EnvelopeTooLarge);
    }
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|_| P4Error::InvalidEdifact("non-UTF8 bytes in interchange"))?;
    let trimmed_interchange = text.trim_matches([' ', '\r', '\n', '\t']);
    if trimmed_interchange.is_empty() {
        return Err(P4Error::InvalidEdifact("empty EDIFACT interchange"));
    }
    let Some(without_final_terminator) = trimmed_interchange.strip_suffix('\'') else {
        return Err(P4Error::InvalidEdifact("missing segment terminator"));
    };

    let mut segments = Vec::new();
    for part in without_final_terminator.split('\'') {
        let seg = part.trim_start_matches([' ', '\r', '\n', '\t']);
        if seg.is_empty() {
            return Err(P4Error::InvalidEdifact("empty segment in interchange"));
        }
        if segments.len() >= 32 {
            return Err(P4Error::InvalidEdifact("segment count exceeds limit"));
        }
        segments.push(seg);
    }
    if segments.len() != 8 {
        return Err(P4Error::InvalidEdifact(
            "expected exactly 8 segments in ORDERS interchange",
        ));
    }

    let unb: Vec<&str> = segments[0].split('+').collect();
    if unb.len() != 6
        || unb[0] != "UNB"
        || unb[1] != "UNOA:3"
        || !domain::valid_key(unb[2])
        || !domain::valid_key(unb[3])
        || !domain::valid_key(unb[5])
    {
        return Err(P4Error::InvalidEdifact("invalid UNB header"));
    }
    let Some((unb_date, unb_time)) = unb[4].split_once(':') else {
        return Err(P4Error::InvalidEdifact("invalid UNB timestamp"));
    };
    if unb_date.is_empty()
        || unb_time.is_empty()
        || !unb_date.bytes().all(|b| b.is_ascii_digit())
        || !unb_time.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(P4Error::InvalidEdifact("invalid UNB timestamp digits"));
    }
    let interchange_ref = unb[5];

    let unh: Vec<&str> = segments[1].split('+').collect();
    if unh.len() != 3 || unh[0] != "UNH" || unh[2] != "ORDERS:D:96A:UN" {
        return Err(P4Error::InvalidEdifact("invalid UNH header"));
    }
    let message_key = unh[1];

    let bgm: Vec<&str> = segments[2].split('+').collect();
    if bgm.len() != 4 || bgm[0] != "BGM" || bgm[1] != "220" || bgm[3] != "9" {
        return Err(P4Error::InvalidEdifact("invalid BGM segment"));
    }
    let order_id = bgm[2];

    let cux = segments[3]
        .strip_prefix("CUX+2:")
        .and_then(|s| s.strip_suffix(":9"))
        .ok_or(P4Error::InvalidEdifact("invalid CUX segment"))?;

    let qty_str = segments[4]
        .strip_prefix("QTY+21:")
        .ok_or(P4Error::InvalidEdifact("invalid QTY segment"))?;
    let quantity: i32 = qty_str
        .parse()
        .map_err(|_| P4Error::InvalidEdifact("invalid QTY integer"))?;

    let pri_str = segments[5]
        .strip_prefix("PRI+AAA:")
        .ok_or(P4Error::InvalidEdifact("invalid PRI segment"))?;
    let unit_price_minor: i64 = pri_str
        .parse()
        .map_err(|_| P4Error::InvalidEdifact("invalid PRI integer"))?;

    let unt: Vec<&str> = segments[6].split('+').collect();
    if unt.len() != 3 || unt[0] != "UNT" || unt[1] != "6" || unt[2] != message_key {
        return Err(P4Error::InvalidEdifact("UNT trailer mismatch"));
    }

    let unz: Vec<&str> = segments[7].split('+').collect();
    if unz.len() != 3 || unz[0] != "UNZ" || unz[1] != "1" || unz[2] != interchange_ref {
        return Err(P4Error::InvalidEdifact("UNZ trailer mismatch"));
    }

    let canonical_json = serde_json::json!({
        "message_key": message_key,
        "order_id": order_id,
        "quantity": quantity,
        "unit_price_minor": unit_price_minor,
        "currency": cux,
    });
    let bytes = serde_json::to_vec(&canonical_json).map_err(|_| DomainError::InvalidJson)?;
    Ok(domain::parse_order(&bytes)?)
}

/// Formats a canonical `domain::Order` as a deterministic EDIFACT ORDERS D.96A interchange,
/// padded with trailing spaces after the final segment if requested for exact size testing.
pub fn format_edifact_orders(
    sender: &str,
    recipient: &str,
    interchange_ref: &str,
    order: &Order,
    pad_to_bytes: Option<usize>,
) -> Result<Vec<u8>, P4Error> {
    if !domain::valid_key(sender)
        || !domain::valid_key(recipient)
        || !domain::valid_key(interchange_ref)
    {
        return Err(P4Error::InvalidEdifact(
            "sender, recipient, and interchange_ref must satisfy valid_key",
        ));
    }
    validate_order_for_format(order, P4Error::InvalidEdifact)?;

    let body = format!(
        "UNB+UNOA:3+{sender}+{recipient}+261206:1200+{interchange_ref}'\n\
         UNH+{}+ORDERS:D:96A:UN'\n\
         BGM+220+{}+9'\n\
         CUX+2:{}:9'\n\
         QTY+21:{}'\n\
         PRI+AAA:{}'\n\
         UNT+6+{}'\n\
         UNZ+1+{interchange_ref}'",
        order.message_key,
        order.order_id,
        order.currency,
        order.quantity,
        order.unit_price_minor,
        order.message_key
    );
    let mut bytes = body.into_bytes();
    if let Some(target_len) = pad_to_bytes {
        if target_len > MAX_ENVELOPE_BYTES {
            return Err(P4Error::EnvelopeTooLarge);
        }
        if target_len < bytes.len() {
            return Err(P4Error::InvalidEdifact(
                "pad_to_bytes smaller than encoded payload",
            ));
        }
        bytes.resize(target_len, b' ');
    }
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(P4Error::EnvelopeTooLarge);
    }
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X12Version {
    V004010,
    V005010,
}

impl X12Version {
    fn codes(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::V004010 => ("00401", "004010", "U"),
            Self::V005010 => ("00501", "005010", "^"),
        }
    }
}

pub struct X12Envelope<'a> {
    pub version: X12Version,
    pub interchange_sender: &'a str,
    pub interchange_recipient: &'a str,
    pub interchange_control: &'a str,
    pub group_sender: &'a str,
    pub group_recipient: &'a str,
    pub group_control: &'a str,
    pub date: &'a str,
    pub time: &'a str,
}

fn x12_digits(value: &str, width: usize) -> bool {
    value.len() == width && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn x12_key(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len()) && domain::valid_key(value)
}

fn x12_control(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn x12_price_scale(currency: &str) -> Result<u32, P4Error> {
    match currency {
        "JPY" => Ok(0),
        "USD" | "EUR" | "GBP" | "CHF" | "CAD" | "AUD" | "SGD" => Ok(2),
        _ => Err(P4Error::InvalidX12(
            "currency has no configured minor-unit scale",
        )),
    }
}

fn parse_x12_price(value: &str, currency: &str) -> Result<i64, P4Error> {
    let scale = x12_price_scale(currency)?;
    let invalid = P4Error::InvalidX12("invalid or inexact PO1 unit price");
    let (units, fraction) = match value.split_once('.') {
        Some((units, fraction)) if !fraction.is_empty() => (units, fraction),
        Some(_) => return Err(invalid),
        None => (value, ""),
    };
    if units.is_empty()
        || !units.bytes().all(|byte| byte.is_ascii_digit())
        || fraction.len() > scale as usize
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid);
    }
    let units = units.parse::<i64>().map_err(|_| invalid.clone())?;
    let decimals = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<i64>().map_err(|_| invalid.clone())?
            * 10_i64.pow(scale - fraction.len() as u32)
    };
    units
        .checked_mul(10_i64.pow(scale))
        .and_then(|value| value.checked_add(decimals))
        .ok_or(invalid)
}

/// Parses the single-order X12 850 profile: ASCII `*`/`~`, one interchange, group,
/// transaction and EA line, with independent ISA/GS control numbers and decimal prices.
pub fn parse_x12_850(raw_bytes: &[u8]) -> Result<Order, P4Error> {
    if raw_bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(P4Error::EnvelopeTooLarge);
    }
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|_| P4Error::InvalidX12("non-UTF8 bytes in X12 interchange"))?;
    let trimmed_interchange = text.trim_matches([' ', '\r', '\n', '\t']);
    if trimmed_interchange.is_empty() {
        return Err(P4Error::InvalidX12("empty X12 interchange"));
    }
    let Some(without_final_terminator) = trimmed_interchange.strip_suffix('~') else {
        return Err(P4Error::InvalidX12("missing segment terminator"));
    };

    let mut segments = Vec::new();
    for part in without_final_terminator.split('~') {
        let seg = part.trim_start_matches([' ', '\r', '\n', '\t']);
        if seg.is_empty() {
            return Err(P4Error::InvalidX12("empty segment in X12 interchange"));
        }
        if segments.len() >= 32 {
            return Err(P4Error::InvalidX12("segment count exceeds limit"));
        }
        segments.push(seg);
    }
    if segments.len() != 10 {
        return Err(P4Error::InvalidX12(
            "expected exactly 10 segments in X12 850 interchange",
        ));
    }

    let isa: Vec<&str> = segments[0].split('*').collect();
    if segments[0].len() != 105
        || !segments[0].is_ascii()
        || isa.len() != 17
        || isa[0] != "ISA"
        || isa[1..5] != ["00", "          ", "00", "          "]
        || ![isa[5], isa[7]]
            .iter()
            .all(|id| id.len() == 2 && id.bytes().all(|c| c.is_ascii_alphanumeric()))
        || isa[6].len() != 15
        || !x12_key(isa[6].trim_end_matches(' '), 1, 15)
        || isa[8].len() != 15
        || !x12_key(isa[8].trim_end_matches(' '), 1, 15)
        || !x12_digits(isa[9], 6)
        || !x12_digits(isa[10], 4)
        || !x12_digits(isa[13], 9)
        || !matches!(isa[14], "0" | "1")
        || !matches!(isa[15], "P" | "T")
        || isa[16].len() != 1
        || !isa[16].as_bytes()[0].is_ascii_punctuation()
    {
        return Err(P4Error::InvalidX12("invalid ISA header"));
    }
    let version = match (isa[12], isa[11]) {
        ("00401", "U") => X12Version::V004010,
        ("00501", separator)
            if separator.len() == 1
                && separator.as_bytes()[0].is_ascii_punctuation()
                && separator != isa[16] =>
        {
            X12Version::V005010
        }
        _ => {
            return Err(P4Error::InvalidX12(
                "unsupported ISA version or repetition separator",
            ));
        }
    };
    let (_, group_version, _) = version.codes();

    let gs: Vec<&str> = segments[1].split('*').collect();
    if gs.len() != 9
        || gs[0] != "GS"
        || gs[1] != "PO"
        || !x12_key(gs[2], 2, 15)
        || !x12_key(gs[3], 2, 15)
        || !x12_digits(gs[4], 8)
        || ![4, 6, 7, 8].contains(&gs[5].len())
        || !x12_digits(gs[5], gs[5].len())
        || !x12_control(gs[6], 1, 9)
        || gs[7] != "X"
        || gs[8] != group_version
    {
        return Err(P4Error::InvalidX12("invalid GS functional group header"));
    }

    let st: Vec<&str> = segments[2].split('*').collect();
    if !(st.len() == 3
        || (st.len() == 4 && version == X12Version::V005010 && st[3] == group_version))
        || st[0] != "ST"
        || st[1] != "850"
        || !x12_key(st[2], 4, 9)
    {
        return Err(P4Error::InvalidX12("invalid ST*850 transaction set header"));
    }
    let message_key = st[2];

    let beg: Vec<&str> = segments[3].split('*').collect();
    if beg.len() != 6
        || beg[0] != "BEG"
        || beg[1] != "00"
        || beg[2] != "SA"
        || !beg[4].is_empty()
        || !x12_digits(beg[5], 8)
    {
        return Err(P4Error::InvalidX12("invalid BEG segment"));
    }
    let order_id = beg[3];

    let cur: Vec<&str> = segments[4].split('*').collect();
    if cur.len() != 3 || cur[0] != "CUR" || cur[1] != "BY" {
        return Err(P4Error::InvalidX12("invalid CUR segment"));
    }
    let currency = cur[2];

    let po1: Vec<&str> = segments[5].split('*').collect();
    if po1.len() != 5 || po1[0] != "PO1" || po1[1] != "1" || po1[3] != "EA" {
        return Err(P4Error::InvalidX12("invalid PO1 baseline item segment"));
    }
    let quantity: i32 = po1[2]
        .parse()
        .map_err(|_| P4Error::InvalidX12("invalid PO1 quantity integer"))?;
    let unit_price_minor = parse_x12_price(po1[4], currency)?;

    if segments[6] != "CTT*1" {
        return Err(P4Error::InvalidX12(
            "invalid CTT transaction totals segment",
        ));
    }

    let se: Vec<&str> = segments[7].split('*').collect();
    if se.len() != 3 || se[0] != "SE" || se[1] != "6" || se[2] != message_key {
        return Err(P4Error::InvalidX12("SE transaction set trailer mismatch"));
    }

    let ge: Vec<&str> = segments[8].split('*').collect();
    if ge.len() != 3 || ge[0] != "GE" || ge[1] != "1" || ge[2] != gs[6] {
        return Err(P4Error::InvalidX12("GE functional group trailer mismatch"));
    }

    let iea: Vec<&str> = segments[9].split('*').collect();
    if iea.len() != 3 || iea[0] != "IEA" || iea[1] != "1" || iea[2] != isa[13] {
        return Err(P4Error::InvalidX12("IEA interchange trailer mismatch"));
    }

    let canonical_json = serde_json::json!({
        "message_key": message_key,
        "order_id": order_id,
        "quantity": quantity,
        "unit_price_minor": unit_price_minor,
        "currency": currency,
    });
    let bytes = serde_json::to_vec(&canonical_json).map_err(|_| DomainError::InvalidJson)?;
    Ok(domain::parse_order(&bytes)?)
}

/// Formats a deterministic 004010 fixture using the same IDs on ISA and GS.
pub fn format_x12_850(
    sender: &str,
    recipient: &str,
    control_number: &str,
    order: &Order,
    pad_to_bytes: Option<usize>,
) -> Result<Vec<u8>, P4Error> {
    format_x12_850_with_envelope(
        &X12Envelope {
            version: X12Version::V004010,
            interchange_sender: sender,
            interchange_recipient: recipient,
            interchange_control: control_number,
            group_sender: sender,
            group_recipient: recipient,
            group_control: control_number,
            date: "20261206",
            time: "1200",
        },
        order,
        pad_to_bytes,
    )
}

pub fn format_x12_850_with_envelope(
    envelope: &X12Envelope<'_>,
    order: &Order,
    pad_to_bytes: Option<usize>,
) -> Result<Vec<u8>, P4Error> {
    if !x12_key(envelope.interchange_sender, 1, 15)
        || !x12_key(envelope.interchange_recipient, 1, 15)
        || !x12_digits(envelope.interchange_control, 9)
        || !x12_key(envelope.group_sender, 2, 15)
        || !x12_key(envelope.group_recipient, 2, 15)
        || !x12_control(envelope.group_control, 1, 9)
        || !x12_digits(envelope.date, 8)
        || !x12_digits(envelope.time, 4)
        || !x12_key(&order.message_key, 4, 9)
    {
        return Err(P4Error::InvalidX12(
            "invalid outbound X12 identifiers, controls, or timestamp",
        ));
    }
    validate_order_for_format(order, P4Error::InvalidX12)?;
    let (version, group_version, repetition) = envelope.version.codes();
    let scale = x12_price_scale(&order.currency)? as usize;
    let price = if scale == 0 {
        order.unit_price_minor.to_string()
    } else {
        let factor = 10_i64.pow(scale as u32);
        format!(
            "{}.{:0scale$}",
            order.unit_price_minor / factor,
            order.unit_price_minor % factor
        )
    };
    let isa_date = &envelope.date[2..];
    let body = format!(
        "ISA*00*          *00*          *ZZ*{sender:<15}*ZZ*{recipient:<15}*{isa_date}*{time}*{repetition}*{version}*{ic}*0*P*>~\n\
         GS*PO*{group_sender}*{group_recipient}*{date}*{time}*{gc}*X*{group_version}~\n\
         ST*850*{message_key}~\n\
         BEG*00*SA*{order_id}**{date}~\n\
         CUR*BY*{currency}~\n\
         PO1*1*{quantity}*EA*{price}~\n\
         CTT*1~\n\
         SE*6*{message_key}~\n\
         GE*1*{gc}~\n\
         IEA*1*{ic}~",
        sender = envelope.interchange_sender,
        recipient = envelope.interchange_recipient,
        date = envelope.date,
        time = envelope.time,
        ic = envelope.interchange_control,
        gc = envelope.group_control,
        group_sender = envelope.group_sender,
        group_recipient = envelope.group_recipient,
        message_key = order.message_key,
        order_id = order.order_id,
        currency = order.currency,
        quantity = order.quantity,
    );
    let mut bytes = body.into_bytes();
    if let Some(target_len) = pad_to_bytes {
        if target_len > MAX_ENVELOPE_BYTES {
            return Err(P4Error::EnvelopeTooLarge);
        }
        if target_len < bytes.len() {
            return Err(P4Error::InvalidX12(
                "pad_to_bytes smaller than encoded payload",
            ));
        }
        bytes.resize(target_len, b' ');
    }
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(P4Error::EnvelopeTooLarge);
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryAxisState {
    Queued,
    Sending,
    TransportConfirmed,
    Unknown,
    Retryable,
    DeadLetter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FunctionalAckState {
    Awaiting,
    Accepted,
    RejectedAck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BusinessAckState {
    BusinessPending,
    BusinessAccepted,
    BusinessRejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AckAxis {
    TransportMdn(u64),
    /// UN/EDIFACT `CONTRL` syntax/functional acknowledgment.
    FunctionalContrl,
    /// ANSI ASC X12 `997` (or `999`) functional acknowledgment.
    FunctionalX12_997,
    /// UN/EDIFACT `ORDRSP` order response (business acceptance/rejection).
    BusinessOrdrsp,
    /// ANSI ASC X12 `855` Purchase Order Acknowledgment (business acceptance/rejection).
    BusinessX12_855,
}

/// Tracks the orthogonal state dimensions specified in §4 (`Delivery`, `FunctionalACK`, `BusinessACK`).
/// Ensures MDN receipt, EDIFACT `CONTRL`, and `ORDRSP` business outcomes are recorded independently,
/// out-of-order arrival is supported, and negative functional/business ACKs never trigger transport retries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiAxisDeliveryTracker {
    pub tenant: String,
    pub agreement_id: String,
    pub message_key: String,
    pub delivery_id: String,
    pub partner_supports_idempotent_retry: bool,
    pub delivery_state: DeliveryAxisState,
    pub transport_mdn_accepted: Option<bool>,
    #[serde(default = "first_transport_attempt")]
    transport_attempt: u64,
    pub functional_ack: FunctionalAckState,
    pub business_ack: BusinessAckState,
}

fn first_transport_attempt() -> u64 {
    1
}

impl MultiAxisDeliveryTracker {
    pub fn new(
        tenant: Tenant,
        agreement_id: impl Into<String>,
        message_key: impl Into<String>,
        delivery_id: impl Into<String>,
        partner_supports_idempotent_retry: bool,
    ) -> Self {
        Self {
            tenant: tenant.role().to_owned(),
            agreement_id: agreement_id.into(),
            message_key: message_key.into(),
            delivery_id: delivery_id.into(),
            partner_supports_idempotent_retry,
            delivery_state: DeliveryAxisState::Sending,
            transport_mdn_accepted: None,
            transport_attempt: first_transport_attempt(),
            functional_ack: FunctionalAckState::Awaiting,
            business_ack: BusinessAckState::BusinessPending,
        }
    }

    pub fn mark_transport_uncertain(&mut self) {
        if self.delivery_state == DeliveryAxisState::Sending
            && self.functional_ack == FunctionalAckState::Awaiting
            && self.business_ack == BusinessAckState::BusinessPending
        {
            self.delivery_state = DeliveryAxisState::Unknown;
        }
    }

    pub fn transport_attempt(&self) -> u64 {
        self.transport_attempt
    }

    pub fn record_ack(&mut self, axis: AckAxis, accepted: bool) -> Result<(), P4Error> {
        match axis {
            AckAxis::TransportMdn(attempt) => {
                if attempt != self.transport_attempt {
                    return Err(P4Error::StaleDeliveryAttempt);
                }
                if let Some(existing) = self.transport_mdn_accepted {
                    if existing != accepted {
                        return Err(P4Error::AckConflict);
                    }
                    return Ok(());
                }
                if !accepted
                    && (self.functional_ack != FunctionalAckState::Awaiting
                        || self.business_ack != BusinessAckState::BusinessPending)
                {
                    return Err(P4Error::AckConflict);
                }
                self.transport_mdn_accepted = Some(accepted);
                if accepted {
                    self.delivery_state = DeliveryAxisState::TransportConfirmed;
                } else if self.delivery_state != DeliveryAxisState::Queued {
                    self.delivery_state = DeliveryAxisState::Retryable;
                }
                Ok(())
            }
            AckAxis::FunctionalContrl | AckAxis::FunctionalX12_997 => {
                let target = if accepted {
                    FunctionalAckState::Accepted
                } else {
                    FunctionalAckState::RejectedAck
                };
                if self.functional_ack != FunctionalAckState::Awaiting
                    && self.functional_ack != target
                {
                    return Err(P4Error::AckConflict);
                }
                self.functional_ack = target;
                // Observing a functional CONTRL or X12 997 proves transport reached the partner even if MDN arrived late.
                self.confirm_transport_from_downstream_ack();
                Ok(())
            }
            AckAxis::BusinessOrdrsp | AckAxis::BusinessX12_855 => {
                let target = if accepted {
                    BusinessAckState::BusinessAccepted
                } else {
                    BusinessAckState::BusinessRejected
                };
                if self.business_ack != BusinessAckState::BusinessPending
                    && self.business_ack != target
                {
                    return Err(P4Error::AckConflict);
                }
                self.business_ack = target;
                self.confirm_transport_from_downstream_ack();
                Ok(())
            }
        }
    }

    fn confirm_transport_from_downstream_ack(&mut self) {
        if matches!(
            self.delivery_state,
            DeliveryAxisState::Unknown
                | DeliveryAxisState::Sending
                | DeliveryAxisState::Queued
                | DeliveryAxisState::Retryable
        ) {
            self.delivery_state = DeliveryAxisState::TransportConfirmed;
        }
    }

    /// Attempts to requeue an `Unknown` delivery. Rejects automatic resend unless the partner
    /// contract explicitly guarantees idempotent retry OR an operator supplies explicit authorization.
    /// Never resends once functional or business ACK has already been recorded.
    pub fn request_resend(&mut self, operator_authorized: bool) -> Result<(), P4Error> {
        if self.functional_ack != FunctionalAckState::Awaiting
            || self.business_ack != BusinessAckState::BusinessPending
        {
            return Err(P4Error::UnsafeAutoResend);
        }
        match self.delivery_state {
            DeliveryAxisState::Retryable => {
                self.delivery_state = DeliveryAxisState::Queued;
                Ok(())
            }
            DeliveryAxisState::Unknown => {
                if self.partner_supports_idempotent_retry || operator_authorized {
                    self.delivery_state = DeliveryAxisState::Queued;
                    Ok(())
                } else {
                    Err(P4Error::UnsafeAutoResend)
                }
            }
            _ => Err(P4Error::UnsafeAutoResend),
        }
    }

    /// Starts the queued retry and returns the attempt to bind to its outbound message ID.
    /// An ACK received before this transition still belongs to the previous attempt.
    pub fn start_retry(&mut self) -> Result<u64, P4Error> {
        if self.delivery_state != DeliveryAxisState::Queued
            || self.functional_ack != FunctionalAckState::Awaiting
            || self.business_ack != BusinessAckState::BusinessPending
        {
            return Err(P4Error::UnsafeAutoResend);
        }
        self.transport_attempt = self
            .transport_attempt
            .checked_add(1)
            .ok_or(P4Error::UnsafeAutoResend)?;
        self.transport_mdn_accepted = None;
        self.delivery_state = DeliveryAxisState::Sending;
        Ok(self.transport_attempt)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MigrationPhase {
    Active,
    IngressStopped,
    Drained,
    SourceFenced,
    DeltaVerified,
    CutOver,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellRouteEntry {
    pub tenant: String,
    pub active_cell_id: String,
    pub target_cell_id: Option<String>,
    pub routing_epoch: u64,
    pub phase: MigrationPhase,
    pub in_flight_deliveries: usize,
    pub unknown_deliveries_parked: usize,
    pub source_db_write_fenced: bool,
    pub source_egress_fenced: bool,
    pub source_ledger_digest: Option<String>,
}

/// Control-plane multi-cell router and migration coordinator (§2, `R14`, `INV-01..04`).
#[derive(Debug, Clone)]
pub struct CellControlPlane {
    agreements: BTreeMap<String, PartnerAgreement>,
    routes: BTreeMap<String, CellRouteEntry>,
    verified_cache: BTreeMap<String, (String, u64)>,
    control_plane_online: bool,
}

impl CellControlPlane {
    pub fn new(agreements: BTreeMap<String, PartnerAgreement>) -> Self {
        Self {
            agreements,
            routes: BTreeMap::new(),
            verified_cache: BTreeMap::new(),
            control_plane_online: true,
        }
    }

    pub fn set_control_plane_online(&mut self, online: bool) {
        self.control_plane_online = online;
    }

    /// Creates the initial route. An existing tenant must use migration to change cells or epochs.
    pub fn register_tenant_cell(
        &mut self,
        tenant: Tenant,
        cell_id: impl Into<String>,
        initial_epoch: u64,
    ) -> Result<(), P4Error> {
        if !self.control_plane_online {
            return Err(P4Error::ControlPlaneUnavailable);
        }
        if self.routes.contains_key(tenant.role()) {
            return Err(P4Error::TenantCellAlreadyRegistered);
        }
        let tenant_key = tenant.role().to_owned();
        let cell_id = cell_id.into();
        self.verified_cache
            .insert(tenant_key.clone(), (cell_id.clone(), initial_epoch));
        self.routes.insert(
            tenant_key.clone(),
            CellRouteEntry {
                tenant: tenant_key,
                active_cell_id: cell_id,
                target_cell_id: None,
                routing_epoch: initial_epoch,
                phase: MigrationPhase::Active,
                in_flight_deliveries: 0,
                unknown_deliveries_parked: 0,
                source_db_write_fenced: false,
                source_egress_fenced: false,
                source_ledger_digest: None,
            },
        );
        Ok(())
    }

    /// Resolves `(Tenant, cell_id, routing_epoch)` strictly from the authenticated `agreement_id`.
    /// When the control plane is offline, falls back to the verified cache for existing active routes.
    pub fn resolve_route_for_agreement(
        &self,
        agreement_id: &str,
    ) -> Result<(Tenant, String, u64), P4Error> {
        let agreement = self
            .agreements
            .get(agreement_id)
            .ok_or(P4Error::UnknownAgreement)?;
        let tenant = agreement.resolved_tenant()?;
        let tenant_key = tenant.role();
        if self.control_plane_online {
            let entry = self
                .routes
                .get(tenant_key)
                .ok_or(P4Error::UnknownAgreement)?;
            if entry.phase != MigrationPhase::Active && entry.phase != MigrationPhase::CutOver {
                return Err(P4Error::StaleRoutingEpoch);
            }
            Ok((tenant, entry.active_cell_id.clone(), entry.routing_epoch))
        } else {
            let (cell_id, epoch) = self
                .verified_cache
                .get(tenant_key)
                .ok_or(P4Error::ControlPlaneUnavailable)?;
            Ok((tenant, cell_id.clone(), *epoch))
        }
    }

    /// Verifies that a worker/sender operating on `(tenant, cell_id, worker_epoch)` is still authorized.
    pub fn verify_worker_fence(
        &self,
        tenant: Tenant,
        cell_id: &str,
        worker_epoch: u64,
    ) -> Result<(), P4Error> {
        let entry = self
            .routes
            .get(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.active_cell_id != cell_id || entry.routing_epoch != worker_epoch {
            return Err(P4Error::StaleRoutingEpoch);
        }
        if entry.phase != MigrationPhase::Active && entry.phase != MigrationPhase::CutOver {
            return Err(P4Error::StaleRoutingEpoch);
        }
        Ok(())
    }

    pub fn begin_migration(
        &mut self,
        tenant: Tenant,
        target_cell_id: impl Into<String>,
        in_flight_deliveries: usize,
    ) -> Result<(), P4Error> {
        if !self.control_plane_online {
            return Err(P4Error::ControlPlaneUnavailable);
        }
        let entry = self
            .routes
            .get_mut(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.phase != MigrationPhase::Active && entry.phase != MigrationPhase::CutOver {
            return Err(P4Error::InvalidMigrationPhase);
        }
        entry.target_cell_id = Some(target_cell_id.into());
        entry.in_flight_deliveries = in_flight_deliveries;
        entry.source_db_write_fenced = false;
        entry.source_egress_fenced = false;
        entry.source_ledger_digest = None;
        entry.phase = MigrationPhase::IngressStopped;
        self.verified_cache.remove(tenant.role());
        Ok(())
    }

    /// Drains in-flight deliveries: any unconfirmed send is parked as `UNKNOWN` rather than retried.
    pub fn drain_in_flight_to_unknown(&mut self, tenant: Tenant) -> Result<usize, P4Error> {
        let entry = self
            .routes
            .get_mut(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.phase != MigrationPhase::IngressStopped {
            return Err(P4Error::InvalidMigrationPhase);
        }
        let parked = entry.in_flight_deliveries;
        entry.unknown_deliveries_parked = entry
            .unknown_deliveries_parked
            .checked_add(parked)
            .ok_or(P4Error::ParkedDeliveryCountOverflow)?;
        entry.in_flight_deliveries = 0;
        entry.phase = MigrationPhase::Drained;
        Ok(parked)
    }

    /// Records confirmation of both the source cell DB write fence and the network/credential egress fence.
    pub fn confirm_source_fences(
        &mut self,
        tenant: Tenant,
        db_write_fenced: bool,
        egress_fenced: bool,
        source_ledger_digest: impl Into<String>,
    ) -> Result<(), P4Error> {
        let entry = self
            .routes
            .get_mut(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.phase != MigrationPhase::Drained {
            return Err(P4Error::InvalidMigrationPhase);
        }
        if entry.in_flight_deliveries > 0 {
            return Err(P4Error::InFlightDeliveriesRemain);
        }
        entry.source_db_write_fenced = db_write_fenced;
        entry.source_egress_fenced = egress_fenced;
        if !entry.source_db_write_fenced || !entry.source_egress_fenced {
            return Err(P4Error::SourceFenceIncomplete);
        }
        entry.source_ledger_digest = Some(source_ledger_digest.into());
        entry.phase = MigrationPhase::SourceFenced;
        Ok(())
    }

    pub fn verify_delta_copy(
        &mut self,
        tenant: Tenant,
        target_ledger_digest: &str,
    ) -> Result<(), P4Error> {
        let entry = self
            .routes
            .get_mut(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.phase != MigrationPhase::SourceFenced {
            return Err(P4Error::InvalidMigrationPhase);
        }
        if entry.source_ledger_digest.as_deref() != Some(target_ledger_digest) {
            return Err(P4Error::DeltaVerificationFailed);
        }
        entry.phase = MigrationPhase::DeltaVerified;
        Ok(())
    }

    pub fn cutover_epoch(&mut self, tenant: Tenant) -> Result<u64, P4Error> {
        if !self.control_plane_online {
            return Err(P4Error::ControlPlaneUnavailable);
        }
        let entry = self
            .routes
            .get_mut(tenant.role())
            .ok_or(P4Error::UnknownAgreement)?;
        if entry.phase != MigrationPhase::DeltaVerified {
            return Err(P4Error::InvalidMigrationPhase);
        }
        if !entry.source_db_write_fenced || !entry.source_egress_fenced {
            return Err(P4Error::SourceFenceIncomplete);
        }
        let epoch = entry
            .routing_epoch
            .checked_add(1)
            .ok_or(P4Error::RoutingEpochExhausted)?;
        let target = entry
            .target_cell_id
            .take()
            .ok_or(P4Error::InvalidMigrationPhase)?;
        entry.active_cell_id = target.clone();
        entry.routing_epoch = epoch;
        entry.phase = MigrationPhase::CutOver;
        self.verified_cache
            .insert(tenant.role().to_owned(), (target, entry.routing_epoch));
        Ok(entry.routing_epoch)
    }

    pub fn route_entry(&self, tenant: Tenant) -> Option<&CellRouteEntry> {
        self.routes.get(tenant.role())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityEvaluation {
    pub required_cells: usize,
    pub effective_cell_capacity_mps: usize,
    pub total_messages: usize,
    pub total_raw_bytes: usize,
    pub ingress_p50_ms: u64,
    pub ingress_p95_ms: u64,
    pub ingress_p99_ms: u64,
    pub processing_p50_ms: u64,
    pub processing_p95_ms: u64,
    pub processing_p99_ms: u64,
    pub max_cell_share_bps: u64,
    pub sample_latency_passed: bool,
}

#[derive(Debug, Clone)]
pub struct CapacitySample {
    pub tenant_id: String,
    pub cell_id: String,
    pub raw_bytes: usize,
    pub ingress_latency_ms: u64,
    pub processing_latency_ms: u64,
}

/// Calculates sizing and latency statistics from samples. This does not qualify a load run.
pub fn summarize_capacity_samples(
    peak_rate_mps: usize,
    validated_cell_capacity_mps: usize,
    headroom_pct: usize,
    samples: &[CapacitySample],
) -> CapacityEvaluation {
    let clamped_headroom = headroom_pct.min(100);
    let effective =
        ((validated_cell_capacity_mps as u128 * clamped_headroom as u128) / 100) as usize;
    let required_cells = if effective == 0 {
        0
    } else {
        peak_rate_mps.div_ceil(effective)
    };

    let mut ingress: Vec<u64> = samples.iter().map(|s| s.ingress_latency_ms).collect();
    let mut proc_lat: Vec<u64> = samples.iter().map(|s| s.processing_latency_ms).collect();
    ingress.sort_unstable();
    proc_lat.sort_unstable();

    let total_messages = samples.len();
    let total_raw_bytes = samples.iter().map(|s| s.raw_bytes).sum();

    let mut cell_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for sample in samples {
        *cell_counts.entry(sample.cell_id.as_str()).or_insert(0) += 1;
    }
    let max_cell_count = cell_counts.values().copied().max().unwrap_or(0);
    let max_cell_share_bps = if total_messages == 0 {
        0
    } else {
        ((max_cell_count as u64) * 10_000) / (total_messages as u64)
    };

    let ingress_p50_ms = percentile(&ingress, 50);
    let ingress_p95_ms = percentile(&ingress, 95);
    let ingress_p99_ms = percentile(&ingress, 99);
    let processing_p50_ms = percentile(&proc_lat, 50);
    let processing_p95_ms = percentile(&proc_lat, 95);
    let processing_p99_ms = percentile(&proc_lat, 99);

    let sample_latency_passed =
        total_messages > 0 && ingress_p99_ms <= 500 && processing_p99_ms <= 5_000;

    CapacityEvaluation {
        required_cells,
        effective_cell_capacity_mps: effective,
        total_messages,
        total_raw_bytes,
        ingress_p50_ms,
        ingress_p95_ms,
        ingress_p99_ms,
        processing_p50_ms,
        processing_p95_ms,
        processing_p99_ms,
        max_cell_share_bps,
        sample_latency_passed,
    }
}

/// Counts must describe the same cohort of unique valid messages in a contiguous
/// observation window. Include zeros for idle seconds and provisioned idle cells.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityBenchmarkObservation {
    pub offered_per_second: Vec<u64>,
    pub payload_bytes: BTreeMap<usize, u64>,
    pub ingress_ms: BTreeMap<u64, u64>,
    pub processing_ms: BTreeMap<u64, u64>,
    pub completed_by_cell: BTreeMap<String, u64>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct CapacityBenchmarkResult {
    pub observed_seconds: usize,
    pub completed_messages: u64,
    pub ingress_p99_ms: u64,
    pub processing_p99_ms: u64,
}

fn benchmark_offer_count(offered_per_second: &[u64]) -> Result<u64, P4Error> {
    use P4Error::InvalidCapacityBenchmark as Invalid;

    if offered_per_second.len() < 3_600 || offered_per_second.iter().any(|&rate| rate < 2_000) {
        return Err(Invalid(
            "expected at least 2,000 messages in each of 3,600 consecutive seconds",
        ));
    }
    let offered = offered_per_second
        .iter()
        .map(|&n| u128::from(n))
        .sum::<u128>();
    u64::try_from(offered).map_err(|_| Invalid("message count overflow"))
}

fn benchmark_cell_balance(cells: &BTreeMap<String, u64>, offered: u64) -> Result<(), P4Error> {
    use P4Error::InvalidCapacityBenchmark as Invalid;

    let offered = u128::from(offered);
    if cells.len() < 2
        || cells.keys().any(|name| name.trim().is_empty())
        || cells.values().map(|&n| u128::from(n)).sum::<u128>() != offered
    {
        return Err(Invalid(
            "cell completions must account for every offered message across multiple cells",
        ));
    }
    let n_cells = cells.len() as u128;
    // Compare each cell's deviation from the mean without rounding at the 15% boundary.
    if cells
        .values()
        .any(|&n| (u128::from(n) * n_cells).abs_diff(offered) * 100 > offered * 15)
    {
        return Err(Invalid("cell imbalance exceeds 15% of the mean"));
    }
    Ok(())
}

/// Rejects plans whose scheduled offers or expected cell counts cannot qualify.
/// Passing this check says nothing about execution or measured latencies.
pub fn validate_capacity_benchmark_plan(
    offered_per_second: &[u64],
    planned_by_cell: &BTreeMap<String, u64>,
) -> Result<(), P4Error> {
    benchmark_cell_balance(planned_by_cell, benchmark_offer_count(offered_per_second)?)
}

/// Qualifies the standard R12 load run, not monthly availability. Histogram counts
/// and cell completions must match the offered cohort; retries are not new offers.
pub fn evaluate_capacity_benchmark(
    observation: &CapacityBenchmarkObservation,
) -> Result<CapacityBenchmarkResult, P4Error> {
    use P4Error::InvalidCapacityBenchmark as Invalid;

    let completed_messages = benchmark_offer_count(&observation.offered_per_second)?;
    if observation.payload_bytes.len() != 1
        || observation.payload_bytes.get(&MAX_ENVELOPE_BYTES) != Some(&completed_messages)
    {
        return Err(Invalid("expected exactly 20 KiB for every offered message"));
    }
    benchmark_cell_balance(&observation.completed_by_cell, completed_messages)?;
    let offered = u128::from(completed_messages);
    let p99 = |histogram: &BTreeMap<u64, u64>| -> Result<u64, P4Error> {
        let count: u128 = histogram.values().map(|&n| u128::from(n)).sum();
        if count != offered {
            return Err(Invalid(
                "latency histogram must account for every offered message",
            ));
        }
        let rank = (offered * 99).div_ceil(100);
        let mut cumulative = 0;
        for (&ms, &n) in histogram {
            cumulative += u128::from(n);
            if cumulative >= rank {
                return Ok(ms);
            }
        }
        Err(Invalid("latency histogram is empty"))
    };
    let ingress_p99_ms = p99(&observation.ingress_ms)?;
    let processing_p99_ms = p99(&observation.processing_ms)?;
    if ingress_p99_ms > 500 || processing_p99_ms > 5_000 {
        return Err(Invalid(
            "p99 latency exceeds the ingress or processing threshold",
        ));
    }
    Ok(CapacityBenchmarkResult {
        observed_seconds: observation.offered_per_second.len(),
        completed_messages,
        ingress_p99_ms,
        processing_p99_ms,
    })
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() as u128 * pct as u128).div_ceil(100)) as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

/// Per-tenant fair scheduler with per-window quota to prevent noisy-neighbor starvation across cells.
#[derive(Debug, Clone)]
pub struct FairTenantScheduler {
    max_per_tenant_per_window: usize,
    counts: BTreeMap<String, usize>,
    known_digests: BTreeSet<String>,
}

impl FairTenantScheduler {
    pub fn new(max_per_tenant_per_window: usize) -> Self {
        Self {
            max_per_tenant_per_window,
            counts: BTreeMap::new(),
            known_digests: BTreeSet::new(),
        }
    }

    pub fn admit(&mut self, tenant_id: &str, raw_wire_bytes: &[u8]) -> Result<String, P4Error> {
        if raw_wire_bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(P4Error::EnvelopeTooLarge);
        }
        let count = self.counts.entry(tenant_id.to_owned()).or_insert(0);
        if *count >= self.max_per_tenant_per_window {
            return Err(P4Error::RateLimited);
        }
        *count += 1;
        let digest = raw::digest(raw_wire_bytes);
        self.known_digests.insert(digest.clone());
        Ok(digest)
    }

    pub fn reset_window(&mut self) {
        self.counts.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_agreements() -> BTreeMap<String, PartnerAgreement> {
        let mut map = BTreeMap::new();
        map.insert(
            "order-v1".to_owned(),
            PartnerAgreement {
                agreement_id: "order-v1".to_owned(),
                tenant: "edi_tenant_a".to_owned(),
                as2_from: "PARTNER_A".to_owned(),
                as2_to: "HORIZON_EDI".to_owned(),
                expected_cert_sha256: "cert-fp-tenant-a-001".to_owned(),
                partner_supports_idempotent_retry: false,
            },
        );
        map.insert(
            "order-v1-b".to_owned(),
            PartnerAgreement {
                agreement_id: "order-v1-b".to_owned(),
                tenant: "edi_tenant_b".to_owned(),
                as2_from: "PARTNER_B".to_owned(),
                as2_to: "HORIZON_EDI".to_owned(),
                expected_cert_sha256: "cert-fp-tenant-b-002".to_owned(),
                partner_supports_idempotent_retry: true,
            },
        );
        map
    }

    #[test]
    fn verifies_as2_exact_wire_bytes_mic_and_ignores_unauthenticated_tenant_hint() {
        let agreements = sample_agreements();
        let expected_order = Order {
            message_key: "MSG_A_001".to_owned(),
            order_id: "ORD_A_100".to_owned(),
            quantity: 12,
            unit_price_minor: 2_500,
            total_minor: 30_000,
            currency: "JPY".to_owned(),
        };
        let wire_bytes = format_edifact_orders(
            "PARTNER_A",
            "HORIZON_EDI",
            "IC_REF_01",
            &expected_order,
            Some(MAX_ENVELOPE_BYTES),
        )
        .unwrap();
        assert_eq!(wire_bytes.len(), MAX_ENVELOPE_BYTES);
        let mic = compute_mic_sha256(&wire_bytes);

        let req = As2InboundRequest {
            agreement_id: "order-v1",
            as2_from: "PARTNER_A",
            as2_to: "HORIZON_EDI",
            message_id: "<as2-msg-001@partner-a.example>",
            cert_sha256: "cert-fp-tenant-a-001",
            claimed_mic_sha256: &mic,
            // Malicious or misconfigured hint trying to route into tenant B:
            unauthenticated_tenant_hint: Some("edi_tenant_b"),
            raw_wire_bytes: &wire_bytes,
        };
        let verified = verify_as2_and_parse_edifact(&agreements, &req).unwrap();
        assert_eq!(verified.tenant(), Tenant::A);
        assert_eq!(verified.order(), &expected_order);
        assert_eq!(verified.wire_sha256(), mic);

        // Mutating even a single trailing whitespace byte on the wire must fail MIC verification
        // and emit a negative MDN with `durable_receipt_committed == false`.
        let mut tampered = wire_bytes.clone();
        tampered.pop();
        let bad_req = As2InboundRequest {
            raw_wire_bytes: &tampered,
            ..req
        };
        let (err, neg_mdn) = verify_as2_and_parse_edifact(&agreements, &bad_req).unwrap_err();
        assert_eq!(err, P4Error::MicMismatch);
        let neg_mdn = neg_mdn.unwrap();
        assert_eq!(
            neg_mdn.disposition,
            MdnDisposition::ErrorIntegrityCheckFailed
        );
        assert!(!neg_mdn.durable_receipt_committed);
    }

    #[test]
    fn tracks_four_separate_ack_dimensions_and_blocks_unsafe_auto_resend() {
        let mut tracker = MultiAxisDeliveryTracker::new(
            Tenant::A,
            "order-v1",
            "MSG_A_001",
            "11111111-2222-4333-8444-555555555555",
            false,
        );
        tracker.mark_transport_uncertain();
        assert_eq!(tracker.delivery_state, DeliveryAxisState::Unknown);
        // Non-idempotent partner must not be auto-resent without operator authorization:
        assert_eq!(
            tracker.request_resend(false),
            Err(P4Error::UnsafeAutoResend)
        );

        // Out-of-order functional CONTRL arrives before AS2 MDN and proves transport succeeded:
        tracker.record_ack(AckAxis::FunctionalContrl, true).unwrap();
        assert_eq!(
            tracker.delivery_state,
            DeliveryAxisState::TransportConfirmed
        );
        assert_eq!(tracker.functional_ack, FunctionalAckState::Accepted);

        // Business ORDRSP rejects the order on business grounds (e.g., out of stock),
        // while Transport MDN arrives confirming wire receipt:
        tracker.record_ack(AckAxis::BusinessOrdrsp, false).unwrap();
        tracker
            .record_ack(AckAxis::TransportMdn(tracker.transport_attempt()), true)
            .unwrap();
        assert_eq!(tracker.business_ack, BusinessAckState::BusinessRejected);
        assert_eq!(tracker.transport_mdn_accepted, Some(true));

        // Duplicate identical ACK is idempotent; contradictory ACK on the same axis fails:
        tracker.record_ack(AckAxis::BusinessOrdrsp, false).unwrap();
        assert_eq!(
            tracker.record_ack(AckAxis::BusinessOrdrsp, true),
            Err(P4Error::AckConflict)
        );
        // Negative business ACK must never be resent even with operator flag:
        assert_eq!(tracker.request_resend(true), Err(P4Error::UnsafeAutoResend));
    }

    #[test]
    fn enforces_cell_migration_drain_dual_fences_delta_verify_and_epoch_cutover() {
        let agreements = sample_agreements();
        let mut cp = CellControlPlane::new(agreements);
        cp.register_tenant_cell(Tenant::A, "cell-je-01", 1).unwrap();
        cp.register_tenant_cell(Tenant::B, "cell-je-02", 1).unwrap();

        let (tenant, cell, epoch) = cp.resolve_route_for_agreement("order-v1").unwrap();
        assert_eq!((tenant, cell.as_str(), epoch), (Tenant::A, "cell-je-01", 1));

        // Control plane outage uses verified cache for existing routes but blocks new migrations:
        cp.set_control_plane_online(false);
        assert_eq!(
            cp.resolve_route_for_agreement("order-v1").unwrap(),
            (Tenant::A, "cell-je-01".to_owned(), 1)
        );
        assert_eq!(
            cp.begin_migration(Tenant::A, "cell-je-03", 2),
            Err(P4Error::ControlPlaneUnavailable)
        );
        cp.set_control_plane_online(true);

        // Start migration with 2 in-flight deliveries:
        cp.begin_migration(Tenant::A, "cell-je-03", 2).unwrap();
        assert_eq!(
            cp.verify_worker_fence(Tenant::A, "cell-je-01", 1),
            Err(P4Error::StaleRoutingEpoch)
        );
        // Cannot fence before draining in-flight deliveries:
        assert_eq!(
            cp.confirm_source_fences(Tenant::A, true, true, "digest-v1"),
            Err(P4Error::InvalidMigrationPhase)
        );
        let parked = cp.drain_in_flight_to_unknown(Tenant::A).unwrap();
        assert_eq!(parked, 2);

        // DB write fence alone without egress fence is rejected (§2 R14):
        assert_eq!(
            cp.confirm_source_fences(Tenant::A, true, false, "digest-v1"),
            Err(P4Error::SourceFenceIncomplete)
        );
        cp.confirm_source_fences(Tenant::A, true, true, "digest-v1")
            .unwrap();

        // Delta mismatch blocks cutover:
        assert_eq!(
            cp.verify_delta_copy(Tenant::A, "wrong-digest"),
            Err(P4Error::DeltaVerificationFailed)
        );
        cp.verify_delta_copy(Tenant::A, "digest-v1").unwrap();

        let new_epoch = cp.cutover_epoch(Tenant::A).unwrap();
        assert_eq!(new_epoch, 2);
        assert_eq!(
            cp.resolve_route_for_agreement("order-v1").unwrap(),
            (Tenant::A, "cell-je-03".to_owned(), 2)
        );
        // Old cell and old epoch remain strictly denied:
        assert_eq!(
            cp.verify_worker_fence(Tenant::A, "cell-je-01", 1),
            Err(P4Error::StaleRoutingEpoch)
        );
        assert_eq!(
            cp.verify_worker_fence(Tenant::A, "cell-je-03", 1),
            Err(P4Error::StaleRoutingEpoch)
        );
        cp.verify_worker_fence(Tenant::A, "cell-je-03", 2).unwrap();
    }

    #[test]
    fn evaluates_20kib_capacity_sizing_fair_scheduling_and_latency_slo() {
        let mut scheduler = FairTenantScheduler::new(100);
        let mut samples = Vec::with_capacity(200);
        for i in 0..200 {
            let tenant = if i < 100 {
                "edi_tenant_a"
            } else {
                "edi_tenant_b"
            };
            let cell = if i < 100 { "cell-01" } else { "cell-02" };
            let order = Order {
                message_key: format!("MSG_{i:04}"),
                order_id: format!("ORD_{i:04}"),
                quantity: 5,
                unit_price_minor: 1_000,
                total_minor: 5_000,
                currency: "JPY".to_owned(),
            };
            let wire = format_edifact_orders(
                "PARTNER_A",
                "HORIZON_EDI",
                "IC_01",
                &order,
                Some(MAX_ENVELOPE_BYTES),
            )
            .unwrap();
            scheduler.admit(tenant, &wire).unwrap();
            samples.push(CapacitySample {
                tenant_id: tenant.to_owned(),
                cell_id: cell.to_owned(),
                raw_bytes: wire.len(),
                ingress_latency_ms: 120 + (i as u64 % 300),
                processing_latency_ms: 800 + (i as u64 * 15),
            });
        }
        // 101st message in the same window for tenant A is throttled by fair scheduler:
        assert_eq!(
            scheduler.admit("edi_tenant_a", b"{}"),
            Err(P4Error::RateLimited)
        );

        // §8 arithmetic sizing: 2,000 msg/s peak, 400 msg/s validated cell capacity, 60% headroom -> 240 msg/s effective -> 9 cells.
        let eval = summarize_capacity_samples(2_000, 400, 60, &samples);
        assert_eq!(eval.effective_cell_capacity_mps, 240);
        assert_eq!(eval.required_cells, 9);
        assert_eq!(eval.total_messages, 200);
        assert_eq!(eval.total_raw_bytes, 200 * MAX_ENVELOPE_BYTES);
        assert!(eval.ingress_p99_ms <= 500);
        assert!(eval.processing_p99_ms <= 5_000);
        assert_eq!(eval.max_cell_share_bps, 5_000);
        assert!(eval.sample_latency_passed);
    }

    #[test]
    fn verifies_as2_and_ansi_x12_850_with_997_and_855_ack_axes() {
        let agreements = sample_agreements();
        let expected_order = Order {
            message_key: "US850001".to_owned(),
            order_id: "PO_US_9001".to_owned(),
            quantity: 25,
            unit_price_minor: 4_995,
            total_minor: 124_875,
            currency: "USD".to_owned(),
        };
        let wire_bytes = format_x12_850(
            "PARTNER_A",
            "HORIZON_EDI",
            "000000901",
            &expected_order,
            Some(MAX_ENVELOPE_BYTES),
        )
        .unwrap();
        assert_eq!(wire_bytes.len(), MAX_ENVELOPE_BYTES);
        let mic = compute_mic_sha256(&wire_bytes);

        let req = As2InboundRequest {
            agreement_id: "order-v1",
            as2_from: "PARTNER_A",
            as2_to: "HORIZON_EDI",
            message_id: "<as2-x12-850@partner-a.example>",
            cert_sha256: "cert-fp-tenant-a-001",
            claimed_mic_sha256: &mic,
            unauthenticated_tenant_hint: Some("edi_tenant_b"),
            raw_wire_bytes: &wire_bytes,
        };
        let verified = verify_as2_and_parse_order(&agreements, &req).unwrap();
        assert_eq!(verified.tenant(), Tenant::A);
        assert_eq!(verified.order(), &expected_order);

        // Verify X12 997 functional ACK and X12 855 business ACK state machine parity
        let mut tracker = MultiAxisDeliveryTracker::new(
            Tenant::A,
            "order-v1",
            "MSG_US_850_01",
            "22222222-3333-4444-8555-666666666666",
            false,
        );
        tracker.mark_transport_uncertain();
        tracker
            .record_ack(AckAxis::FunctionalX12_997, true)
            .unwrap();
        assert_eq!(
            tracker.delivery_state,
            DeliveryAxisState::TransportConfirmed
        );
        assert_eq!(tracker.functional_ack, FunctionalAckState::Accepted);

        tracker.record_ack(AckAxis::BusinessX12_855, true).unwrap();
        assert_eq!(tracker.business_ack, BusinessAckState::BusinessAccepted);
        assert_eq!(
            tracker.record_ack(AckAxis::BusinessX12_855, false),
            Err(P4Error::AckConflict)
        );
    }
}
