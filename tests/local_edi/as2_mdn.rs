use super::{LEASE, Lab, count};
use edi_local::{
    Receipt, Tenant,
    as2_mdn::{LocalMdnSigner, MdnError, SignedMdn},
    p4_protocol::{
        As2InboundRequest, PartnerAgreement, compute_mic_sha256, verify_as2_and_parse_order,
    },
};
use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Output},
};

pub(super) fn signing_fixture(directory: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let certificate = directory.join("signer.pem");
    let key = directory.join("key.pem");
    let openssl = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .filter(|path| path.is_absolute())
        .map(|path| path.join("openssl"))
        .find(|path| path.is_file())
        .expect("OpenSSL on PATH");
    let generated = Command::new(&openssl)
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=EDI Local MDN",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    (openssl, certificate, key)
}

pub(super) fn verify_smime(openssl: &Path, certificate: &Path, mime: &Path) -> Output {
    Command::new(openssl)
        .args([
            "cms",
            "-verify",
            "-inform",
            "SMIME",
            "-nointern",
            "-certfile",
        ])
        .arg(certificate)
        .arg("-CAfile")
        .arg(certificate)
        .args(["-no-CApath", "-no-CAstore"])
        .arg("-in")
        .arg(mime)
        .output()
        .unwrap()
}

#[test]
#[ignore = "requires OpenSSL CMS and the disposable PostgreSQL 17 lab"]
fn signed_mdn_follows_durable_receipt_and_verifies_as_smime() {
    let lab = Lab::new();
    let raw = lab.raw.path();
    let key_dir = tempfile::tempdir_in(&lab.socket).unwrap();
    let directory = key_dir.path();
    let (openssl, certificate, key) = signing_fixture(directory);
    let agreement = PartnerAgreement {
        agreement_id: "order-v1".into(),
        tenant: Tenant::A.role().into(),
        as2_from: "TEST-PARTNER".into(),
        as2_to: "TEST-RECEIVER".into(),
        expected_cert_sha256: "6a".repeat(32),
        partner_supports_idempotent_retry: false,
    };
    let agreements = BTreeMap::from([(agreement.agreement_id.clone(), agreement.clone())]);
    let payload = include_bytes!("../../fuzz/corpus/edifact_orders/d96a.edi");
    let request = As2InboundRequest {
        agreement_id: &agreement.agreement_id,
        as2_from: &agreement.as2_from,
        as2_to: &agreement.as2_to,
        message_id: "<purchase-1234@partner.test>",
        cert_sha256: &agreement.expected_cert_sha256,
        claimed_mic_sha256: &compute_mic_sha256(payload),
        unauthenticated_tenant_hint: None,
        raw_wire_bytes: payload,
    };
    let verified = verify_as2_and_parse_order(&agreements, &request).unwrap();
    let signer = |private_key| {
        LocalMdnSigner::new(
            openssl.clone(),
            certificate.clone(),
            private_key,
            Tenant::A,
            &agreement.as2_to,
        )
        .unwrap()
    };
    let missing_key = signer(directory.join("not-installed.pem"));
    let wrong_recipient = LocalMdnSigner::new(
        openssl.clone(),
        certificate.clone(),
        key.clone(),
        Tenant::A,
        "OTHER-RECEIVER",
    )
    .unwrap();
    let signer = signer(key);
    let response_id = "<receipt-1@receiver.test>";
    let mut tenant = lab.runtime(Tenant::A);
    let mut db = lab.db("edi_bootstrap");

    assert!(matches!(
        wrong_recipient.receive_unsigned_order(&mut tenant, raw, &verified, response_id),
        Err(MdnError::WrongSigningIdentity)
    ));
    assert!(matches!(
        signer.receive_unsigned_order(
            &mut tenant,
            raw,
            &verified,
            "<not a message id@receiver.test>"
        ),
        Err(MdnError::InvalidInput)
    ));
    let unavailable = tempfile::NamedTempFile::new_in(raw).unwrap();
    assert!(matches!(
        missing_key.receive_unsigned_order(&mut tenant, unavailable.path(), &verified, response_id),
        Err(MdnError::Receive(edi_local::Error::Storage(_)))
    ));
    let message_key = &verified.order().message_key;
    assert_eq!(count(&mut db, "inbox", message_key), 0);
    assert!(matches!(
        missing_key.receive_unsigned_order(&mut tenant, raw, &verified, response_id),
        Err(MdnError::SigningFailed(_))
    ));
    assert_eq!(count(&mut db, "inbox", message_key), 1);

    let (receipt, signed) = signer
        .receive_unsigned_order(&mut tenant, raw, &verified, response_id)
        .unwrap();
    assert_eq!(receipt, Receipt::Duplicate);
    let mut signed = signed.unwrap();
    assert_eq!(signed.headers["mime-version"], "1.0");
    assert_eq!(signed.headers["as2-version"], "1.0");
    assert_eq!(signed.headers["as2-from"], "TEST-RECEIVER");
    assert_eq!(signed.headers["as2-to"], "TEST-PARTNER");
    assert_eq!(signed.headers["message-id"], response_id);
    assert!(
        signed
            .body
            .split_inclusive(|&byte| byte == b'\n')
            .all(|line| line.ends_with(b"\r\n"))
    );

    let verify = |signed: &SignedMdn, path: &Path| {
        let mut mime = Vec::new();
        for (name, value) in &signed.headers {
            write!(mime, "{name}: {}\r\n", value.to_str().unwrap()).unwrap();
        }
        mime.extend_from_slice(b"\r\n");
        mime.extend_from_slice(&signed.body);
        fs::write(path, mime).unwrap();
        verify_smime(&openssl, &certificate, path)
    };
    let mime_path = directory.join("mdn.mime");
    let result = verify(&signed, &mime_path);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report = String::from_utf8(result.stdout).unwrap();
    for field in [
        "Content-Type: multipart/report; report-type=disposition-notification;",
        "Content-Type: message/disposition-notification",
        "Final-Recipient: rfc822; TEST-RECEIVER",
        "Original-Message-ID: <purchase-1234@partner.test>",
        "Disposition: automatic-action/MDN-sent-automatically; processed",
        "Received-content-MIC: FdkOYF0Upa7v5Vd7Ok52XpKJGHudesrTGimxVJKkL8w=, sha-256",
    ] {
        assert!(report.lines().any(|line| line == field), "{field}");
    }
    let inspect = Command::new(&openssl)
        .args(["cms", "-cmsout", "-print", "-inform", "SMIME", "-in"])
        .arg(&mime_path)
        .output()
        .unwrap();
    assert!(inspect.status.success());
    let cms = String::from_utf8(inspect.stdout).unwrap();
    assert!(cms.contains("sha256 (2.16.840.1.101.3.4.2.1)"));
    assert!(cms.contains("eContent: <ABSENT>"));
    let start = signed
        .body
        .windows(9)
        .position(|part| part == b"processed")
        .unwrap();
    signed.body[start] = b'P';
    assert!(!verify(&signed, &mime_path).status.success());

    let mut changed = payload.to_vec();
    changed.push(b' ');
    let changed_mic = compute_mic_sha256(&changed);
    let conflict = verify_as2_and_parse_order(
        &agreements,
        &As2InboundRequest {
            raw_wire_bytes: &changed,
            claimed_mic_sha256: &changed_mic,
            ..request
        },
    )
    .unwrap();
    let (receipt, signed) = signer
        .receive_unsigned_order(&mut tenant, raw, &conflict, response_id)
        .unwrap();
    assert_eq!(receipt, Receipt::Quarantined);
    assert!(signed.is_none());
    assert!(tenant.claim(message_key, LEASE).unwrap().is_some());
}
