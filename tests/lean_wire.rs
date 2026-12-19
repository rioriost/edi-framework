use edi_local::domain::{DomainError, Order, parse_order, valid_key};
use edi_local::p4_protocol::{
    As2InboundRequest, P4Error, PartnerAgreement, X12Envelope, X12Version, compute_mic_sha256,
    format_edifact_orders, format_x12_850, format_x12_850_with_envelope, parse_edifact_orders,
    parse_x12_850, verify_as2_and_parse_order,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const MAX_BYTES: usize = 20_480;
const ED: &str = "UNB+UNOA:3+FROM+TO+261206:1200+REF'\n\
UNH+M_01+ORDERS:D:96A:UN'\n\
BGM+220+Order-1+9'\n\
CUX+2:USD:9'\n\
QTY+21:3'\n\
PRI+AAA:12345'\n\
UNT+6+M_01'\n\
UNZ+1+REF'";
const X12: &str = "ISA*00*          *00*          *ZZ*I-SENDER       *ZZ*I-RECEIVER     *261206*1200*U*00401*000001234*0*P*>~\n\
GS*PO*G_SOURCE*G_TARGET*20261206*1200*456*X*004010~\n\
ST*850*M_01~\n\
BEG*00*SA*Order-1**20261206~\n\
CUR*BY*USD~\n\
PO1*1*3*EA*123.45~\n\
CTT*1~\n\
SE*6*M_01~\n\
GE*1*456~\n\
IEA*1*000001234~";
const JSON: &str = r#"{"message_key":"M_01","order_id":"Order-1","quantity":3,"unit_price_minor":12345,"currency":"USD"}"#;
const CURRENCIES: [&str; 8] = ["JPY", "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "SGD"];

fn canonical(order: &Order) -> Value {
    json!([
        "ok",
        [
            order.message_key,
            order.order_id,
            order.quantity,
            order.unit_price_minor,
            order.total_minor,
            order.currency,
            serde_json::to_string(order).unwrap()
        ]
    ])
}

fn domain_rejection(error: DomainError) -> Value {
    json!([match error {
        DomainError::TooLarge => "size",
        DomainError::InvalidJson => "json",
        DomainError::InvalidMessageKey => "message_key",
        DomainError::InvalidOrderId => "order_id",
        DomainError::InvalidQuantity => "quantity",
        DomainError::InvalidUnitPrice => "unit_price",
        DomainError::InvalidCurrency => "currency",
        DomainError::TotalOverflow => "total",
    }])
}

fn wire_rejection(error: P4Error) -> Value {
    match error {
        P4Error::EnvelopeTooLarge => json!(["size"]),
        P4Error::InvalidEdifact("unknown interchange header") => json!(["header"]),
        P4Error::InvalidEdifact(_) | P4Error::InvalidX12(_) => json!(["syntax"]),
        P4Error::InvalidOrder(error) => domain_rejection(error),
        error => panic!("unexpected wire API rejection: {error}"),
    }
}

fn parse_detected(raw: &[u8]) -> Result<Order, P4Error> {
    const CERT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let agreement = PartnerAgreement {
        agreement_id: "wire-trace".into(),
        tenant: "edi_tenant_a".into(),
        as2_from: "SYNTHETIC-FROM".into(),
        as2_to: "SYNTHETIC-TO".into(),
        expected_cert_sha256: CERT.into(),
        partner_supports_idempotent_retry: false,
    };
    let request = As2InboundRequest {
        agreement_id: "wire-trace",
        as2_from: "SYNTHETIC-FROM",
        as2_to: "SYNTHETIC-TO",
        message_id: "<wire-trace@example.invalid>",
        cert_sha256: CERT,
        claimed_mic_sha256: &compute_mic_sha256(raw),
        unauthenticated_tenant_hint: None,
        raw_wire_bytes: raw,
    };
    verify_as2_and_parse_order(
        &BTreeMap::from([(agreement.agreement_id.clone(), agreement)]),
        &request,
    )
    .map(|envelope| envelope.order().clone())
    .map_err(|(error, disposition)| {
        assert!(disposition.is_none(), "dispatch fixture must authenticate");
        error
    })
}

#[derive(Default)]
struct Trace {
    cases: Vec<(String, Value)>,
    input: String,
    parses: usize,
    formats: usize,
    core: usize,
}

impl Trace {
    fn log(&mut self, command: &str, label: &str, payload: &str, actual: Value) {
        writeln!(self.input, "{command}\t{payload}").unwrap();
        self.cases.push((format!("{command}: {label}"), actual));
    }

    fn bytes(&mut self, command: &str, label: &str, bytes: &[u8], actual: Value) {
        let mut payload = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(payload, "{byte:02x}").unwrap();
        }
        self.log(command, label, &payload, actual);
    }

    fn parse(&mut self, command: &str, label: &str, bytes: impl AsRef<[u8]>) {
        let bytes = bytes.as_ref();
        let actual = match command {
            "ed" => parse_edifact_orders(bytes),
            "x12" => parse_x12_850(bytes),
            "auto" => parse_detected(bytes),
            _ => unreachable!(),
        }
        .map_or_else(wire_rejection, |order| canonical(&order));
        self.parses += 1;
        self.bytes(command, label, bytes, actual);
    }

    fn json(&mut self, label: &str, bytes: impl AsRef<[u8]>) {
        let bytes = bytes.as_ref();
        let actual = parse_order(bytes).map_or_else(domain_rejection, |order| canonical(&order));
        self.core += 1;
        self.bytes("json", label, bytes, actual);
    }

    fn key(&mut self, key: &str) {
        self.core += 1;
        self.bytes(
            "key",
            &format!("{key:?}"),
            key.as_bytes(),
            json!(valid_key(key)),
        );
    }

    fn format(
        &mut self,
        command: &str,
        label: &str,
        envelope: Value,
        order: &Order,
        pad: Option<usize>,
        outcome: Result<Vec<u8>, P4Error>,
    ) {
        let payload = json!({
            "envelope": envelope,
            "fields": {
                "message_key": order.message_key,
                "order_id": order.order_id,
                "quantity": order.quantity,
                "unit_price_minor": order.unit_price_minor,
                "currency": order.currency,
            },
            "total": order.total_minor,
            "pad": pad,
        });
        let actual = match outcome {
            Ok(bytes) => {
                let (parse_command, parsed) = if command == "ed-out" {
                    ("ed", parse_edifact_orders(&bytes))
                } else {
                    ("x12", parse_x12_850(&bytes))
                };
                assert_eq!(parsed.as_ref(), Ok(order), "formatter round trip {label}");
                self.parses += 1;
                self.bytes(parse_command, label, &bytes, canonical(&parsed.unwrap()));
                json!(["ok", String::from_utf8(bytes).unwrap()])
            }
            Err(error) => wire_rejection(error),
        };
        self.formats += 1;
        self.log(command, label, &payload.to_string(), actual);
    }

    fn run(self) {
        let lean = std::env::var_os("LEAN_BIN").map_or_else(
            || {
                PathBuf::from(std::env::var_os("HOME").expect("HOME or LEAN_BIN must be set"))
                    .join(".elan/toolchains/leanprover--lean4---v4.19.0/bin/lean")
            },
            PathBuf::from,
        );
        let version = Command::new(&lean).arg("--version").output().unwrap();
        assert!(
            version.status.success()
                && String::from_utf8_lossy(&version.stdout).starts_with("Lean (version 4.19.0,"),
            "expected Lean 4.19.0: {}",
            String::from_utf8_lossy(&version.stdout)
        );
        let mut process = Command::new(lean)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["--run", "spec/lean/LocalWire.lean"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the 4.19.0 wire oracle");
        let mut input = process.stdin.take().unwrap();
        let writer = std::thread::spawn(move || input.write_all(self.input.as_bytes()));
        let output = process.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "wire oracle failed: {}\n{}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        writer.join().unwrap().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            stdout.lines().count(),
            self.cases.len(),
            "oracle vector count"
        );
        for ((label, actual), expected) in self.cases.iter().zip(stdout.lines()) {
            assert_eq!(
                *actual,
                serde_json::from_str::<Value>(expected).unwrap(),
                "{label}"
            );
        }
        println!(
            "Lean/Rust: {} matched wire and order vectors.",
            self.cases.len()
        );
        println!(
            "Wire cases: {} parses, {} formats, {} core.",
            self.parses, self.formats, self.core
        );
    }
}

fn edits(trace: &mut Trace, command: &str, input: &str, changes: &[(&str, &str)]) {
    for (old, new) in changes {
        assert_ne!(old, new);
        assert!(
            input.contains(old),
            "stale {command} fixture component: {old}"
        );
        trace.parse(
            command,
            &format!("{old:?} → {new:?}"),
            input.replacen(old, new, 1),
        );
    }
}

fn framing(trace: &mut Trace) {
    for (command, body, end) in [("ed", ED, '\''), ("x12", X12, '~')] {
        trace.parse(command, "canonical", body);
        trace.parse(command, "empty", []);
        trace.parse(command, "only whitespace", b"\r\n\t ");
        trace.parse(command, "invalid UTF-8", [0x80, 0xff]);
        trace.parse(
            command,
            "missing final terminator",
            body.strip_suffix(end).unwrap(),
        );
        trace.parse(
            command,
            "empty internal segment",
            body.replacen(end, &format!("{end} {end}"), 1),
        );
        trace.parse(command, "second final terminator", format!("{body}{end}"));
        trace.parse(
            command,
            "inter-segment and outer whitespace",
            format!(" \r\t\n{}\r\n\t ", body.replace('\n', " \r\t\n")),
        );
        trace.parse(
            command,
            "no inter-segment whitespace",
            body.replace('\n', ""),
        );
        trace.parse(command, "unsupported form feed", format!("\u{c}{body}"));
        trace.parse(command, "unsupported vertical tab", format!("{body}\u{b}"));
        trace.parse(command, "unsupported NBSP", format!("{body}\u{a0}"));
        trace.parse(command, "UTF-8 BOM", format!("\u{feff}{body}"));
        trace.parse(
            command,
            "trailing whitespace inside segment",
            body.replacen(end, &format!(" {end}"), 1),
        );
        trace.parse(command, "extra segment", format!("{body}UNKNOWN{end}"));
        trace.parse(command, "missing segment", body.split_once('\n').unwrap().1);
        trace.parse(command, "wrong segment order", {
            let mut segments: Vec<_> = body.lines().collect();
            segments.swap(2, 3);
            segments.join("\n")
        });
        for count in [31, 32, 33] {
            trace.parse(
                command,
                &format!("{count} segments"),
                format!("S{end}").repeat(count),
            );
        }
        let mut bytes = body.as_bytes().to_vec();
        bytes.resize(MAX_BYTES, b' ');
        trace.parse(command, "exact 20 KiB", &bytes);
        bytes.push(b' ');
        trace.parse(command, "over 20 KiB", &bytes);
        bytes[0] = 0xff;
        trace.parse(command, "size preempts invalid UTF-8", bytes);
    }
}

fn dispatch(trace: &mut Trace) {
    for (label, body) in [("EDIFACT", ED), ("X12", X12)] {
        trace.parse("auto", label, body);
        trace.parse(
            "auto",
            "whitespace before supported header",
            format!("\n \t\r{body}"),
        );
        trace.parse(
            "auto",
            "form feed recognized by dispatch but rejected by parser",
            format!("\u{c}{body}"),
        );
        trace.parse(
            "auto",
            "vertical tab not recognized by dispatch",
            format!("\u{b}{body}"),
        );
        trace.parse(
            "auto",
            "BOM is not an interchange header",
            format!("\u{feff}{body}"),
        );
    }
    for payload in [
        b"".as_slice(),
        b"UNB",
        b"ISA+",
        b"unb+",
        b"ISA*\xff",
        b"UNB+\xff",
        b"\xff",
    ] {
        trace.parse("auto", &format!("header bytes {payload:?}"), payload);
    }
    trace.parse(
        "auto",
        "size preempts header classification",
        vec![0; MAX_BYTES + 1],
    );
}

fn edifact(trace: &mut Trace) {
    edits(
        trace,
        "ed",
        ED,
        &[
            ("UNB+", "UNA+"),
            ("UNOA:3", "UNOA:4"),
            ("+FROM+", "++"),
            ("+TO+", "+T/O+"),
            ("+REF'", "+R ÉF'"),
            ("261206:1200", "0:987654321"),
            ("261206:1200", "2612061200"),
            ("261206:1200", ":1200"),
            ("261206:1200", "261206:"),
            ("261206:1200", "20261206:１２"),
            ("261206:1200", "261206:12:00"),
            ("+REF'", "+REF+EXTRA'"),
            ("UNH+", "UNK+"),
            ("ORDERS:D:96A:UN", "ORDERS:D:96B:UN"),
            ("ORDERS:D:96A:UN'", "ORDERS:D:96A:UN+X'"),
            ("BGM+", "BGO+"),
            ("BGM+220", "BGM+221"),
            ("Order-1+9", "Order-1+1"),
            ("Order-1", "bad order"),
            ("Order-1", ""),
            ("CUX+2:", "CUX+1:"),
            ("USD:9", "USD:1"),
            ("USD:9", "ZZZ:9"),
            ("USD:9", "usd:9"),
            ("USD:9", "US0:9"),
            ("USD:9", "US:9"),
            ("USD:9", "USDD:9"),
            ("USD:9", "UŞ:9"),
            ("QTY+21:", "QTY+20:"),
            ("PRI+AAA:", "PRI+AAB:"),
            ("UNT+6", "UNT+7"),
            ("UNT+6+M_01", "UNT+6+M_02"),
            ("UNT+6+M_01", "UNT+6+M_01+X"),
            ("UNZ+1", "UNZ+2"),
            ("UNZ+1+REF", "UNZ+1+REF2"),
            ("UNZ+1+REF", "UNZ+1+REF+X"),
        ],
    );
    for key in ["", "A", "é", "bad.key", &"k".repeat(64), &"k".repeat(65)] {
        trace.parse(
            "ed",
            &format!("message key {key:?}"),
            ED.replace("M_01", key),
        );
    }
    for quantity in [
        "+0003",
        "0",
        "-1",
        "-0",
        "2147483647",
        "-2147483648",
        "2147483648",
        "-2147483649",
        "",
        "+",
        "3 ",
        " 3",
        "3.0",
        "１",
    ] {
        trace.parse(
            "ed",
            &format!("quantity {quantity:?}"),
            ED.replace("QTY+21:3", &format!("QTY+21:{quantity}")),
        );
    }
    for (quantity, price) in [
        ("1", "9223372036854775807"),
        ("1", "9223372036854775808"),
        ("1", "-9223372036854775808"),
        ("1", "-9223372036854775809"),
        ("2", "4611686018427387903"),
        ("2", "4611686018427387904"),
        ("3", "+0000"),
        ("3", "-0"),
        ("3", "-1"),
        ("3", "123.45"),
        ("3", "1e1"),
        ("3", " 7"),
        ("3", ""),
        ("3", "+"),
    ] {
        trace.parse(
            "ed",
            &format!("price {price:?}, quantity {quantity}"),
            ED.replace("QTY+21:3", &format!("QTY+21:{quantity}"))
                .replace("PRI+AAA:12345", &format!("PRI+AAA:{price}")),
        );
    }
}

fn x12(trace: &mut Trace) {
    edits(
        trace,
        "x12",
        X12,
        &[
            ("ISA*", "ISB*"),
            ("ISA*00", "ISA*01"),
            ("*00*          *ZZ", "*01*          *ZZ"),
            ("          ", "         "),
            ("          ", "A         "),
            ("ZZ*I-SENDER", "!Z*I-SENDER"),
            ("ZZ*I-RECEIVER", "Z!*I-RECEIVER"),
            ("ZZ*I-SENDER", "a1*I-SENDER"),
            ("ZZ*I-RECEIVER", "B9*I-RECEIVER"),
            ("I-SENDER       ", "I              "),
            ("I-SENDER       ", "ABCDEFGHIJKLMNO"),
            ("I-SENDER       ", "                "),
            ("I-SENDER       ", "I-SENDER      "),
            ("I-SENDER       ", "               "),
            ("I-SENDER       ", " I-SENDER      "),
            ("I-RECEIVER     ", "I RECV         "),
            ("I-RECEIVER     ", "é-RECEIVER    "),
            ("*261206*", "*999999*"),
            ("*261206*", "*26120*"),
            ("*261206*", "*26120F*"),
            ("*1200*U*", "*9999*U*"),
            ("*1200*U*", "*1A00*U*"),
            ("*1200*U*", "*120*U*"),
            ("*U*00401*", "*X*00401*"),
            ("*U*00401*", "*U*00501*"),
            ("*U*00401*", "*U*00302*"),
            ("*000001234*0", "*00000123*0"),
            ("*000001234*0", "*00000123X*0"),
            ("*0*P*>", "*1*T*:"),
            ("*0*P*>", "*2*P*>"),
            ("*0*P*>", "*0*D*>"),
            ("*0*P*>", "*0*P*A"),
            ("*0*P*>", "*0*P*"),
            ("*0*P*>", "*0*P*>>"),
            ("GS*PO", "GS*IN"),
            ("GS*PO", "GD*PO"),
            ("*G_SOURCE*", "*A*"),
            ("*G_SOURCE*", "*G S*"),
            ("*G_SOURCE*", "*ABCDEFGHIJKLMNOP*"),
            ("*G_TARGET*", "*Z1*"),
            ("*G_TARGET*", "*Z/*"),
            ("*20261206*1200*456", "*00000000*1200*456"),
            ("*20261206*1200*456", "*2026120A*1200*456"),
            ("*20261206*1200*456", "*2026120*1200*456"),
            ("*456*X*", "**X*"),
            ("*456*X*", "*A6*X*"),
            ("*456*X*", "*1234567890*X*"),
            ("*456*X*", "*456*T*"),
            ("*004010~", "*005010~"),
            ("ST*850", "ST*860"),
            ("ST*850", "SJ*850"),
            ("ST*850*M_01", "ST*850*M_01*004010"),
            ("BEG*00", "BEG*01"),
            ("*SA*", "*DS*"),
            ("Order-1**", "Order-1*REL*"),
            ("**20261206", "**00000000"),
            ("**20261206", "**2026120"),
            ("**20261206", "**2026120A"),
            ("*Order-1*", "**"),
            ("*Order-1*", "*Order.1*"),
            ("CUR*BY", "CUR*SE"),
            ("CUR*BY", "CUQ*BY"),
            ("PO1*1*", "PO1*2*"),
            ("PO1*1*", "PO2*1*"),
            ("*EA*", "*KG*"),
            ("*123.45~", "*123.45*EXTRA~"),
            ("CTT*1", "CTT*2"),
            ("CTT*1", "CTT*1*3"),
            ("SE*6", "SE*7"),
            ("SE*6*M_01", "SE*6*M_02"),
            ("GE*1", "GE*2"),
            ("GE*1*456", "GE*1*000001234"),
            ("GE*1*456", "GE*1*0456"),
            ("IEA*1", "IEA*2"),
            ("IEA*1*000001234", "IEA*1*456"),
            ("IEA*1*000001234", "IEA*1*000001234*X"),
        ],
    );
    for time in [
        "",
        "123",
        "01234",
        "012345",
        "0123456",
        "01234567",
        "012345678",
        "12000X",
    ] {
        trace.parse(
            "x12",
            &format!("GS time {time:?}"),
            X12.replace("*1200*456", &format!("*{time}*456")),
        );
    }
    for control in ["0", "012345678", "000001234"] {
        trace.parse(
            "x12",
            &format!("independent GS control {control:?}"),
            X12.replace("*456", &format!("*{control}")),
        );
    }
    for key in ["", "ABC", "Ab_4", "ABCD12345", "ABCD123456", "00 1", "０01"] {
        trace.parse(
            "x12",
            &format!("ST/SE key {key:?}"),
            X12.replace("M_01", key),
        );
    }
    let v5010 = X12
        .replace("U*00401*", "^*00501*")
        .replace("004010~", "005010~");
    trace.parse("x12", "005010 without ST03", &v5010);
    edits(
        trace,
        "x12",
        &v5010,
        &[
            ("^*00501", "!*00501"),
            ("^*00501", "_*00501"),
            ("^*00501", ">*00501"),
            ("^*00501", "U*00501"),
            ("^*00501", "^^*00501"),
            ("*005010~", "*004010~"),
            ("ST*850*M_01~", "ST*850*M_01*005010~"),
            ("ST*850*M_01~", "ST*850*M_01*004010~"),
            ("ST*850*M_01~", "ST*850*M_01**005010~"),
            ("ST*850*M_01~", "ST*850*M_01*~"),
        ],
    );
    for quantity in [
        "+0003",
        "0003",
        "",
        "-0",
        "-1",
        "0",
        "2147483647",
        "2147483648",
        "-2147483648",
        "-2147483649",
        "3.0",
        "3 ",
        "3e0",
    ] {
        trace.parse(
            "x12",
            &format!("quantity {quantity:?}"),
            X12.replace("PO1*1*3", &format!("PO1*1*{quantity}")),
        );
    }
    for currency in CURRENCIES.into_iter().chain(["ZZZ", "jpy", "US", "US0"]) {
        for price in ["7", "07.5", "7.05", "7.005"] {
            trace.parse(
                "x12",
                &format!("{currency} {price}"),
                X12.replace("*USD~", &format!("*{currency}~"))
                    .replace("123.45", price),
            );
        }
    }
    for (qty, price) in [
        ("1", "92233720368547758.07"),
        ("1", "92233720368547758.08"),
        ("1", "92233720368547759.00"),
        ("1", "9223372036854775808"),
        ("2", "46116860184273879.03"),
        ("2", "46116860184273879.04"),
        ("3", "0"),
        ("3", "0.00"),
        ("3", "+1.20"),
        ("3", "-0"),
        ("3", " 1.20"),
        ("3", "1.20 "),
        ("3", "1."),
        ("3", ".5"),
        ("3", "1..2"),
        ("3", "1.2.3"),
        ("3", ""),
        ("3", "１.２"),
        ("3", "1E2"),
    ] {
        trace.parse(
            "x12",
            &format!("USD {price:?}, quantity {qty}"),
            X12.replace("PO1*1*3", &format!("PO1*1*{qty}"))
                .replace("123.45", price),
        );
    }
    let yen = X12.replace("*USD~", "*JPY~").replace("PO1*1*3", "PO1*1*1");
    for price in [
        "9223372036854775807",
        "9223372036854775808",
        "001",
        "1.0",
        "0.00",
    ] {
        trace.parse("x12", &format!("JPY {price}"), yen.replace("123.45", price));
    }
}

fn ed_output(trace: &mut Trace, label: &str, order: &Order, ids: [&str; 3], pad: Option<usize>) {
    let [sender, recipient, reference] = ids;
    trace.format(
        "ed-out",
        label,
        json!({"sender": sender, "recipient": recipient, "reference": reference}),
        order,
        pad,
        format_edifact_orders(sender, recipient, reference, order, pad),
    );
}

fn x12_envelope<'a>(version: X12Version, ids: [&'a str; 8]) -> X12Envelope<'a> {
    let [
        interchange_sender,
        interchange_recipient,
        interchange_control,
        group_sender,
        group_recipient,
        group_control,
        date,
        time,
    ] = ids;
    X12Envelope {
        version,
        interchange_sender,
        interchange_recipient,
        interchange_control,
        group_sender,
        group_recipient,
        group_control,
        date,
        time,
    }
}

fn x12_output(
    trace: &mut Trace,
    label: &str,
    order: &Order,
    envelope: &X12Envelope<'_>,
    pad: Option<usize>,
    default: bool,
) {
    let outcome = if default {
        format_x12_850(
            envelope.interchange_sender,
            envelope.interchange_recipient,
            envelope.interchange_control,
            order,
            pad,
        )
    } else {
        format_x12_850_with_envelope(envelope, order, pad)
    };
    trace.format(
        if default { "x12-default" } else { "x12-out" },
        label,
        json!({
            "v5010": envelope.version == X12Version::V005010,
            "interchange_sender": envelope.interchange_sender,
            "interchange_recipient": envelope.interchange_recipient,
            "interchange_control": envelope.interchange_control,
            "group_sender": envelope.group_sender,
            "group_recipient": envelope.group_recipient,
            "group_control": envelope.group_control,
            "date": envelope.date,
            "time": envelope.time,
        }),
        order,
        pad,
        outcome,
    );
}

fn formatting(trace: &mut Trace) {
    let ed = ["FROM", "TO", "REF"];
    let isa = [
        "I-SENDER",
        "I-RECEIVER",
        "000001234",
        "G_SOURCE",
        "G_TARGET",
        "456",
        "20261206",
        "1200",
    ];
    let x4010 = x12_envelope(X12Version::V004010, isa);
    let x5010 = x12_envelope(X12Version::V005010, isa);
    let baseline = parse_order(JSON.as_bytes()).unwrap();

    for (i, currency) in CURRENCIES.into_iter().enumerate() {
        for (quantity, price) in [(1, 0), (3, 5), (3, 12345), (1, i64::MAX), (i32::MAX, 1)] {
            let order = Order {
                message_key: format!("M-{i:07}"),
                order_id: format!("Order_{i}"),
                quantity,
                unit_price_minor: price,
                total_minor: i64::from(quantity) * price,
                currency: currency.into(),
            };
            let label = format!("{currency} quantity {quantity} price {price}");
            ed_output(trace, &label, &order, ed, None);
            x12_output(trace, &label, &order, &x4010, None, false);
            x12_output(trace, &label, &order, &x5010, None, false);
            x12_output(trace, &label, &order, &x4010, None, true);
        }
    }
    for slot in 0..3 {
        for bad in ["", "a+b", "unicode-é", &"x".repeat(65)] {
            let mut ids = ed;
            ids[slot] = bad;
            ed_output(
                trace,
                &format!("envelope field {slot}: {bad:?}"),
                &baseline,
                ids,
                None,
            );
        }
    }
    ed_output(
        trace,
        "64-byte IDs",
        &baseline,
        [&"A".repeat(64), &"B".repeat(64), &"C".repeat(64)],
        None,
    );
    let bad_isa: [&[&str]; 8] = [
        &["", "A*", "é", "ABCDEFGHIJKLMNOP"],
        &["", "Z~", "ABCDEFGHIJKLMNOP"],
        &["12345678", "1234567890", "H12345678"],
        &["A", "a*", "ABCDEFGHIJKLMNOP"],
        &["B", "b~", "ABCDEFGHIJKLMNOP"],
        &["", "0123456789", "123A"],
        &["2026120", "202612061", "20261X06"],
        &["120", "120000", "12A0"],
    ];
    for (slot, invalid) in bad_isa.into_iter().enumerate() {
        for bad in invalid {
            let mut ids = isa;
            ids[slot] = bad;
            x12_output(
                trace,
                &format!("envelope field {slot}: {bad:?}"),
                &baseline,
                &x12_envelope(X12Version::V005010, ids),
                None,
                false,
            );
        }
    }
    let non_calendar = x12_envelope(
        X12Version::V005010,
        [
            "A",
            "B",
            "000000000",
            "ABCDEFGHIJKLMNOP".get(..15).unwrap(),
            "RX",
            "0",
            "99999999",
            "9999",
        ],
    );
    x12_output(
        trace,
        "envelope width and non-calendar date/time",
        &baseline,
        &non_calendar,
        None,
        false,
    );
    x12_output(
        trace,
        "default sender also subject to GS minimum",
        &baseline,
        &non_calendar,
        None,
        true,
    );
    x12_output(
        trace,
        "default recipient and control overwritten independently",
        &baseline,
        &x5010,
        None,
        true,
    );

    for (label, order) in [
        (
            "illegal message",
            Order {
                message_key: "M+'.~".into(),
                ..baseline.clone()
            },
        ),
        (
            "short X12 message",
            Order {
                message_key: "M12".into(),
                ..baseline.clone()
            },
        ),
        (
            "long X12 message",
            Order {
                message_key: "M123456789".into(),
                ..baseline.clone()
            },
        ),
        (
            "empty order ID",
            Order {
                order_id: "".into(),
                ..baseline.clone()
            },
        ),
        (
            "order ID boundary 64",
            Order {
                order_id: "a".repeat(64),
                ..baseline.clone()
            },
        ),
        (
            "order ID boundary 65",
            Order {
                order_id: "a".repeat(65),
                ..baseline.clone()
            },
        ),
        (
            "invalid quantity zero",
            Order {
                quantity: 0,
                total_minor: 0,
                ..baseline.clone()
            },
        ),
        (
            "invalid quantity -1",
            Order {
                quantity: -1,
                ..baseline.clone()
            },
        ),
        (
            "negative price",
            Order {
                unit_price_minor: -1,
                total_minor: -3,
                ..baseline.clone()
            },
        ),
        (
            "invalid total",
            Order {
                total_minor: 1,
                ..baseline.clone()
            },
        ),
        (
            "overflow",
            Order {
                unit_price_minor: i64::MAX,
                ..baseline.clone()
            },
        ),
        (
            "lowercase currency",
            Order {
                currency: "usd".into(),
                ..baseline.clone()
            },
        ),
        (
            "unknown X12 currency",
            Order {
                currency: "ZZZ".into(),
                ..baseline.clone()
            },
        ),
    ] {
        ed_output(trace, label, &order, ed, None);
        x12_output(trace, label, &order, &x5010, None, false);
    }

    let ed_len = format_edifact_orders(ed[0], ed[1], ed[2], &baseline, None)
        .unwrap()
        .len();
    let x12_len = format_x12_850_with_envelope(&x5010, &baseline, None)
        .unwrap()
        .len();
    for (label, ed_target, x12_target) in [
        ("below encoded", ed_len - 1, x12_len - 1),
        ("exact encoded", ed_len, x12_len),
        ("one added space", ed_len + 1, x12_len + 1),
        ("max pad", MAX_BYTES, MAX_BYTES),
        ("oversize pad", MAX_BYTES + 1, MAX_BYTES + 1),
        ("zero pad", 0, 0),
    ] {
        ed_output(trace, label, &baseline, ed, Some(ed_target));
        x12_output(trace, label, &baseline, &x5010, Some(x12_target), false);
    }
}

fn core(trace: &mut Trace) {
    for byte in 0..=127u8 {
        let middle = char::from(byte);
        trace.key(&format!("a{middle}Z"));
    }
    for key in [
        "",
        "é",
        "Ａ",
        "😃",
        &"A0-_".repeat(16),
        &format!("{}a", "A0-_".repeat(16)),
    ] {
        trace.key(key);
    }
    trace.json("named object", JSON);
    trace.json("field order and whitespace",
        " \t\r\n{ \"currency\" : \"USD\", \"unit_price_minor\" : 12345, \"quantity\" : 3, \"order_id\" : \"Order-1\", \"message_key\" : \"M_01\" }\r\n");
    trace.json(
        "ASCII Unicode escapes in names and values",
        JSON.replace("message_key", r"message_\u006bey")
            .replace("M_01", r"M\u005f01"),
    );
    for (label, payload) in [
        ("array", r#"["M_01","Order-1",3,12345,"USD"]"#),
        ("empty object", "{}"),
        ("null", "null"),
        ("empty", ""),
        ("truncated", "{"),
        ("extra value", "{} {}"),
        (
            "missing member",
            r#"{"message_key":"m","order_id":"o","quantity":3,"unit_price_minor":0}"#,
        ),
    ] {
        trace.json(label, payload);
    }
    for key in [
        "message_key",
        "order_id",
        "quantity",
        "unit_price_minor",
        "currency",
    ] {
        trace.json(
            &format!("duplicate {key}"),
            format!(r#"{{"{key}":null,{}"#, &JSON[1..]),
        );
        trace.json(
            &format!("duplicate after all {key}"),
            format!(r#"{},{key:?}:null}}"#, &JSON[..JSON.len() - 1]),
        );
    }
    for (old, new) in [
        (r#""M_01""#, r#""""#),
        (r#""M_01""#, r#""bad.key""#),
        (r#""M_01""#, r#""\ud83d\ude03""#),
        (r#""M_01""#, r#""\ud83d""#),
        (r#""M_01""#, r#""\ude03""#),
        (r#""M_01""#, r#""\ud83d\u0000""#),
        (r#""M_01""#, r#""\u00g0""#),
        (r#""M_01""#, r#""\n""#),
        (r#""M_01""#, "\"\n\""),
        (r#""Order-1""#, r#""bad\/id""#),
        (r#""Order-1""#, "null"),
        (r#""Order-1""#, "1234"),
        (r#""Order-1""#, "[]"),
        (r#""USD""#, r#""usd""#),
        (r#""USD""#, r#""USé""#),
        (r#""USD""#, r#""ZZZ""#),
        (r#""USD""#, "true"),
        (r#""quantity""#, r#""unknown""#),
    ] {
        trace.json(
            &format!("{old} replacement {new:?}"),
            JSON.replace(old, new),
        );
    }
    for quantity in [
        "0",
        "-0",
        "-1",
        "+3",
        "03",
        "3.0",
        "3e0",
        "\"3\"",
        "2147483647",
        "2147483648",
        "-2147483648",
        "-2147483649",
        "null",
    ] {
        trace.json(
            &format!("quantity lexeme {quantity}"),
            JSON.replace(":3,", &format!(":{quantity},")),
        );
    }
    for price in [
        "0",
        "-0",
        "-1",
        "01",
        "0.0",
        "0e1",
        "9223372036854775807",
        "9223372036854775808",
        "-9223372036854775808",
        "-9223372036854775809",
    ] {
        trace.json(
            &format!("price lexeme {price}"),
            JSON.replace("12345", price),
        );
    }
    trace.json("unsupported VT", format!("\u{b}{JSON}"));
    trace.json("unsupported NBSP", format!("\u{a0}{JSON}"));
    trace.json("trailing token", format!("{JSON}x"));
    trace.json("unknown member", format!(r#"{{"extra":0,{}"#, &JSON[1..]));
    let mut bad_utf8 = JSON.as_bytes().to_vec();
    bad_utf8[16] = 0xff;
    trace.json("invalid UTF-8", &bad_utf8);
    let mut padded = JSON.as_bytes().to_vec();
    padded.resize(MAX_BYTES, b' ');
    trace.json("exact envelope limit", &padded);
    padded.push(b' ');
    trace.json("oversized valid JSON", &padded);
    padded[0] = 0xff;
    trace.json("size preempts JSON and UTF-8 validation", padded);
}

#[test]
#[ignore = "requires explicit execution with Lean 4.19.0"]
fn lean_wire_trace_matches_rust() {
    let mut trace = Trace::default();
    framing(&mut trace);
    dispatch(&mut trace);
    edifact(&mut trace);
    x12(&mut trace);
    formatting(&mut trace);
    core(&mut trace);
    trace.run();
}
