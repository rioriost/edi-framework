"""Compare the Lean decision with the offline P3 public-leaf expiry checker."""

import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import ssl
import subprocess
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "spec" / "lean"
LAB = ROOT / "labs" / "p3" / "secret-rotation"
FIXTURES = LAB / "tests" / "fixtures"
LEAF = FIXTURES / "synthetic-expiry-leaf.pem"
CA = FIXTURES / "synthetic-expiry-ca.pem"
LEAF_PIN = "c8277c7a587880fc19d2d60441174db9316477c0dcb7bb6f793d3b56c7a39183"
CA_PIN = "9e7f996efa54f4ab81e67d2d64c03e620c4245eb1196239606cfd56354736988"
WRONG_PIN = "0" * 64
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
SECOND = timedelta(seconds=1)
START = datetime(2026, 1, 1, tzinfo=UTC)
DEADLINE = datetime(2027, 1, 1, tzinfo=UTC)
REFERENCE = datetime(2026, 12, 2, tzinfo=UTC)
CAPTURED = REFERENCE - timedelta(hours=12)
SYNTHETIC_DER = b"synthetic comparison bytes; not a real certificate"
THEOREMS = (
    "stale_observation_iff",
    "pinned_dates_iff",
    "expiry_admissible_iff",
    "expiry_decision_iff",
)

module_spec = importlib.util.spec_from_file_location("expiry", LAB / "scripts" / "check_certificate_expiry.py")
expiry = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(expiry)


def seconds(value):
    return (value - EPOCH) // SECOND


def stamp(value):
    return value.isoformat(timespec="seconds").removesuffix("+00:00") + "Z"


def leaf_dates(before, after):
    return {"dates": {"value": {"notBefore": seconds(before), "notAfter": seconds(after)}}}


def intake_der(der, details):
    return {"der": {"data": {"byteCount": len(der), "digest": hashlib.sha256(der).hexdigest(), "details": details}}}


def pem(der):
    return b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der) + b"\n-----END CERTIFICATE-----\n"


def openssl_time(value):
    month = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")[value.month - 1]
    return f"{month} {value.day:2} {value:%H:%M:%S} {value.year:04d} GMT"


class LeanCredentialExpiryComparison(unittest.TestCase):
    def setUp(self):
        self.vectors = []

    def add(self, label, intake, *, path=LEAF, pin=LEAF_PIN, observed=CAPTURED, as_of=REFERENCE, warn=30, age=24):
        query = {
            "request": {
                "expectedPin": pin,
                "observedAt": seconds(observed),
                "asOf": seconds(as_of),
                "warnDays": warn,
                "maxAgeHours": age,
            },
            "intake": intake,
        }
        args = [str(path), "--expected-sha256", pin, "--observed-at", stamp(observed), "--as-of", stamp(as_of)]
        if warn != 30:
            args.extend(("--warn-days", str(warn)))
        if age != 24:
            args.extend(("--max-age-hours", str(age)))
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = expiry.main(args)
        with self.subTest(case=label):
            if code == 3:
                self.assertEqual(stdout.getvalue(), "")
                invalid = re.fullmatch(r"(P3_CERTIFICATE_EXPIRY_INVALID) ([a-z_]+)\n", stderr.getvalue())
                self.assertIsNotNone(invalid, stderr.getvalue())
                marker, reason = invalid.groups()
                expected = {"code": code, "marker": marker, "reason": reason, "notAfter": None}
            else:
                self.assertEqual(stderr.getvalue(), "")
                success = re.fullmatch(
                    r"(P3_CERTIFICATE_EXPIRY_(?:OK|NEAR|OVERDUE)) "
                    r"not_after=([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)\n",
                    stdout.getvalue(),
                )
                self.assertIsNotNone(success, stdout.getvalue())
                marker, deadline = success.groups()
                expected = {"code": code, "marker": marker, "reason": None,
                            "notAfter": seconds(datetime.fromisoformat(deadline))}
            self.vectors.append((label, query, expected))

    def synthetic_dates(self, label, *, before=START, after=DEADLINE, data=SYNTHETIC_DER, **request):
        def x509(der, *args):
            self.assertEqual(der, data)
            if args == ("-outform", "DER"):
                return data
            self.assertEqual(args, ("-noout", "-startdate", "-enddate", "-ext", "basicConstraints"))
            return (f"notBefore={openssl_time(before)}\nnotAfter={openssl_time(after)}\n"
                    "X509v3 Basic Constraints:\n    CA:FALSE\n").encode("ascii")

        with (
            patch.object(expiry, "pem_to_der", return_value=data),
            patch.object(expiry, "openssl_x509", side_effect=x509),
        ):
            self.add(label, intake_der(data, leaf_dates(before, after)), pin=hashlib.sha256(data).hexdigest(), **request)

    def clock_vectors(self):
        for warn, age in ((1, 1), (30, 24)):
            window = warn * 86400
            age_limit = age * 3600
            for elapsed in (-1, 0, age_limit, age_limit + 1):
                for remaining in (-1, 0, 1, window, window + 1):
                    self.synthetic_dates(
                        f"warn={warn}, age={age}, elapsed={elapsed}, remaining={remaining}",
                        after=REFERENCE + remaining * SECOND,
                        observed=REFERENCE - elapsed * SECOND,
                        warn=warn,
                        age=age,
                    )

        for offset in (-1, 0, 1):
            self.synthetic_dates(f"notBefore minus observation = {offset}", before=CAPTURED + offset * SECOND)
        for duration in (-1, 0):
            self.synthetic_dates(f"notAfter minus notBefore = {duration}", after=START + duration * SECOND)
        self.synthetic_dates("large positive options", warn=10**25, age=10**25)
        historical = datetime(1966, 12, 2, tzinfo=UTC)
        self.synthetic_dates(
            "pre-epoch seconds", as_of=historical, observed=historical,
            before=historical - SECOND, after=historical + SECOND,
        )

    def preflight_vectors(self):
        future = REFERENCE + SECOND
        for label, req in (
            ("invalid options precede invalid pin and clock", {"warn": 0, "pin": "bad", "observed": future}),
            ("negative warning", {"warn": -1}),
            ("zero maximum age", {"age": 0}),
            ("negative maximum age", {"age": -1}),
            ("short pin precedes invalid clock", {"pin": LEAF_PIN[:-1], "observed": future}),
            ("overlong pin", {"pin": LEAF_PIN + "0"}),
            ("pin with newline", {"pin": LEAF_PIN[:-1] + "\n"}),
            ("non-hex pin", {"pin": LEAF_PIN[:-1] + "g"}),
            ("non-ASCII pin", {"pin": LEAF_PIN[:-3] + "Ａ"}),
            ("future capture precedes unavailable input", {"observed": future}),
            ("stale capture precedes unavailable input", {"observed": REFERENCE - timedelta(hours=24) - SECOND}),
        ):
            with patch.object(expiry, "read_pem", side_effect=AssertionError("invalid preflight read the input")):
                self.add(label, "unreadable", **req)

    def fixture_vectors(self):
        leaf_der = ssl.PEM_cert_to_DER_cert(LEAF.read_text(encoding="ascii"))
        ca_der = ssl.PEM_cert_to_DER_cert(CA.read_text(encoding="ascii"))
        leaf = intake_der(leaf_der, leaf_dates(START, DEADLINE))
        self.add("real synthetic leaf at the warning threshold", leaf)
        self.add("one second before the warning threshold", leaf, as_of=REFERENCE - SECOND)
        self.add("uppercase independent pin", leaf, pin=LEAF_PIN.upper())
        self.add("smaller warning window", leaf, warn=29)
        self.add("real synthetic leaf at exact expiry", leaf, observed=DEADLINE - SECOND, as_of=DEADLINE)
        self.add("real synthetic leaf observed after expiry", leaf, observed=DEADLINE + SECOND, as_of=DEADLINE + SECOND)
        self.add("stale fixture cannot report overdue", leaf, as_of=DEADLINE)
        self.add("wrong independent pin", leaf, pin=WRONG_PIN)
        self.add("correctly pinned CA is not a leaf", intake_der(ca_der, "notLeaf"), path=CA, pin=CA_PIN)
        self.add("pin mismatch precedes leaf extraction", intake_der(ca_der, "notLeaf"), path=CA)
        self.add("missing public certificate", "unreadable", path=FIXTURES / "missing.pem")
        for label, data in (
            ("multiple certificates", LEAF.read_bytes() + CA.read_bytes()),
            ("oversized PEM", b"x" * 32769),
        ):
            with patch.object(expiry, "read_pem", return_value=data):
                self.add(label, "malformed")
        for label, der in (("malformed DER", b"\x30\x00"), ("trailing DER byte", leaf_der + b"\x00")):
            with patch.object(expiry, "read_pem", return_value=pem(der)):
                self.add(label, intake_der(der, "malformed"), pin=hashlib.sha256(der).hexdigest())

    def evidence_failure_vectors(self):
        self.synthetic_dates("maximum decoded DER length is inclusive", data=b"x" * 32768)
        for label, data, openssl, details in (
            ("empty DER", b"", None, "malformed"),
            ("oversized decoded DER", b"x" * 32769, None, "malformed"),
            ("OpenSSL unavailable", SYNTHETIC_DER, FileNotFoundError(), "opensslUnavailable"),
            ("OpenSSL timeout", SYNTHETIC_DER, subprocess.TimeoutExpired("openssl", 8), "opensslUnavailable"),
        ):
            with (
                patch.object(expiry, "pem_to_der", return_value=data),
                patch.object(expiry.subprocess, "run", side_effect=openssl) as called,
            ):
                self.add(label, intake_der(data, details), pin=hashlib.sha256(data).hexdigest())
            if openssl is None:
                called.assert_not_called()

    def test_offline_checker_matches_lean(self):
        self.clock_vectors()
        self.preflight_vectors()
        self.fixture_vectors()
        self.evidence_failure_vectors()

        lean = os.environ.get("LEAN_BIN", "lean")
        version = subprocess.run([lean, "--version"], cwd=SPEC, text=True, capture_output=True,
                                 check=True, timeout=20)
        self.assertRegex(version.stdout, r"Lean \(version 4\.19\.0,")
        model = SPEC / "LocalCredentialExpiry.lean"
        proofs = [f"LocalCredentialExpiry.{name}" for name in THEOREMS]
        checked = subprocess.run(
            [lean, "-DwarningAsError=true", "--stdin"], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input=model.read_text(encoding="utf-8") + "".join(f"\n#print axioms {name}\n" for name in proofs),
        )
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertEqual(checked.stdout.splitlines(), [f"'{name}' does not depend on any axioms" for name in proofs])

        compared = subprocess.run(
            [lean, "--run", model.name], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input="".join(f"{json.dumps(query, ensure_ascii=False)}\n" for _, query, _ in self.vectors),
        )
        self.assertEqual(compared.returncode, 0, compared.stderr + compared.stdout[:500])
        output = compared.stdout.splitlines()
        self.assertEqual(len(output), len(self.vectors))
        for (label, _, expected), answer in zip(self.vectors, output, strict=True):
            with self.subTest(case=label):
                self.assertEqual(json.loads(answer), expected)
        print(f"Lean/Python: {len(output)} matched credential expiry vectors.")


if __name__ == "__main__":
    unittest.main()
