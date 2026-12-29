import base64
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from urllib.parse import quote

from agent_secret_canary_leak_detector import (
    CanaryDetectorError,
    CanaryVault,
    generate_canary_token,
    scan_payload,
    scan_tool_call,
    shannon_entropy,
)
from agent_secret_canary_leak_detector.cli import main


class TestAgentSecretCanaryLeakDetector(unittest.TestCase):
    def test_deterministic_canary_minting(self):
        t1 = generate_canary_token("seed-1", "db_secret", prefix="CNRY_")
        t2 = generate_canary_token("seed-1", "db_secret", prefix="CNRY_")
        t3 = generate_canary_token("seed-2", "db_secret", prefix="CNRY_")
        self.assertEqual(t1.token, t2.token)
        self.assertNotEqual(t1.token, t3.token)
        self.assertTrue(t1.token.startswith("CNRY_"))

    def test_detects_raw_and_encoded_canary_variants(self):
        vault = CanaryVault(seed="vault-seed")
        canary = vault.mint("stripe_canary")
        b64 = base64.b64encode(canary.token.encode("utf-8")).decode("ascii")
        url_enc = quote(canary.token, safe="")
        rev = canary.token[::-1]

        for payload in (canary.token, b64, url_enc, rev):
            report = scan_payload({"out": payload}, source="http", vault=vault)
            self.assertTrue(report.leaked)
            self.assertEqual(report.findings[0].canary_id, canary.canary_id)
            self.assertIn(f"[CANARY_REDACTED:{canary.canary_id}]", report.redacted_payload["out"])

    def test_detects_prefix_signatures_in_nested_tool_args(self):
        report = scan_tool_call(
            "send_webhook",
            {"headers": {"X-Auth": "ghp_ABCDEF1234567890abcdef123456"}, "body": "AKIAIOSFODNN7EXAMPLE"},
        )
        self.assertTrue(report.leaked)
        detectors = {f.detector for f in report.findings}
        self.assertIn("SIGNATURE:GITHUB_TOKEN", detectors)
        self.assertIn("SIGNATURE:AWS_ACCESS_KEY", detectors)

    def test_entropy_detector_flags_unknown_high_entropy_secret_but_ignores_benign_sha256(self):
        secret = "Zx9!kL2pQ8mR4vT7wY3nB6cF5hJ1"
        self.assertGreater(shannon_entropy("Zx9kL2pQ8mR4vT7wY3nB6cF5hJ1"), 4.2)
        rep_bad = scan_payload(f"token=Zx9kL2pQ8mR4vT7wY3nB6cF5hJ1", entropy_threshold=4.2)
        self.assertTrue(rep_bad.leaked)
        self.assertEqual(rep_bad.findings[0].detector, "HIGH_ENTROPY_TOKEN")

        benign_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        rep_ok = scan_payload(f"digest={benign_sha} text={secret[:4]}")
        self.assertFalse(rep_ok.leaked)

    def test_invalid_inputs_raise_error(self):
        with self.assertRaises(CanaryDetectorError):
            generate_canary_token("", "label")
        with self.assertRaises(CanaryDetectorError):
            scan_tool_call("", {})
        with self.assertRaises(CanaryDetectorError):
            scan_payload("ok", entropy_threshold=0)

    def test_cli_demo_and_input_file(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo = json.loads(buf.getvalue())
        self.assertFalse(demo["reports"]["stdout_ok"]["leaked"])
        self.assertTrue(demo["reports"]["http_post"]["leaked"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "scan.json"
            p.write_text(json.dumps({"payload": "clean output message"}), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertFalse(json.loads(buf2.getvalue())["leaked"])
