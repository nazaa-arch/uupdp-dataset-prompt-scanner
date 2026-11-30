import json
import tempfile
import unittest
from pathlib import Path

from pdp_scanner.cli import main as cli_main
from pdp_scanner.detectors import Severity, detect_pii_in_text, is_valid_nik_heuristic, redact_text
from pdp_scanner.scanner import sanitize_file, scan_path


class PDPScannerTests(unittest.TestCase):
    def test_nik_heuristic_and_redaction(self) -> None:
        self.assertTrue(is_valid_nik_heuristic("3578011505950001"))
        self.assertFalse(is_valid_nik_heuristic("9999999999999999"))

        sample = "Hubungi 081234567890 atau NIK 3578011505950001 (user@contoh.id)."
        findings = detect_pii_in_text(sample)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("ID_NIK", rule_ids)
        self.assertIn("ID_PHONE", rule_ids)
        self.assertIn("PII_EMAIL", rule_ids)

        cleaned = redact_text(sample)
        self.assertNotIn("3578011505950001", cleaned)
        self.assertIn("[REDACTED:ID_NIK]", cleaned)

    def test_csv_and_json_scan_with_minimization_score(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            csv_file = root / "pelanggan.csv"
            csv_file.write_text(
                "nama_lengkap,nik,email,catatan\n"
                "Budi Santoso,3578011505950001,budi@toko.id,Pelanggan aktif\n",
                encoding="utf-8",
            )
            json_file = root / "prompt.json"
            json_file.write_text(
                json.dumps({"prompt": "Tolong analisis NPWP 01.234.567.8-901.000", "no_rekening": "1234567890"}),
                encoding="utf-8",
            )

            report = scan_path(root)
            self.assertEqual(report.files_scanned, 2)
            self.assertEqual(report.max_severity, Severity.CRITICAL)
            self.assertLess(report.minimization_score, 100)
            self.assertTrue(report.should_fail("high"))

    def test_cli_fail_on_and_sanitize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_file = root / "agent.log"
            log_file.write_text("Prompt dikirim oleh +6281234567890 dengan key sk-abcdefghijklmnopqrstuv", encoding="utf-8")
            out_file = root / "clean.log"

            rc_fail = cli_main(["scan", str(log_file), "--fail-on", "critical"])
            self.assertEqual(rc_fail, 2)

            rc_san = cli_main(["sanitize", str(log_file), "--out", str(out_file)])
            self.assertEqual(rc_san, 0)
            self.assertIn("[REDACTED:SECRET_API_KEY]", out_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
