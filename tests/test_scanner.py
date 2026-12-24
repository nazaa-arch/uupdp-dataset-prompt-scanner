"""Comprehensive pytest suite for uupdp-dataset-prompt-scanner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pdp_scanner import uupdp_bridge
from pdp_scanner.cli import main as cli_main
from pdp_scanner.detectors import (
    Severity,
    detect_pii_in_text,
    is_valid_nik_heuristic,
    is_valid_npwp,
    luhn_check,
    match_sensitive_column,
    redact_text,
)
from pdp_scanner.scanner import redact_file, scan_path


def test_nik_strict_38_provinces_and_female_plus_40() -> None:
    # Male NIK in Jawa Timur (35), born 15-05-95
    assert is_valid_nik_heuristic("3578011505950001")
    # Female NIK (+40 -> day 55 = 15th) in Papua Pegunungan (95)
    assert is_valid_nik_heuristic("9501015505950002")
    # Spaced and hyphenated NIKs
    assert is_valid_nik_heuristic("3578 0155 0595 0001")
    assert is_valid_nik_heuristic("3578-0115-0595-0001")
    # Invalid province code (99, 10, 40)
    assert not is_valid_nik_heuristic("9978011505950001")
    assert not is_valid_nik_heuristic("1078011505950001")
    # Invalid calendar date (Feb 30 -> 300295 and female 700295)
    assert not is_valid_nik_heuristic("3578013002950001")
    assert not is_valid_nik_heuristic("3578017002950001")
    # Invalid zero serial suffix
    assert not is_valid_nik_heuristic("3578011505950000")


def test_spaced_nik_npwp_bank_phone_email_and_card_detection() -> None:
    sample = (
        "Pelamar HR: NIK 3578 0155 0595 0001, NPWP 01.234.567.8-901.000, "
        "NPWP: 3171011505950003, Rek BCA: 123456789012, HP +6281234567890, "
        "email sinta.dewi@contoh-hr.id, kartu 4532-0151-1283-0366."
    )
    findings = detect_pii_in_text(sample)
    rule_ids = {f.rule_id for f in findings}
    assert {
        "ID_NIK",
        "ID_NPWP",
        "ID_BANK_ACCOUNT",
        "ID_PHONE",
        "PII_EMAIL",
        "FIN_CARD",
    }.issubset(rule_ids)
    assert is_valid_npwp("01.234.567.8-901.000")
    assert is_valid_npwp("3171011505950003")
    assert luhn_check("4532-0151-1283-0366")
    assert not luhn_check("4532-0151-1283-0367")

    # Never use non-statutory "Data Kontak Pribadi"
    for f in findings:
        assert "Data Kontak Pribadi" not in f.pasal_uupdp
        assert "Data Kontak Pribadi" not in f.data_classification

    cleaned = redact_text(sample)
    assert "3578 0155 0595 0001" not in cleaned
    assert "01.234.567.8-901.000" not in cleaned
    assert "4532-0151-1283-0366" not in cleaned
    assert "[REDACTED:ID_NIK]" in cleaned
    assert "[REDACTED:FIN_CARD]" in cleaned


def test_biometric_cctv_and_medical_column_heuristics() -> None:
    for col in ("fingerprint_hash", "face_embedding", "foto_ktp", "medical_record", "cctv_face_crop"):
        meta = match_sensitive_column(col)
        assert meta is not None
        sev, pasal, control_id, classification = meta
        assert sev == Severity.CRITICAL
        assert "Pasal 4 ayat (2)" in pasal
        assert "Data Pribadi Spesifik" in classification
        assert control_id in {"uupdp-034-dpia", "uupdp-004-data-classification"}


def test_streaming_csv_tsv_jsonl_md_and_biometric_columns(tmp_path: Path) -> None:
    # Large-ish CSV processed in small chunks
    csv_file = tmp_path / "hr_biometric.csv"
    rows = ["employee_id,fingerprint_hash,face_embedding,foto_ktp,medical_record,nik,catatan"]
    for i in range(1, 26):
        rows.append(
            f"EMP-{i:03d},fp_hash_{i},[0.12,0.88],/bucket/ktp_{i}.jpg,sehat,357801150595{i:04d},aktif"
        )
    csv_file.write_text("\n".join(rows) + "\n", encoding="utf-8")

    # TSV file
    tsv_file = tmp_path / "recruitment.tsv"
    tsv_file.write_text(
        "kandidat\thasil_psikotes\temail\n"
        "Rina Kusuma\tDirekomendasikan\trina@contoh.id\n",
        encoding="utf-8",
    )

    # Streaming JSONL file (12 records across chunks of 5)
    jsonl_file = tmp_path / "cctv_prompts.jsonl"
    jsonl_lines = [
        json.dumps(
            {
                "id": idx,
                "cctv_frame_path": f"/cctv/lobby_{idx}.png",
                "prompt": f"Analisis wajah karyawan dengan HP 0812345678{idx:02d}",
            }
        )
        for idx in range(12)
    ]
    jsonl_file.write_text("\n".join(jsonl_lines) + "\n", encoding="utf-8")

    # Markdown prompt template
    md_file = tmp_path / "prompt.md"
    md_file.write_text(
        "# Prompt Evaluasi\nGunakan NIK 3171-0155-0595-0004 untuk verifikasi.\n",
        encoding="utf-8",
    )

    report = scan_path(tmp_path, chunk_size=5)
    assert report.files_scanned == 4
    assert report.records_scanned == 25 + 1 + 12 + 2
    assert report.max_severity == Severity.CRITICAL
    assert "uupdp-034-dpia" in report.triggered_control_ids
    assert "uupdp-004-data-classification" in report.triggered_control_ids
    assert report.minimization_score < 100

    # Verify Markdown and JSON outputs contain no non-statutory label
    md_output = report.to_markdown()
    assert "Data Kontak Pribadi" not in md_output
    assert "uupdp-034-dpia" in md_output


def test_sarif_2_1_0_export_and_cross_border_mapping(tmp_path: Path) -> None:
    prompt_file = tmp_path / "llm_prompt.txt"
    prompt_file.write_text(
        "Kirim ke LLM US: NIK 3578011505950001 dan key sk-abcdefghijklmnopqrstuvwx\n",
        encoding="utf-8",
    )

    sarif_out = tmp_path / "report.sarif"
    rc = cli_main(
        [
            "scan",
            str(prompt_file),
            "--format",
            "sarif",
            "--out",
            str(sarif_out),
            "--cross-border",
            "--fail-on",
            "high",
        ]
    )
    assert rc == 2
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "uupdp-dataset-prompt-scanner"
    assert len(run["results"]) >= 2
    control_ids = {r["properties"]["uupdp_control_id"] for r in run["results"]}
    assert "uupdp-056-crossborder-transfer" in control_ids
    assert "uupdp-035-security-encryption" in control_ids


def test_redact_mode_and_drop_sensitive_columns(tmp_path: Path) -> None:
    csv_file = tmp_path / "employees.csv"
    csv_file.write_text(
        "employee_id,fingerprint_hash,nik,notes\n"
        "EMP-01,abc123,3578011505950001,Hubungi 081234567890\n",
        encoding="utf-8",
    )
    out_csv = tmp_path / "employees.minimized.csv"

    rc = cli_main(["redact", str(csv_file), "--out", str(out_csv), "--drop-sensitive-columns"])
    assert rc == 0
    content = out_csv.read_text(encoding="utf-8")
    assert "fingerprint_hash" not in content
    assert "nik" not in content
    assert "3578011505950001" not in content
    assert "[REDACTED:ID_PHONE]" in content

    # Backward-compatible sanitize alias
    log_file = tmp_path / "agent.log"
    log_file.write_text("Token bocor sk-abcdefghijklmnopqrstuvwx", encoding="utf-8")
    out_log = tmp_path / "agent.clean.log"
    assert cli_main(["sanitize", str(log_file), "--out", str(out_log)]) == 0
    assert "[REDACTED:SECRET_API_KEY]" in out_log.read_text(encoding="utf-8")


def test_ci_exit_codes_any_medium_high_clean(tmp_path: Path) -> None:
    clean_file = tmp_path / "clean.txt"
    clean_file.write_text("Dataset sintetis aman tanpa data pribadi.\n", encoding="utf-8")
    assert cli_main(["scan", str(clean_file), "--fail-on", "any"]) == 0

    email_only = tmp_path / "email.txt"
    email_only.write_text("Kontak evaluasi: tim.qa@contoh.id\n", encoding="utf-8")
    assert cli_main(["scan", str(email_only), "--fail-on", "any"]) == 2
    assert cli_main(["scan", str(email_only), "--fail-on", "medium"]) == 2
    assert cli_main(["scan", str(email_only), "--fail-on", "high"]) == 0


def test_uupdp_mcp_skill_integration_and_graceful_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # 1. Live uupdp-mcp-skill when installed
    if uupdp_bridge.is_uupdp_skill_available():
        meta = uupdp_bridge.get_catalog_metadata()
        assert meta["source"] == "uupdp-mcp-skill"
        assert meta["catalog_version"].startswith("1.")
        ctrl = uupdp_bridge.resolve_control("uupdp-034-dpia")
        assert ctrl.source == "uupdp-mcp-skill"
        assert "Pasal 34" in ctrl.article

    # 2. Graceful fallback when uupdp-mcp-skill is unavailable
    monkeypatch.setattr(uupdp_bridge, "_try_import_uupdp_mcp", lambda: None)
    assert not uupdp_bridge.is_uupdp_skill_available()
    meta_fb = uupdp_bridge.get_catalog_metadata()
    assert meta_fb["source"] == "builtin-fallback"
    ctrl_fb = uupdp_bridge.resolve_control("uupdp-056-crossborder-transfer")
    assert ctrl_fb.source == "builtin-fallback"
    assert "Pasal 56" in ctrl_fb.article
    assert uupdp_bridge.validate_nik_strict("3578015505950001")
    assert not uupdp_bridge.validate_nik_strict("9978011505950001")

    # CLI controls command works cleanly in fallback mode too
    assert cli_main(["controls"]) == 0

    # Full scan works cleanly in fallback mode
    sample = tmp_path / "sample.txt"
    sample.write_text("NIK 3578011505950001", encoding="utf-8")
    report = scan_path(sample)
    assert report.to_dict()["uupdp_catalog"]["source"] == "builtin-fallback"
    assert redact_file(sample, tmp_path / "out.txt").exists()
