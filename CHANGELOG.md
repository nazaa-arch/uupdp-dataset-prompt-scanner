# Changelog

All notable changes to **uupdp-dataset-prompt-scanner** are documented in this file.

## [1.0.0] - 2026-12-27 (`update`)

### Stable Release
- Promoted to stable `v1.0.0` release.

## [0.2.0] - 2026-12-24

### Added
- Native integration with legal-reviewed `uupdp-mcp-skill>=1.1.0,<2.0.0` via `[uupdp]` optional extra (`pdp_scanner/uupdp_bridge.py`) with graceful zero-dependency fallback.
- Streaming chunk processing for `CSV`, `TSV`, `JSON`, `JSONL`, `TXT`, `Markdown`, and `LOG` files/directories (`--chunk-size`).
- Spaced/hyphenated Indonesian NIK detection with strict 38-province Kemendagri code + female `+40` calendar validation, 15/16-digit NPWP, contextual Indonesian bank account (`ID_BANK_ACCOUNT`), and Luhn-validated card detection.
- Biometric, CCTV, medical, and recruitment column-header & metadata heuristics (`fingerprint_hash`, `face_embedding`, `foto_ktp`, `cctv_face_crop`, `medical_record`, `hasil_psikotes`) mapped to statutory UU PDP Pasal 4 ayat (2) Data Pribadi Spesifik and `uupdp-034-dpia` / `uupdp-004-data-classification`.
- Data minimization & safe redaction CLI subcommand `redact` with `--drop-sensitive-columns` (preserving `sanitize` as backward-compatible alias) and `controls` subcommand.
- **SARIF 2.1.0** report export (`--format sarif`), `--out` file export, `--cross-border` (`uupdp-056-crossborder-transfer`) mode, and `--fail-on any|low|medium|high|critical` CI gate.
- `pyproject.toml` packaging, `ruff` lint checks, and comprehensive `pytest` suite in GitHub Actions CI.

## [0.1.1] - 2026-12-19 (`update`)

### Added
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running `unittest` on Python 3.11 and 3.13.
- CI status, update (`2026-12-19`), and MIT license badges in `README.md`.
- Repository `update` label and topic metadata for automated maintenance tracking.

## [0.1.0] - Senin, 30 November 2026 (19.20 WIB)

### Added
- Initial MVP implementation for **PII & UU PDP Scanner CLI untuk Dataset/Prompt AI**.
