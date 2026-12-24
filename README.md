# uupdp-dataset-prompt-scanner

[![CI](https://github.com/nazaa-arch/uupdp-dataset-prompt-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/uupdp-dataset-prompt-scanner/actions/workflows/ci.yml) ![Version](https://img.shields.io/badge/version-0.2.0-0969da) ![UU PDP](https://img.shields.io/badge/UU%20PDP-uupdp--mcp--skill%201.1%2B-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Pemindai PII, metadata biometrik/CCTV/rekrutmen, dan kepatuhan minimisasi data **UU No. 27 Tahun 2022 (UU PDP)** untuk dataset, prompt, dan log AI (`CSV`, `TSV`, `JSON`, `JSONL`, `TXT`, `Markdown`, `LOG`) dengan pemrosesan **streaming chunk** serta integrasi katalog hukum [`uupdp-mcp-skill>=1.1.0`](https://github.com/nazaa-arch/uupdp-mcp-skill) (*graceful fallback* jika tidak terpasang).

> **Catatan**: Alat ini adalah alat bantu teknis untuk tim rekayasa dan kepatuhan, bukan nasihat hukum.

## Fitur Utama

- **Pemindaian Streaming Multi-Format**: Mendukung `CSV`, `TSV`, `JSON`, `JSONL`, `TXT`, `Markdown`, dan `LOG` (file tunggal atau direktori rekursif) dengan *streaming chunk processing* agar hemat memori pada dataset besar.
- **Deteksi PII Indonesia & Global Akurat**:
  - **NIK (16 digit)** format rapat, spasi, maupun tanda hubung (`3578 0155 0595 0001`, `3578-0115-0595-0001`) dengan validasi ketat **38 kode provinsi Kemendagri** (termasuk pemekaran Papua 93–96), kalender tanggal lahir (**+40 untuk perempuan**), dan nomor urut non-nol.
  - **NPWP** (15 digit terformat & 16 digit NIK-NPWP), **PHONE_ID** (`+62`/`62`/`08`), **EMAIL**, **BANK_ACCOUNT** (kontekstual bank Indonesia), **CARD** (tervalidasi Luhn), serta **API Key / Secret Token**.
- **Heuristik Kolom & Metadata Biometrik / CCTV / HR**: Mendeteksi header & field seperti `fingerprint_hash`, `face_embedding`, `foto_ktp`, `cctv_face_crop`, `medical_record`, `hasil_psikotes`, dan `no_rekening` yang dipetakan ke **Pasal 4 ayat (2) Data Pribadi Spesifik** dan **Pasal 4 ayat (3) Data Pribadi Umum**.
- **Integrasi Native `uupdp-mcp-skill>=1.1.0`**: Memetakan setiap temuan ke kontrol resmi katalog UU PDP (`uupdp-004-data-classification`, `uupdp-034-dpia`, `uupdp-035-security-encryption`, `uupdp-056-crossborder-transfer`), ditinjau secara hukum oleh *Alvi Rahmawati, S.H.*, dengan *offline fallback* bawaan tanpa dependensi wajib.
- **Mode Minimisasi & Redaksi Aman (`redact`)**: Redaksi streaming teks/log/JSONL dan opsi `--drop-sensitive-columns` untuk menghapus kolom sensitif pada CSV/TSV sebelum dikirim ke LLM/MCP.
- **Ekspor Laporan SARIF 2.1.0, JSON, & Markdown + CI Gate**: Mendukung `--format sarif|json|md` (siap diunggah ke GitHub Code Scanning) serta `--fail-on any|low|medium|high|critical` (exit code `2`).

## Instalasi

```bash
# Inti zero-dependency
pip install -e .

# Direkomendasikan: dengan katalog resmi uupdp-mcp-skill (>=1.1.0)
pip install -e ".[uupdp]"

# Untuk pengembangan & pengujian (pytest + ruff + uupdp-mcp-skill)
pip install -e ".[dev]"
```

## Contoh Penggunaan

```bash
# 1. Pindai dataset HR/CCTV/prompt dan ekspor SARIF 2.1.0 untuk CI gate
uupdp-scan scan ./datasets/ --format sarif --out scan.sarif --cross-border --fail-on high

# 2. Pindai dan cetak laporan Markdown
uupdp-scan scan ./hr_biometric.csv --format md --fail-on medium

# 3. Redaksi PII dan hapus kolom sensitif (data minimization)
uupdp-scan redact ./hr_biometric.csv --out ./hr_biometric.safe.csv --drop-sensitive-columns

# 4. Periksa metadata katalog & kontrol UU PDP yang aktif
uupdp-scan controls

# 5. Jalankan lint & pengujian
ruff check pdp_scanner tests && pytest -v
```

## Lisensi

MIT License — lihat [LICENSE](LICENSE).
