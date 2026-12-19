# uupdp-dataset-prompt-scanner

[![CI](https://github.com/nazaa-arch/uupdp-dataset-prompt-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/uupdp-dataset-prompt-scanner/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

CLI Python **zero-dependency** untuk memindai file dataset (`CSV`, `JSON`, `JSONL`) maupun berkas `prompt` / `log` sebelum dikirim ke LLM atau server MCP, guna memastikan kepatuhan terhadap prinsip **minimisasi data UU No. 27 Tahun 2022 (UU PDP)**.

## Fitur Utama

- **Deteksi PII Indonesia & Global**: Mengenali NIK 16 digit (validasi heuristik kode provinsi & tanggal lahir), NPWP, nomor HP `+62`/`08`, email, kartu pembayaran (Luhn check), serta API key/token yang bocor.
- **Audit Minimisasi Data Dataset**: Mendeteksi kolom/atribut sensitif pada header CSV dan key JSON (`nik`, `bpjs`, `no_rekening`, `diagnosis`, `gaji`, `alamat`, dll.) beserta pemetaan pasal UU PDP dan skor minimisasi `0-100`.
- **Mode Redaksi / Sanitisasi (`sanitize`)**: Menghasilkan salinan dataset/prompt dengan placeholder `[REDACTED:<RULE_ID>]` yang aman dikirim ke model AI.
- **Gate CI/CD & Pre-Send (`--fail-on`)**: Mengembalikan exit code `2` bila ditemukan risiko di atas ambang batas (`low`, `medium`, `high`, `critical`).

## Instalasi

Membutuhkan Python 3.9+ tanpa paket pihak ketiga:

```bash
git clone https://github.com/nazaa-arch/uupdp-dataset-prompt-scanner.git
cd uupdp-dataset-prompt-scanner
```

## Contoh Penggunaan

```bash
# Pindai dataset CSV atau folder prompt dan gagal jika ada risiko high/critical
python -m pdp_scanner.cli scan ./sample_dataset.csv --format md --fail-on high

# Redaksi otomatis sebelum mengirim prompt ke LLM/MCP
python -m pdp_scanner.cli sanitize ./prompt.txt --out ./prompt.sanitized.txt

# Jalankan unit tests
python -m unittest discover -s tests -v
```

## Lisensi

MIT License — lihat [LICENSE](LICENSE).
