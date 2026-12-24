"""Indonesian & global PII, biometric/CCTV metadata, and UU PDP detectors.

Maps findings to statutory UU PDP (UU No. 27 Tahun 2022) classifications:
- Pasal 4 ayat (2): Data Pribadi Spesifik (kesehatan, biometrik, genetika,
  catatan kejahatan, data anak, keuangan pribadi, dan data lainnya sesuai
  ketentuan peraturan perundang-undangan).
- Pasal 4 ayat (3): Data Pribadi Umum (nama lengkap, jenis kelamin,
  kewarganegaraan, agama, status perkawinan, dan/atau data yang dikombinasikan
  untuk mengidentifikasi seseorang).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Pattern, Tuple

from .uupdp_bridge import validate_nik_strict


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


@dataclass
class Finding:
    """Single PII, sensitive-metadata, or UU PDP data-minimization finding."""

    rule_id: str
    category: str
    severity: Severity
    pasal_uupdp: str
    file_path: str
    location: str
    masked_match: str
    recommendation: str
    uupdp_control_id: str = "uupdp-004-data-classification"
    data_classification: str = "Data Pribadi Umum (Pasal 4 ayat (3))"

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity.value,
            "pasal_uupdp": self.pasal_uupdp,
            "uupdp_control_id": self.uupdp_control_id,
            "data_classification": self.data_classification,
            "file_path": self.file_path,
            "location": self.location,
            "masked_match": self.masked_match,
            "recommendation": self.recommendation,
        }


def mask_value(value: str, visible: int = 3) -> str:
    """Mask middle characters to avoid echoing raw PII in audit reports."""
    if len(value) <= visible * 2:
        return "*" * len(value)
    return f"{value[:visible]}{'*' * (len(value) - visible * 2)}{value[-visible:]}"


def normalize_digits(value: str) -> str:
    """Strip spaces, hyphens, and dots from numeric identifiers."""
    return re.sub(r"[\s\-.]", "", value)


def is_valid_nik_heuristic(value: str) -> bool:
    """Validate 16-digit Indonesian NIK (compact, spaced, or hyphenated).

    Checks official 38 Kemendagri province codes, female +40 birth-day calendar
    validity, and non-zero serial suffix.
    """
    digits = normalize_digits(value)
    return validate_nik_strict(digits)


validate_nik = is_valid_nik_heuristic


def is_valid_npwp(value: str) -> bool:
    """Validate Indonesian 15-digit formatted NPWP or 16-digit NIK-NPWP."""
    cleaned = value.strip()
    if re.fullmatch(r"\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}", cleaned):
        return True
    digits = normalize_digits(cleaned)
    if len(digits) == 16:
        return validate_nik_strict(digits)
    return False


def luhn_check(digits: str) -> bool:
    """Verify payment card numbers using Luhn checksum."""
    cleaned = re.sub(r"\D", "", digits)
    if not (13 <= len(cleaned) <= 19):
        return False
    total = 0
    reverse = cleaned[::-1]
    for idx, ch in enumerate(reverse):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


# Tuple: (Severity, pasal_uupdp, uupdp_control_id, data_classification)
ColumnMeta = Tuple[Severity, str, str, str]

SENSITIVE_COLUMN_HINTS: Dict[str, ColumnMeta] = {
    # Biometric & CCTV metadata (Pasal 4 ayat (2) - Data Pribadi Spesifik)
    "fingerprint_hash": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Biometrik (Pasal 4 ayat (2))",
    ),
    "fingerprint_template": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Biometrik (Pasal 4 ayat (2))",
    ),
    "sidik_jari": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Biometrik (Pasal 4 ayat (2))",
    ),
    "face_embedding": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Biometrik (Pasal 4 ayat (2))",
    ),
    "face_vector": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Biometrik (Pasal 4 ayat (2))",
    ),
    "facial_recognition": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Biometrik (Pasal 4 ayat (2))",
    ),
    "iris_template": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Biometrik (Pasal 4 ayat (2))",
    ),
    "voiceprint": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Biometrik (Pasal 4 ayat (2))",
    ),
    "biometric_template": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Biometrik (Pasal 4 ayat (2))",
    ),
    "biometrik": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Biometrik (Pasal 4 ayat (2))",
    ),
    "cctv_face_crop": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Pemantauan CCTV/Biometrik (Pasal 4 ayat (2))",
    ),
    "cctv_frame_path": (
        Severity.HIGH,
        "Pasal 4 ayat (2) huruf b & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Pemantauan CCTV/Biometrik (Pasal 4 ayat (2))",
    ),
    "foto_ktp": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) & Pasal 4 ayat (3) UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik / Identitas Kependudukan & Biometrik (Pasal 4 ayat (2))",
    ),
    "ktp_image": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) & Pasal 4 ayat (3) UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik / Identitas Kependudukan & Biometrik (Pasal 4 ayat (2))",
    ),
    "selfie_ktp": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf b UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Verifikasi Biometrik/KTP (Pasal 4 ayat (2))",
    ),
    # Health & Medical (Pasal 4 ayat (2) huruf a)
    "medical_record": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf a UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data dan Informasi Kesehatan (Pasal 4 ayat (2))",
    ),
    "rekam_medis": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf a UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data dan Informasi Kesehatan (Pasal 4 ayat (2))",
    ),
    "diagnosis": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf a UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data dan Informasi Kesehatan (Pasal 4 ayat (2))",
    ),
    "riwayat_penyakit": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf a UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data dan Informasi Kesehatan (Pasal 4 ayat (2))",
    ),
    "bpjs": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf a UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data dan Informasi Kesehatan (Pasal 4 ayat (2))",
    ),
    # Crime records / Children / Recruitment screening
    "catatan_kriminal": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf d UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Catatan Kejahatan (Pasal 4 ayat (2))",
    ),
    "skck": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf d UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Catatan Kejahatan (Pasal 4 ayat (2))",
    ),
    "data_anak": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf e UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Data Anak (Pasal 4 ayat (2))",
    ),
    "hasil_psikotes": (
        Severity.HIGH,
        "Pasal 4 ayat (2) huruf a & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Spesifik — Evaluasi/Psikometri Rekrutmen (Pasal 4 ayat (2))",
    ),
    "cv_pelamar": (
        Severity.HIGH,
        "Pasal 4 ayat (3) & Pasal 34 ayat (2) UU PDP",
        "uupdp-034-dpia",
        "Data Pribadi Umum — Berkas Rekrutmen/Evaluasi Otomatis (Pasal 4 ayat (3))",
    ),
    # Financial (Pasal 4 ayat (2) huruf f)
    "no_rekening": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf f UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data Keuangan Pribadi (Pasal 4 ayat (2))",
    ),
    "rekening": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf f UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data Keuangan Pribadi (Pasal 4 ayat (2))",
    ),
    "bank_account": (
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf f UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data Keuangan Pribadi (Pasal 4 ayat (2))",
    ),
    "npwp": (
        Severity.HIGH,
        "Pasal 4 ayat (2) huruf f UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data Keuangan Pribadi (Pasal 4 ayat (2))",
    ),
    "gaji": (
        Severity.HIGH,
        "Pasal 4 ayat (2) huruf f UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data Keuangan Pribadi (Pasal 4 ayat (2))",
    ),
    "salary": (
        Severity.HIGH,
        "Pasal 4 ayat (2) huruf f UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data Keuangan Pribadi (Pasal 4 ayat (2))",
    ),
    # General personal data (Pasal 4 ayat (3))
    "nik": (
        Severity.CRITICAL,
        "Pasal 4 ayat (3) UU PDP (data yang dikombinasikan untuk mengidentifikasi seseorang)",
        "uupdp-004-data-classification",
        "Data Pribadi Umum — Pengenal Kependudukan (Pasal 4 ayat (3))",
    ),
    "no_ktp": (
        Severity.CRITICAL,
        "Pasal 4 ayat (3) UU PDP (data yang dikombinasikan untuk mengidentifikasi seseorang)",
        "uupdp-004-data-classification",
        "Data Pribadi Umum — Pengenal Kependudukan (Pasal 4 ayat (3))",
    ),
    "ktp": (
        Severity.CRITICAL,
        "Pasal 4 ayat (3) UU PDP (data yang dikombinasikan untuk mengidentifikasi seseorang)",
        "uupdp-004-data-classification",
        "Data Pribadi Umum — Pengenal Kependudukan (Pasal 4 ayat (3))",
    ),
    "no_hp": (
        Severity.HIGH,
        "Pasal 4 ayat (3) UU PDP (data yang dikombinasikan untuk mengidentifikasi seseorang)",
        "uupdp-004-data-classification",
        "Data Pribadi Umum (Pasal 4 ayat (3))",
    ),
    "telepon": (
        Severity.HIGH,
        "Pasal 4 ayat (3) UU PDP (data yang dikombinasikan untuk mengidentifikasi seseorang)",
        "uupdp-004-data-classification",
        "Data Pribadi Umum (Pasal 4 ayat (3))",
    ),
    "phone": (
        Severity.HIGH,
        "Pasal 4 ayat (3) UU PDP (data yang dikombinasikan untuk mengidentifikasi seseorang)",
        "uupdp-004-data-classification",
        "Data Pribadi Umum (Pasal 4 ayat (3))",
    ),
    "email": (
        Severity.MEDIUM,
        "Pasal 4 ayat (3) UU PDP (data yang dikombinasikan untuk mengidentifikasi seseorang)",
        "uupdp-004-data-classification",
        "Data Pribadi Umum (Pasal 4 ayat (3))",
    ),
    "nama_lengkap": (
        Severity.MEDIUM,
        "Pasal 4 ayat (3) huruf a UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Umum — Nama Lengkap (Pasal 4 ayat (3))",
    ),
    "full_name": (
        Severity.MEDIUM,
        "Pasal 4 ayat (3) huruf a UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Umum — Nama Lengkap (Pasal 4 ayat (3))",
    ),
    "alamat": (
        Severity.MEDIUM,
        "Pasal 4 ayat (3) & Pasal 16 ayat (2) UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Umum (Pasal 4 ayat (3))",
    ),
    "address": (
        Severity.MEDIUM,
        "Pasal 4 ayat (3) & Pasal 16 ayat (2) UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Umum (Pasal 4 ayat (3))",
    ),
}

# Substring heuristics for nested or custom biometric/CCTV/medical/recruitment metadata headers.
METADATA_KEYWORD_HEURISTICS: List[Tuple[str, ColumnMeta]] = [
    ("fingerprint", SENSITIVE_COLUMN_HINTS["fingerprint_hash"]),
    ("face_embed", SENSITIVE_COLUMN_HINTS["face_embedding"]),
    ("face_vec", SENSITIVE_COLUMN_HINTS["face_vector"]),
    ("biometric", SENSITIVE_COLUMN_HINTS["biometric_template"]),
    ("biometrik", SENSITIVE_COLUMN_HINTS["biometrik"]),
    ("cctv_face", SENSITIVE_COLUMN_HINTS["cctv_face_crop"]),
    ("cctv_frame", SENSITIVE_COLUMN_HINTS["cctv_frame_path"]),
    ("foto_ktp", SENSITIVE_COLUMN_HINTS["foto_ktp"]),
    ("medical_rec", SENSITIVE_COLUMN_HINTS["medical_record"]),
    ("rekam_medis", SENSITIVE_COLUMN_HINTS["rekam_medis"]),
    ("rekening", SENSITIVE_COLUMN_HINTS["no_rekening"]),
    ("psikotes", SENSITIVE_COLUMN_HINTS["hasil_psikotes"]),
]


def match_sensitive_column(column_name: str) -> Optional[ColumnMeta]:
    """Match an exact or heuristic sensitive column/key name to UU PDP metadata."""
    norm = column_name.strip().lower()
    if norm in SENSITIVE_COLUMN_HINTS:
        return SENSITIVE_COLUMN_HINTS[norm]
    for needle, meta in METADATA_KEYWORD_HEURISTICS:
        if needle in norm:
            return meta
    return None


# Pattern entry:
# (rule_id, category, severity, pasal_uupdp, uupdp_control_id, data_classification, regex, recommendation)
PatternEntry = Tuple[str, str, Severity, str, str, str, Pattern[str], str]

PATTERNS: List[PatternEntry] = [
    (
        "ID_NIK",
        "Indonesian NIK (16 digits, compact/spaced/hyphenated)",
        Severity.CRITICAL,
        "Pasal 4 ayat (3) UU PDP (data yang dikombinasikan untuk mengidentifikasi seseorang)",
        "uupdp-004-data-classification",
        "Data Pribadi Umum — Pengenal Kependudukan (Pasal 4 ayat (3))",
        re.compile(r"(?<!\d)(?:\d{16}|\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}|\d{6}[\s\-]\d{6}[\s\-]\d{4})(?!\d)"),
        "Hapus atau samarkan NIK sebelum dataset/prompt dikirim ke LLM atau server MCP.",
    ),
    (
        "ID_NPWP",
        "Indonesian NPWP (15-digit formatted or 16-digit NIK-NPWP)",
        Severity.HIGH,
        "Pasal 4 ayat (2) huruf f UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data Keuangan Pribadi (Pasal 4 ayat (2))",
        re.compile(
            r"(?:\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b|"
            r"(?i:\bnpwp\s*[:#=\-]?\s*(?:\d{16}|\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4})))"
        ),
        "Redaksi nomor NPWP sesuai Pasal 4 ayat (2) dan prinsip minimisasi data.",
    ),
    (
        "ID_BANK_ACCOUNT",
        "Indonesian Bank Account Number",
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf f UU PDP",
        "uupdp-004-data-classification",
        "Data Pribadi Spesifik — Data Keuangan Pribadi (Pasal 4 ayat (2))",
        re.compile(
            r"(?i)\b(?:no\.?\s*rek(?:ening)?|rekening|bank\s+account|"
            r"bca|bri|bni|mandiri|bsi|cimb|permata|danamon|btn)"
            r"\s*[:#=\-]?\s*\d{10,16}\b"
        ),
        "Hapus nomor rekening bank dari dataset/prompt sebelum pemrosesan AI.",
    ),
    (
        "ID_PHONE",
        "Indonesian Phone Number",
        Severity.HIGH,
        "Pasal 4 ayat (3) UU PDP (data yang dikombinasikan untuk mengidentifikasi seseorang)",
        "uupdp-004-data-classification",
        "Data Pribadi Umum (Pasal 4 ayat (3))",
        re.compile(r"(?<!\w)(?:\+62|62|0)8[1-9][0-9\-\s]{7,11}\b"),
        "Masking nomor ponsel sebelum masuk ke log atau prompt AI.",
    ),
    (
        "PII_EMAIL",
        "Email Address",
        Severity.MEDIUM,
        "Pasal 4 ayat (3) UU PDP (data yang dikombinasikan untuk mengidentifikasi seseorang)",
        "uupdp-004-data-classification",
        "Data Pribadi Umum (Pasal 4 ayat (3))",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "Pseudonimisasi alamat email jika tidak dibutuhkan untuk inferensi.",
    ),
    (
        "FIN_CARD",
        "Payment Card Number (Luhn-validated)",
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf f & Pasal 35 UU PDP",
        "uupdp-035-security-encryption",
        "Data Pribadi Spesifik — Data Keuangan Pribadi (Pasal 4 ayat (2))",
        re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
        "Blokir pengiriman nomor kartu pembayaran ke LLM eksternal dan terapkan enkripsi Pasal 35.",
    ),
    (
        "SECRET_API_KEY",
        "API Key / Bearer Token",
        Severity.CRITICAL,
        "Pasal 35 & Pasal 39 UU PDP (Keamanan Pemrosesan)",
        "uupdp-035-security-encryption",
        "Keamanan Pemrosesan (Pasal 35 & Pasal 39)",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{25,}|"
            r"xox[baprs]-[0-9A-Za-z\-]{10,}|AKIA[0-9A-Z]{16})\b"
        ),
        "Cabut kredensial dan bersihkan log sebelum pemrosesan AI.",
    ),
]


def _extract_npwp_digits(raw: str) -> str:
    match = re.search(r"(\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}|\d{16}|\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4})", raw)
    return match.group(1) if match else raw


def detect_pii_in_text(
    text: str,
    file_path: str = "<input>",
    location: str = "line:1",
    *,
    cross_border: bool = False,
) -> List[Finding]:
    """Detect Indonesian/global PII patterns in a text snippet."""
    findings: List[Finding] = []
    nik_spans: List[Tuple[int, int]] = []

    for rule_id, category, severity, pasal, control_id, classification, pattern, rec in PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(0).strip()
            span = (match.start(), match.end())

            if rule_id == "ID_NIK":
                if not is_valid_nik_heuristic(raw):
                    continue
                nik_spans.append(span)
            elif rule_id == "ID_NPWP":
                candidate = _extract_npwp_digits(raw)
                if not is_valid_npwp(candidate):
                    continue
            elif rule_id == "FIN_CARD":
                # Avoid double-counting a valid NIK or bank account span as a payment card.
                if any(not (span[1] <= s or span[0] >= e) for s, e in nik_spans):
                    continue
                if not luhn_check(raw):
                    continue

            effective_control = (
                "uupdp-056-crossborder-transfer" if cross_border and rule_id != "SECRET_API_KEY" else control_id
            )
            effective_pasal = (
                f"{pasal}; Pasal 56 UU PDP (Transfer Lintas Negara)"
                if cross_border and rule_id != "SECRET_API_KEY"
                else pasal
            )

            findings.append(
                Finding(
                    rule_id=rule_id,
                    category=category,
                    severity=severity,
                    pasal_uupdp=effective_pasal,
                    uupdp_control_id=effective_control,
                    data_classification=classification,
                    file_path=file_path,
                    location=location,
                    masked_match=mask_value(raw),
                    recommendation=rec,
                )
            )
    return findings


def redact_text(text: str) -> str:
    """Replace detected PII in text with deterministic redaction tags."""
    redacted = text
    for rule_id, _, _, _, _, _, pattern, _ in PATTERNS:

        def _repl(match: re.Match[str], rid: str = rule_id) -> str:
            raw = match.group(0).strip()
            if rid == "ID_NIK" and not is_valid_nik_heuristic(raw):
                return match.group(0)
            if rid == "ID_NPWP" and not is_valid_npwp(_extract_npwp_digits(raw)):
                return match.group(0)
            if rid == "FIN_CARD" and not luhn_check(raw):
                return match.group(0)
            return f"[REDACTED:{rid}]"

        redacted = pattern.sub(_repl, redacted)
    return redacted
