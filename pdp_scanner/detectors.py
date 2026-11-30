"""Indonesian & global PII detectors mapped to UU PDP (UU No. 27/2022) principles."""

import re
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Pattern, Tuple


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
    """Single PII or UU PDP data-minimization finding."""

    rule_id: str
    category: str
    severity: Severity
    pasal_uupdp: str
    file_path: str
    location: str
    masked_match: str
    recommendation: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity.value,
            "pasal_uupdp": self.pasal_uupdp,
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


def is_valid_nik_heuristic(digits: str) -> bool:
    """Validate 16-digit Indonesian NIK structure (province 11-94, day 01-71, month 01-12)."""
    if len(digits) != 16 or not digits.isdigit():
        return False
    prov = int(digits[:2])
    day = int(digits[6:8])
    month = int(digits[8:10])
    if prov < 11 or prov > 94:
        return False
    if not (1 <= month <= 12):
        return False
    # Female NIK adds 40 to birth day
    if not (1 <= day <= 31 or 41 <= day <= 71):
        return False
    return True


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


SENSITIVE_COLUMN_HINTS: Dict[str, Tuple[Severity, str]] = {
    "nik": (Severity.CRITICAL, "Pasal 4 ayat (2) - Data Kependudukan"),
    "no_ktp": (Severity.CRITICAL, "Pasal 4 ayat (2) - Data Kependudukan"),
    "ktp": (Severity.CRITICAL, "Pasal 4 ayat (2) - Data Kependudukan"),
    "npwp": (Severity.HIGH, "Pasal 4 ayat (2) - Data Keuangan/Pajak"),
    "bpjs": (Severity.CRITICAL, "Pasal 4 ayat (2) - Data Kesehatan"),
    "no_rekening": (Severity.CRITICAL, "Pasal 4 ayat (2) - Data Keuangan Pribadi"),
    "rekening": (Severity.CRITICAL, "Pasal 4 ayat (2) - Data Keuangan Pribadi"),
    "gaji": (Severity.HIGH, "Pasal 4 ayat (2) - Data Keuangan Pribadi"),
    "salary": (Severity.HIGH, "Pasal 4 ayat (2) - Data Keuangan Pribadi"),
    "diagnosis": (Severity.CRITICAL, "Pasal 4 ayat (2) - Data Kesehatan Spesifik"),
    "riwayat_penyakit": (Severity.CRITICAL, "Pasal 4 ayat (2) - Data Kesehatan Spesifik"),
    "alamat": (Severity.MEDIUM, "Pasal 16 ayat (2) - Prinsip Minimisasi Data"),
    "address": (Severity.MEDIUM, "Pasal 16 ayat (2) - Prinsip Minimisasi Data"),
    "no_hp": (Severity.HIGH, "Pasal 4 ayat (3) - Data Pribadi Umum"),
    "telepon": (Severity.HIGH, "Pasal 4 ayat (3) - Data Pribadi Umum"),
    "phone": (Severity.HIGH, "Pasal 4 ayat (3) - Data Pribadi Umum"),
    "email": (Severity.MEDIUM, "Pasal 4 ayat (3) - Data Pribadi Umum"),
    "nama_lengkap": (Severity.MEDIUM, "Pasal 4 ayat (3) - Data Pribadi Umum"),
    "full_name": (Severity.MEDIUM, "Pasal 4 ayat (3) - Data Pribadi Umum"),
}


PATTERNS: List[Tuple[str, str, Severity, str, Pattern[str], str]] = [
    (
        "ID_NIK",
        "Indonesian NIK (16 digits)",
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf d UU PDP",
        re.compile(r"\b\d{16}\b"),
        "Hapus atau samarkan NIK sebelum dataset/prompt dikirim ke LLM atau MCP.",
    ),
    (
        "ID_NPWP",
        "Indonesian NPWP",
        Severity.HIGH,
        "Pasal 4 ayat (2) UU PDP",
        re.compile(r"\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b"),
        "Redaksi nomor NPWP sesuai prinsip minimisasi data Pasal 16 ayat (2).",
    ),
    (
        "ID_PHONE",
        "Indonesian Phone Number",
        Severity.HIGH,
        "Pasal 4 ayat (3) UU PDP",
        re.compile(r"(?<!\w)(?:\+62|62|0)8[1-9][0-9\-\s]{7,11}\b"),
        "Masking nomor ponsel sebelum masuk ke log atau prompt AI.",
    ),
    (
        "PII_EMAIL",
        "Email Address",
        Severity.MEDIUM,
        "Pasal 4 ayat (3) UU PDP",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "Pseudonimisasi alamat email jika tidak dibutuhkan untuk inferensi.",
    ),
    (
        "FIN_CARD",
        "Payment Card Number",
        Severity.CRITICAL,
        "Pasal 4 ayat (2) huruf e UU PDP",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "Blokir pengiriman nomor kartu pembayaran ke LLM eksternal.",
    ),
    (
        "SECRET_API_KEY",
        "API Key / Bearer Token",
        Severity.CRITICAL,
        "Pasal 35 UU PDP (Keamanan Pemrosesan)",
        re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{25,})\b"),
        "Cabut kredensial dan bersihkan log sebelum pemrosesan AI.",
    ),
]


def detect_pii_in_text(
    text: str, file_path: str = "<input>", location: str = "line:1"
) -> List[Finding]:
    """Detect Indonesian/global PII patterns in a text snippet."""
    findings: List[Finding] = []
    for rule_id, category, severity, pasal, pattern, rec in PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(0).strip()
            if rule_id == "ID_NIK" and not is_valid_nik_heuristic(raw):
                continue
            if rule_id == "FIN_CARD" and not luhn_check(raw):
                continue
            findings.append(
                Finding(
                    rule_id=rule_id,
                    category=category,
                    severity=severity,
                    pasal_uupdp=pasal,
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
    for rule_id, _, _, _, pattern, _ in PATTERNS:
        def _repl(match: re.Match[str], rid: str = rule_id) -> str:
            raw = match.group(0).strip()
            if rid == "ID_NIK" and not is_valid_nik_heuristic(raw):
                return match.group(0)
            if rid == "FIN_CARD" and not luhn_check(raw):
                return match.group(0)
            return f"[REDACTED:{rid}]"

        redacted = pattern.sub(_repl, redacted)
    return redacted
