"""Bridge to uupdp-mcp-skill (>=1.1.0) with graceful offline fallback.

Provides live article-cited UU PDP (UU No. 27 Tahun 2022) control metadata
and strict Indonesian NIK validation when ``uupdp-mcp-skill`` is installed,
while remaining fully functional with zero runtime dependencies otherwise.
"""

from __future__ import annotations

import calendar
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional

DEFAULT_DISCLAIMER = (
    "Alat bantu teknis untuk tim rekayasa dan kepatuhan, bukan nasihat hukum."
)

# Official 38 two-digit Kemendagri province codes (including Papua expansion 93-96).
FALLBACK_PROVINCE_CODES: frozenset[str] = frozenset(
    {
        "11", "12", "13", "14", "15", "16", "17", "18", "19", "21",
        "31", "32", "33", "34", "35", "36",
        "51", "52", "53",
        "61", "62", "63", "64", "65",
        "71", "72", "73", "74", "75", "76",
        "81", "82",
        "91", "92", "93", "94", "95", "96",
    }
)


@dataclass(frozen=True)
class ControlSummary:
    """Normalized UU PDP control reference."""

    id: str
    title: str
    law: str
    article: str
    obligation: str
    source: str
    court_decision: Optional[str] = None
    pp33_note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "law": self.law,
            "article": self.article,
            "obligation": self.obligation,
            "source": self.source,
        }
        if self.court_decision:
            data["court_decision"] = self.court_decision
        if self.pp33_note:
            data["pp33_note"] = self.pp33_note
        return data


FALLBACK_CONTROLS: Dict[str, ControlSummary] = {
    "uupdp-004-data-classification": ControlSummary(
        id="uupdp-004-data-classification",
        title="Klasifikasi Data Pribadi Spesifik dan Umum",
        law="UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi",
        article="Pasal 4 ayat (1), ayat (2), dan ayat (3)",
        obligation=(
            "Mengidentifikasi dan mengklasifikasikan setiap elemen data ke dalam "
            "Data Pribadi Spesifik (kesehatan, biometrik, genetika, catatan kejahatan, "
            "data anak, keuangan pribadi) atau Data Pribadi Umum (nama lengkap, jenis "
            "kelamin, kewarganegaraan, agama, status perkawinan, dan/atau data yang "
            "dikombinasikan untuk mengidentifikasi seseorang)."
        ),
        source="builtin-fallback",
    ),
    "uupdp-034-dpia": ControlSummary(
        id="uupdp-034-dpia",
        title="Penilaian Dampak Pelindungan Data Pribadi (DPIA)",
        law="UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi",
        article="Pasal 34 ayat (1) dan ayat (2)",
        obligation=(
            "Melaksanakan dan mendokumentasikan DPIA sebelum pemrosesan berisiko tinggi "
            "seperti pemrosesan Data Pribadi Spesifik, biometrik, evaluasi otomatis, atau "
            "pemantauan sistematis."
        ),
        source="builtin-fallback",
    ),
    "uupdp-035-security-encryption": ControlSummary(
        id="uupdp-035-security-encryption",
        title="Keamanan Pemrosesan, Enkripsi, dan Pencegahan Akses Tidak Sah",
        law="UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi",
        article="Pasal 35 dan Pasal 39",
        obligation=(
            "Melindungi dan memastikan keamanan Data Pribadi yang diproses serta mencegah "
            "pengaksesan atau kebocoran Data Pribadi secara tidak sah."
        ),
        source="builtin-fallback",
    ),
    "uupdp-056-crossborder-transfer": ControlSummary(
        id="uupdp-056-crossborder-transfer",
        title="Transfer Data Pribadi ke Luar Wilayah Hukum Indonesia",
        law="UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi",
        article="Pasal 56 ayat (1) s.d. ayat (4)",
        obligation=(
            "Memetakan transfer Data Pribadi ke API LLM/cloud luar negeri dan memenuhi "
            "mekanisme berjenjang Pasal 56: (1) kesetaraan negara penerima, (2) pelindungan "
            "memadai dan mengikat, atau (3) persetujuan Subjek Data Pribadi."
        ),
        source="builtin-fallback",
    ),
}


def _try_import_uupdp_mcp() -> Any:
    try:
        import uupdp_mcp  # type: ignore[import-not-found]

        return uupdp_mcp
    except ImportError:
        return None


def is_uupdp_skill_available() -> bool:
    """Return True if ``uupdp-mcp-skill`` is importable in the current environment."""
    return _try_import_uupdp_mcp() is not None


def get_valid_province_codes() -> frozenset[str]:
    """Return the official 38 two-digit Kemendagri province codes."""
    mod = _try_import_uupdp_mcp()
    if mod is not None and hasattr(mod, "VALID_PROVINCE_CODES"):
        return frozenset(mod.VALID_PROVINCE_CODES)
    return FALLBACK_PROVINCE_CODES


def validate_nik_strict(digits: str) -> bool:
    """Validate 16-digit Indonesian NIK using uupdp-mcp-skill when available, else fallback.

    Enforces:
    - Exactly 16 ASCII digits
    - Official 38-province Kemendagri code (including 93-96)
    - Valid calendar birth date (DDMMYY; female adds +40 to DD)
    - Non-zero serial sequence (last 4 digits != "0000")
    """
    mod = _try_import_uupdp_mcp()
    if mod is not None and hasattr(mod, "validate_nik"):
        return bool(mod.validate_nik(digits))

    if len(digits) != 16 or not digits.isascii() or not digits.isdigit():
        return False
    if digits[:2] not in FALLBACK_PROVINCE_CODES:
        return False
    if digits[12:16] == "0000":
        return False

    raw_day = int(digits[6:8])
    month = int(digits[8:10])
    year_two = int(digits[10:12])
    day = raw_day - 40 if raw_day > 40 else raw_day
    if month < 1 or month > 12 or day < 1 or day > 31:
        return False
    ref_year = 2000 + year_two if year_two % 4 == 0 else 1900 + year_two
    max_day = calendar.monthrange(ref_year, month)[1]
    return day <= max_day


def get_catalog_metadata() -> Dict[str, Any]:
    """Return metadata about the active UU PDP control catalog."""
    mod = _try_import_uupdp_mcp()
    if mod is not None and hasattr(mod, "load_catalog"):
        catalog = mod.load_catalog()
        manifest = catalog.manifest
        return {
            "source": "uupdp-mcp-skill",
            "catalog_version": manifest.catalog_version,
            "law_reference": manifest.law_reference,
            "review_status": manifest.review_status,
            "reviewer": manifest.reviewer,
            "reviewer_qualification": manifest.reviewer_qualification,
            "reviewed_at": manifest.reviewed_at,
            "disclaimer": manifest.disclaimer,
        }
    return {
        "source": "builtin-fallback",
        "catalog_version": "fallback-1.1.0",
        "law_reference": "UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi",
        "review_status": "fallback_offline",
        "reviewer": None,
        "reviewer_qualification": None,
        "reviewed_at": None,
        "disclaimer": DEFAULT_DISCLAIMER,
    }


def resolve_control(control_id: str) -> ControlSummary:
    """Resolve a UU PDP control by ID from uupdp-mcp-skill or built-in fallback."""
    mod = _try_import_uupdp_mcp()
    if mod is not None and hasattr(mod, "load_catalog"):
        catalog = mod.load_catalog()
        ctrl = catalog.get_control(control_id)
        if ctrl is not None:
            return ControlSummary(
                id=ctrl.id,
                title=ctrl.title,
                law=ctrl.citation.law,
                article=ctrl.citation.article,
                obligation=ctrl.obligation,
                source="uupdp-mcp-skill",
                court_decision=ctrl.citation.court_decision,
                pp33_note=ctrl.pp33_2026.notes if ctrl.pp33_2026 else None,
            )

    if control_id in FALLBACK_CONTROLS:
        return FALLBACK_CONTROLS[control_id]

    return ControlSummary(
        id=control_id,
        title=control_id,
        law="UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi",
        article="UU PDP",
        obligation="Terapkan prinsip pelindungan Data Pribadi sesuai UU PDP.",
        source="builtin-fallback",
    )


def resolve_controls(control_ids: Iterable[str]) -> List[Dict[str, Any]]:
    """Resolve a deduplicated sorted list of UU PDP control references."""
    unique_ids = sorted({cid for cid in control_ids if cid})
    return [resolve_control(cid).to_dict() for cid in unique_ids]
