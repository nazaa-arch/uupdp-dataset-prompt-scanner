"""Streaming dataset (CSV/TSV/JSON/JSONL/TXT/MD/LOG) UU PDP scanner and redactor."""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .detectors import (
    Finding,
    Severity,
    detect_pii_in_text,
    match_sensitive_column,
    redact_text,
)
from .uupdp_bridge import get_catalog_metadata, resolve_controls

SUPPORTED_EXTENSIONS = {".csv", ".tsv", ".json", ".jsonl", ".log", ".txt", ".md"}
SCANNER_VERSION = "0.2.0"


@dataclass
class DatasetScanReport:
    """Aggregated UU PDP scan report across one or more files."""

    files_scanned: int = 0
    records_scanned: int = 0
    findings: List[Finding] = field(default_factory=list)
    minimization_score: int = 100
    cross_border: bool = False
    catalog_metadata: Dict[str, Any] = field(default_factory=get_catalog_metadata)

    @property
    def max_severity(self) -> Optional[Severity]:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def triggered_control_ids(self) -> List[str]:
        ids = {f.uupdp_control_id for f in self.findings}
        if self.cross_border and self.findings:
            ids.add("uupdp-056-crossborder-transfer")
        return sorted(ids)

    def should_fail(self, threshold: Optional[str]) -> bool:
        if not threshold or not self.findings:
            return False
        if threshold.strip().lower() == "any":
            return True
        limit = Severity(threshold.strip().lower())
        return any(f.severity.rank >= limit.rank for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return {
            "scanner_version": SCANNER_VERSION,
            "files_scanned": self.files_scanned,
            "records_scanned": self.records_scanned,
            "total_findings": len(self.findings),
            "severity_counts": counts,
            "minimization_score": self.minimization_score,
            "cross_border_mode": self.cross_border,
            "uupdp_catalog": self.catalog_metadata,
            "uupdp_controls": resolve_controls(self.triggered_control_ids),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        meta = self.catalog_metadata
        lines = [
            "# Laporan Pemindaian PII & Minimisasi Data UU PDP",
            "",
            f"> {meta.get('disclaimer', 'Alat bantu teknis, bukan nasihat hukum.')}",
            "",
            f"- **Versi Scanner**: {SCANNER_VERSION}",
            f"- **Katalog UU PDP**: `{meta.get('source')}` (v{meta.get('catalog_version')})",
            f"- **File dipindai**: {self.files_scanned}",
            f"- **Baris/rekaman dipindai**: {self.records_scanned}",
            f"- **Total temuan**: {len(self.findings)}",
            f"- **Skor minimisasi data**: {self.minimization_score}/100",
            "",
        ]
        if not self.findings:
            lines.append("Tidak ditemukan PII atau pelanggaran minimisasi data.")
            return "\n".join(lines)

        lines.append(
            "| Severity | Rule | Kontrol UU PDP | Lokasi | Contoh Tersamarkan | Referensi UU PDP |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for f in self.findings:
            lines.append(
                f"| {f.severity.value.upper()} | `{f.rule_id}` | `{f.uupdp_control_id}` | "
                f"`{f.file_path}:{f.location}` | `{f.masked_match}` | {f.pasal_uupdp} |"
            )

        controls = resolve_controls(self.triggered_control_ids)
        if controls:
            lines.extend(["", "## Kontrol UU PDP Terkait", ""])
            for ctrl in controls:
                lines.append(
                    f"- **`{ctrl['id']}`** — {ctrl['title']} ({ctrl['article']}): {ctrl['obligation']}"
                )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        """Export findings in SARIF 2.1.0 format for GitHub Code Scanning / CI."""
        severity_to_level = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
        }
        rules_map: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for f in self.findings:
            if f.rule_id not in rules_map:
                rules_map[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.rule_id,
                    "shortDescription": {"text": f.category},
                    "fullDescription": {"text": f.recommendation},
                    "properties": {
                        "uupdp_control_id": f.uupdp_control_id,
                        "pasal_uupdp": f.pasal_uupdp,
                        "data_classification": f.data_classification,
                        "security-severity": (
                            "9.0"
                            if f.severity == Severity.CRITICAL
                            else "7.5"
                            if f.severity == Severity.HIGH
                            else "5.0"
                            if f.severity == Severity.MEDIUM
                            else "2.5"
                        ),
                    },
                }

            line_num = 1
            if f.location.startswith("line:"):
                try:
                    line_num = max(1, int(f.location.split(":", 1)[1].split(".")[0]))
                except ValueError:
                    line_num = 1
            elif f.location.startswith("row:"):
                try:
                    line_num = max(1, int(f.location.split(":", 1)[1].split(",")[0]))
                except ValueError:
                    line_num = 1

            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": severity_to_level[f.severity],
                    "message": {
                        "text": (
                            f"{f.category} terdeteksi ({f.masked_match}) — "
                            f"{f.pasal_uupdp} [{f.uupdp_control_id}]. {f.recommendation}"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                                "region": {"startLine": line_num},
                            }
                        }
                    ],
                    "properties": {
                        "severity": f.severity.value,
                        "location_detail": f.location,
                        "uupdp_control_id": f.uupdp_control_id,
                        "pasal_uupdp": f.pasal_uupdp,
                        "data_classification": f.data_classification,
                    },
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "uupdp-dataset-prompt-scanner",
                            "version": SCANNER_VERSION,
                            "informationUri": "https://github.com/nazaa-arch/uupdp-dataset-prompt-scanner",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "properties": {
                        "uupdp_catalog": self.catalog_metadata,
                        "minimization_score": self.minimization_score,
                        "files_scanned": self.files_scanned,
                        "records_scanned": self.records_scanned,
                    },
                    "results": results,
                }
            ],
        }


def _compute_minimization_score(findings: List[Finding]) -> int:
    penalty = 0
    weights = {
        Severity.CRITICAL: 25,
        Severity.HIGH: 15,
        Severity.MEDIUM: 7,
        Severity.LOW: 3,
    }
    for f in findings:
        penalty += weights[f.severity]
    return max(0, 100 - penalty)


def _iter_delimited_chunks(
    path: Path, delimiter: str, chunk_size: int = 500
) -> Iterator[Tuple[Optional[List[str]], List[Tuple[int, Dict[str, Any]]]]]:
    """Stream CSV/TSV rows in chunks to keep memory usage bounded on large datasets."""
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle, delimiter=delimiter)
        headers = list(reader.fieldnames) if reader.fieldnames else None
        batch: List[Tuple[int, Dict[str, Any]]] = []
        first_chunk = True
        for row_idx, row in enumerate(reader, start=2):
            batch.append((row_idx, row))
            if len(batch) >= chunk_size:
                yield (headers if first_chunk else None, batch)
                first_chunk = False
                batch = []
        if batch or first_chunk:
            yield (headers if first_chunk else None, batch)


def _scan_delimited(
    path: Path, delimiter: str, *, chunk_size: int = 500, cross_border: bool = False
) -> Tuple[List[Finding], int]:
    findings: List[Finding] = []
    records = 0
    for headers, batch in _iter_delimited_chunks(path, delimiter=delimiter, chunk_size=chunk_size):
        if headers:
            for col in headers:
                meta = match_sensitive_column(col)
                if meta is not None:
                    sev, pasal, control_id, classification = meta
                    findings.append(
                        Finding(
                            rule_id="COL_SENSITIVE",
                            category=f"Sensitive Dataset Column '{col}'",
                            severity=sev,
                            pasal_uupdp=pasal,
                            uupdp_control_id=control_id,
                            data_classification=classification,
                            file_path=str(path),
                            location=f"column:{col}",
                            masked_match=col,
                            recommendation=(
                                f"Hapus atau pseudonimisasi kolom '{col}' sebelum mengirim "
                                "dataset ke LLM (prinsip minimisasi data UU PDP)."
                            ),
                        )
                    )
        for row_idx, row in batch:
            records += 1
            for col, val in row.items():
                if val:
                    findings.extend(
                        detect_pii_in_text(
                            str(val),
                            file_path=str(path),
                            location=f"row:{row_idx},col:{col}",
                            cross_border=cross_border,
                        )
                    )
    return findings, records


def _scan_json_value(
    obj: Any, path: Path, prefix: str, *, cross_border: bool = False
) -> List[Finding]:
    findings: List[Finding] = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            loc = f"{prefix}.{key}" if prefix else str(key)
            meta = match_sensitive_column(str(key))
            if meta is not None and val not in (None, "", [], {}):
                sev, pasal, control_id, classification = meta
                findings.append(
                    Finding(
                        rule_id="KEY_SENSITIVE",
                        category=f"Sensitive Metadata Key '{key}'",
                        severity=sev,
                        pasal_uupdp=pasal,
                        uupdp_control_id=control_id,
                        data_classification=classification,
                        file_path=str(path),
                        location=loc,
                        masked_match=str(key),
                        recommendation=(
                            f"Hapus atau pseudonimisasi field '{key}' sebelum inferensi LLM/MCP."
                        ),
                    )
                )
            findings.extend(_scan_json_value(val, path, loc, cross_border=cross_border))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(_scan_json_value(item, path, f"{prefix}[{idx}]", cross_border=cross_border))
    elif isinstance(obj, str):
        findings.extend(
            detect_pii_in_text(
                obj,
                file_path=str(path),
                location=prefix or "$",
                cross_border=cross_border,
            )
        )
    return findings


def _scan_jsonl_streaming(
    path: Path, *, chunk_size: int = 500, cross_border: bool = False
) -> Tuple[List[Finding], int]:
    """Stream JSONL records line-by-line in bounded chunks."""
    findings: List[Finding] = []
    records = 0
    chunk: List[Tuple[int, str]] = []

    def _flush(items: List[Tuple[int, str]]) -> None:
        nonlocal records
        for line_no, raw_line in items:
            records += 1
            try:
                data = json.loads(raw_line)
                findings.extend(
                    _scan_json_value(data, path, f"line:{line_no}", cross_border=cross_border)
                )
            except json.JSONDecodeError:
                findings.extend(
                    detect_pii_in_text(
                        raw_line,
                        file_path=str(path),
                        location=f"line:{line_no}",
                        cross_border=cross_border,
                    )
                )

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for idx, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            chunk.append((idx, stripped))
            if len(chunk) >= chunk_size:
                _flush(chunk)
                chunk = []
        if chunk:
            _flush(chunk)

    return findings, records


def _scan_text_streaming(
    path: Path, *, chunk_size: int = 500, cross_border: bool = False
) -> Tuple[List[Finding], int]:
    """Stream TXT, Markdown, or LOG files line-by-line in chunks."""
    findings: List[Finding] = []
    records = 0
    chunk: List[Tuple[int, str]] = []

    def _flush(items: List[Tuple[int, str]]) -> None:
        nonlocal records
        for line_no, raw_line in items:
            records += 1
            findings.extend(
                detect_pii_in_text(
                    raw_line,
                    file_path=str(path),
                    location=f"line:{line_no}",
                    cross_border=cross_border,
                )
            )

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for idx, line in enumerate(handle, start=1):
            chunk.append((idx, line.rstrip("\r\n")))
            if len(chunk) >= chunk_size:
                _flush(chunk)
                chunk = []
        if chunk:
            _flush(chunk)

    return findings, records


def _scan_single_file(
    path: Path, *, chunk_size: int = 500, cross_border: bool = False
) -> Tuple[List[Finding], int]:
    ext = path.suffix.lower()
    if ext == ".csv":
        return _scan_delimited(path, delimiter=",", chunk_size=chunk_size, cross_border=cross_border)
    if ext == ".tsv":
        return _scan_delimited(path, delimiter="\t", chunk_size=chunk_size, cross_border=cross_border)
    if ext == ".json":
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        records = len(data) if isinstance(data, list) else 1
        return _scan_json_value(data, path, "$", cross_border=cross_border), records
    if ext == ".jsonl":
        return _scan_jsonl_streaming(path, chunk_size=chunk_size, cross_border=cross_border)
    return _scan_text_streaming(path, chunk_size=chunk_size, cross_border=cross_border)


def scan_path(
    target: Path,
    *,
    chunk_size: int = 500,
    cross_border: bool = False,
) -> DatasetScanReport:
    """Scan a single file or directory of datasets/prompts/logs with streaming chunks."""
    target = Path(target)
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(
            p
            for p in target.rglob("*")
            if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS
        )
    else:
        raise FileNotFoundError(f"Path not found: {target}")

    all_findings: List[Finding] = []
    total_records = 0
    for fpath in files:
        file_findings, file_records = _scan_single_file(
            fpath, chunk_size=chunk_size, cross_border=cross_border
        )
        all_findings.extend(file_findings)
        total_records += file_records

    return DatasetScanReport(
        files_scanned=len(files),
        records_scanned=total_records,
        findings=all_findings,
        minimization_score=_compute_minimization_score(all_findings),
        cross_border=cross_border,
        catalog_metadata=get_catalog_metadata(),
    )


def redact_file(
    source: Path,
    destination: Path,
    *,
    drop_sensitive_columns: bool = False,
) -> Path:
    """Create a PII-redacted and data-minimized copy of a dataset, prompt, or log file."""
    source = Path(source)
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    ext = source.suffix.lower()

    if ext in {".csv", ".tsv"}:
        delimiter = "\t" if ext == ".tsv" else ","
        with (
            source.open("r", encoding="utf-8", errors="replace", newline="") as src_handle,
            destination.open("w", encoding="utf-8", newline="") as dst_handle,
        ):
            reader = csv.DictReader(src_handle, delimiter=delimiter)
            fieldnames = list(reader.fieldnames or [])
            if drop_sensitive_columns:
                kept_fields = [c for c in fieldnames if match_sensitive_column(c) is None]
            else:
                kept_fields = fieldnames
            writer = csv.DictWriter(dst_handle, fieldnames=kept_fields, delimiter=delimiter)
            writer.writeheader()
            for row in reader:
                out_row = {
                    col: redact_text(str(row.get(col, ""))) if row.get(col) is not None else ""
                    for col in kept_fields
                }
                writer.writerow(out_row)
        return destination

    with (
        source.open("r", encoding="utf-8", errors="replace") as src_handle,
        destination.open("w", encoding="utf-8") as dst_handle,
    ):
        for line in src_handle:
            dst_handle.write(redact_text(line))
    return destination


# Backward-compatible alias
sanitize_file = redact_file
