"""Dataset (CSV/JSON/JSONL/log/prompt) UU PDP scanner and sanitizer."""

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .detectors import (
    SENSITIVE_COLUMN_HINTS,
    Finding,
    Severity,
    detect_pii_in_text,
    redact_text,
)

SUPPORTED_EXTENSIONS = {".csv", ".json", ".jsonl", ".log", ".txt", ".md"}


@dataclass
class DatasetScanReport:
    """Aggregated UU PDP scan report across one or more files."""

    files_scanned: int = 0
    findings: List[Finding] = field(default_factory=list)
    minimization_score: int = 100

    @property
    def max_severity(self) -> Optional[Severity]:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def should_fail(self, threshold: Optional[str]) -> bool:
        if not threshold or not self.findings:
            return False
        limit = Severity(threshold)
        return any(f.severity.rank >= limit.rank for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return {
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "severity_counts": counts,
            "minimization_score": self.minimization_score,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Laporan Pemindaian PII & Minimisasi Data UU PDP",
            "",
            f"- **File dipindai**: {self.files_scanned}",
            f"- **Total temuan**: {len(self.findings)}",
            f"- **Skor minimisasi data**: {self.minimization_score}/100",
            "",
        ]
        if not self.findings:
            lines.append("Tidak ditemukan PII atau pelanggaran minimisasi data.")
            return "\n".join(lines)

        lines.append("| Severity | Rule | Lokasi | Contoh Tersamarkan | Referensi UU PDP |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in self.findings:
            lines.append(
                f"| {f.severity.value.upper()} | `{f.rule_id}` | `{f.file_path}:{f.location}` | `{f.masked_match}` | {f.pasal_uupdp} |"
            )
        return "\n".join(lines)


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


def _scan_csv(path: Path) -> List[Finding]:
    findings: List[Finding] = []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames:
            for col in reader.fieldnames:
                norm = col.strip().lower()
                if norm in SENSITIVE_COLUMN_HINTS:
                    sev, pasal = SENSITIVE_COLUMN_HINTS[norm]
                    findings.append(
                        Finding(
                            rule_id="COL_SENSITIVE",
                            category=f"Sensitive Dataset Column '{col}'",
                            severity=sev,
                            pasal_uupdp=pasal,
                            file_path=str(path),
                            location=f"column:{col}",
                            masked_match=col,
                            recommendation=f"Pertimbangkan menghapus kolom '{col}' sebelum mengirim dataset ke LLM (minimisasi data).",
                        )
                    )
        for row_idx, row in enumerate(reader, start=2):
            for col, val in row.items():
                if val:
                    findings.extend(
                        detect_pii_in_text(
                            str(val), file_path=str(path), location=f"row:{row_idx},col:{col}"
                        )
                    )
    return findings


def _scan_json_value(obj: Any, path: Path, prefix: str) -> List[Finding]:
    findings: List[Finding] = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            norm = str(key).strip().lower()
            loc = f"{prefix}.{key}" if prefix else str(key)
            if norm in SENSITIVE_COLUMN_HINTS and val not in (None, ""):
                sev, pasal = SENSITIVE_COLUMN_HINTS[norm]
                findings.append(
                    Finding(
                        rule_id="KEY_SENSITIVE",
                        category=f"Sensitive JSON Key '{key}'",
                        severity=sev,
                        pasal_uupdp=pasal,
                        file_path=str(path),
                        location=loc,
                        masked_match=str(key),
                        recommendation=f"Hapus atau pseudonimisasi field '{key}' sebelum inferensi LLM/MCP.",
                    )
                )
            findings.extend(_scan_json_value(val, path, loc))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(_scan_json_value(item, path, f"{prefix}[{idx}]"))
    elif isinstance(obj, str):
        findings.extend(detect_pii_in_text(obj, file_path=str(path), location=prefix or "$"))
    return findings


def _scan_single_file(path: Path) -> List[Finding]:
    ext = path.suffix.lower()
    if ext == ".csv":
        return _scan_csv(path)
    if ext == ".json":
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return _scan_json_value(data, path, "$")
    if ext == ".jsonl":
        findings: List[Finding] = []
        for idx, line in enumerate(
            path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
        ):
            if not line.strip():
                continue
            data = json.loads(line)
            findings.extend(_scan_json_value(data, path, f"line:{idx}"))
        return findings

    findings = []
    for idx, line in enumerate(
        path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
    ):
        findings.extend(detect_pii_in_text(line, file_path=str(path), location=f"line:{idx}"))
    return findings


def scan_path(target: Path) -> DatasetScanReport:
    """Scan a single file or directory of datasets/prompts/logs."""
    target = Path(target)
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(
            p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS
        )
    else:
        raise FileNotFoundError(f"Path not found: {target}")

    all_findings: List[Finding] = []
    for fpath in files:
        all_findings.extend(_scan_single_file(fpath))

    return DatasetScanReport(
        files_scanned=len(files),
        findings=all_findings,
        minimization_score=_compute_minimization_score(all_findings),
    )


def sanitize_file(source: Path, destination: Path) -> Path:
    """Create a PII-redacted copy of a dataset, prompt, or log file."""
    source = Path(source)
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    raw = source.read_text(encoding="utf-8", errors="replace")
    sanitized = redact_text(raw)
    destination.write_text(sanitized, encoding="utf-8")
    return destination
