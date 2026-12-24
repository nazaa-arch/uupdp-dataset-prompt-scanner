"""CLI entry point for uupdp-dataset-prompt-scanner."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List, Optional

from .scanner import redact_file, scan_path
from .uupdp_bridge import get_catalog_metadata, resolve_controls

DEFAULT_CONTROL_IDS = [
    "uupdp-004-data-classification",
    "uupdp-034-dpia",
    "uupdp-035-security-encryption",
    "uupdp-056-crossborder-transfer",
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="uupdp-scan",
        description=(
            "Pemindai PII, metadata biometrik/CCTV, & kepatuhan minimisasi data UU PDP "
            "(UU No. 27/2022) untuk dataset/prompt/log AI."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Pindai file atau folder dataset/prompt/log")
    scan_cmd.add_argument("target", type=Path, help="File atau direktori target")
    scan_cmd.add_argument(
        "--format",
        choices=["json", "md", "sarif"],
        default="json",
        help="Format laporan keluaran (json, md, atau sarif 2.1.0)",
    )
    scan_cmd.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Simpan laporan ke file (opsional; default cetak ke stdout)",
    )
    scan_cmd.add_argument(
        "--fail-on",
        choices=["any", "low", "medium", "high", "critical"],
        default=None,
        help="Keluar dengan kode 2 jika ada temuan >= threshold (atau 'any' untuk semua temuan)",
    )
    scan_cmd.add_argument(
        "--chunk-size",
        type=int,
        default=500,
        help="Ukuran chunk streaming untuk dataset besar (default: 500)",
    )
    scan_cmd.add_argument(
        "--cross-border",
        action="store_true",
        help="Tandai pemrosesan menuju LLM/API luar negeri (memetakan kontrol Pasal 56 UU PDP)",
    )

    for cmd_name, help_text in (
        ("redact", "Redaksi PII & minimisasi kolom sensitif sebelum dikirim ke LLM"),
        ("sanitize", "Alias dari 'redact' untuk redaksi PII dari dataset/prompt"),
    ):
        red_cmd = sub.add_parser(cmd_name, help=help_text)
        red_cmd.add_argument("source", type=Path, help="File sumber")
        red_cmd.add_argument("--out", type=Path, required=True, help="File tujuan teredaksi")
        red_cmd.add_argument(
            "--drop-sensitive-columns",
            action="store_true",
            help="Hapus kolom sensitif (CSV/TSV) untuk minimisasi data penuh",
        )

    sub.add_parser(
        "controls",
        help="Tampilkan kontrol UU PDP aktif dari uupdp-mcp-skill atau fallback bawaan",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        report = scan_path(
            args.target,
            chunk_size=args.chunk_size,
            cross_border=args.cross_border,
        )
        if args.format == "md":
            rendered = report.to_markdown()
        elif args.format == "sarif":
            rendered = json.dumps(report.to_sarif(), indent=2, ensure_ascii=False)
        else:
            rendered = json.dumps(report.to_dict(), indent=2, ensure_ascii=False)

        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(rendered, encoding="utf-8")
        else:
            print(rendered)
        return 2 if report.should_fail(args.fail_on) else 0

    if args.command in {"redact", "sanitize"}:
        out = redact_file(
            args.source,
            args.out,
            drop_sensitive_columns=args.drop_sensitive_columns,
        )
        print(
            json.dumps(
                {
                    "redacted_file": str(out),
                    "sanitized_file": str(out),
                    "dropped_sensitive_columns": bool(args.drop_sensitive_columns),
                },
                indent=2,
            )
        )
        return 0

    if args.command == "controls":
        payload = {
            "catalog": get_catalog_metadata(),
            "controls": resolve_controls(DEFAULT_CONTROL_IDS),
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
