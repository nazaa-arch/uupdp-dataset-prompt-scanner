"""CLI entry point for uupdp-dataset-prompt-scanner."""

import argparse
import json
from pathlib import Path
from typing import List, Optional

from .scanner import sanitize_file, scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="uupdp-scan",
        description="Pemindai PII & kepatuhan minimisasi data UU PDP untuk dataset/prompt AI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Pindai file atau folder dataset/prompt/log")
    scan_cmd.add_argument("target", type=Path, help="File atau direktori target")
    scan_cmd.add_argument("--format", choices=["json", "md"], default="json")
    scan_cmd.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical"],
        default=None,
        help="Keluar dengan kode 2 jika ada temuan >= threshold",
    )

    san_cmd = sub.add_parser("sanitize", help="Redaksi PII dari dataset/prompt sebelum dikirim ke LLM")
    san_cmd.add_argument("source", type=Path)
    san_cmd.add_argument("--out", type=Path, required=True)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        report = scan_path(args.target)
        if args.format == "md":
            print(report.to_markdown())
        else:
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        return 2 if report.should_fail(args.fail_on) else 0

    if args.command == "sanitize":
        out = sanitize_file(args.source, args.out)
        print(json.dumps({"sanitized_file": str(out)}, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
