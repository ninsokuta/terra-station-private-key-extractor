"""Command line entry point for the offline Terra Station extractor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import BackupScanner, MnemonicValidator, __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="terra-station-private",
        description="Offline scan of Terra Station wallet backups and keys.",
    )
    parser.add_argument("base_dir", type=Path, help="directory containing backup files")
    parser.add_argument(
        "--wordlist",
        type=Path,
        default=None,
        help="optional BIP39 wordlist file for mnemonic validation",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the recovery report as JSON",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"terra-station-private {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    validator = None
    if args.wordlist is not None:
        try:
            validator = MnemonicValidator.from_file(args.wordlist)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    try:
        scanner = BackupScanner(args.base_dir, validator=validator)
        report = scanner.scan()
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(f"files scanned: {report.files_scanned}")
        print(f"records found: {len(report.records)}")
        for record in report.records:
            print(f"- {record.kind} {record.label} [{record.fingerprint}] {record.masked()}")
        for warning in report.warnings:
            print(f"warning: {warning}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
