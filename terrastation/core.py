"""Core logic for offline Terra Station wallet backup inspection.

This module never performs network access. It reads JSON or text backup
files from a caller-provided base directory, validates BIP39 mnemonic
phrases, and extracts key material into a structured report.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

__version__ = "1.0.0"

WORD_RE = re.compile(r"^[a-z]+$")
ADDRESS_RE = re.compile(r"^terra1[0-9a-z]{38}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


@dataclass(frozen=True)
class KeyRecord:
    """A single key material entry discovered in a backup file."""

    source: str
    kind: str
    label: str
    value: str
    address: Optional[str] = None
    fingerprint: str = ""

    def masked(self) -> str:
        """Return a redacted representation suitable for logs."""
        if len(self.value) <= 8:
            return "*" * len(self.value)
        return self.value[:4] + "*" * (len(self.value) - 8) + self.value[-4:]


@dataclass
class RecoveryReport:
    """Aggregated results from scanning one or more backup files."""

    records: List[KeyRecord] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    files_scanned: int = 0

    def add(self, record: KeyRecord) -> None:
        self.records.append(record)

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def by_kind(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for record in self.records:
            counts[record.kind] = counts.get(record.kind, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {
            "files_scanned": self.files_scanned,
            "record_count": len(self.records),
            "kinds": self.by_kind(),
            "warnings": list(self.warnings),
            "records": [
                {
                    "source": r.source,
                    "kind": r.kind,
                    "label": r.label,
                    "value": r.masked(),
                    "address": r.address,
                    "fingerprint": r.fingerprint,
                }
                for r in self.records
            ],
        }


class MnemonicValidator:
    """Validate BIP39 mnemonic phrases using a supplied wordlist.

    The full BIP39 wordlist is intentionally not embedded in source. Callers
    provide a wordlist path (one word per line) or a compact set of words.
    """

    VALID_LENGTHS = (12, 15, 18, 21, 24)

    def __init__(self, words: Iterable[str]) -> None:
        self._words = {w.strip().lower() for w in words if w.strip()}
        if not self._words:
            raise ValueError("wordlist must contain at least one word")

    @classmethod
    def from_file(cls, path: Path) -> "MnemonicValidator":
        path = Path(path)
        if not path.is_file():
            raise FileNotFoundError(f"wordlist not found: {path}")
        lines = path.read_text(encoding="utf-8").splitlines()
        return cls(lines)

    def normalize(self, phrase: str) -> List[str]:
        return [part for part in phrase.strip().lower().split() if part]

    def validate(self, phrase: str) -> Tuple[bool, str]:
        words = self.normalize(phrase)
        if len(words) not in self.VALID_LENGTHS:
            return False, f"invalid word count: {len(words)}"
        for word in words:
            if not WORD_RE.match(word):
                return False, f"invalid word characters: {word}"
            if word not in self._words:
                return False, f"word not in wordlist: {word}"
        return True, "valid"

    def checksum(self, phrase: str) -> str:
        """Derive a deterministic fingerprint for a normalized phrase."""
        normalized = " ".join(self.normalize(phrase))
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


class BackupScanner:
    """Scan backup files under a base directory and extract key records."""

    KEY_FIELDS = (
        "mnemonic",
        "seed",
        "seed_phrase",
        "recovery_phrase",
        "key_material",
        "key",
        "asset_key",
    )
    ADDRESS_FIELDS = ("address", "terra_address", "wallet_address")
    LABEL_FIELDS = ("name", "label", "wallet", "id")

    def __init__(
        self,
        base_dir: Path,
        validator: Optional[MnemonicValidator] = None,
        max_bytes: int = 2_000_000,
    ) -> None:
        self.base_dir = Path(base_dir)
        self.validator = validator
        self.max_bytes = max_bytes

    def discover(self) -> List[Path]:
        if not self.base_dir.is_dir():
            raise FileNotFoundError(f"base directory not found: {self.base_dir}")
        found: List[Path] = []
        for path in sorted(self.base_dir.rglob("*")):
            if path.is_file() and path.suffix.lower() in {".json", ".txt", ".backup"}:
                found.append(path)
        return found

    def scan(self) -> RecoveryReport:
        report = RecoveryReport()
        for path in self.discover():
            self._scan_file(path, report)
        return report

    def _scan_file(self, path: Path, report: RecoveryReport) -> None:
        try:
            raw = path.read_bytes()
        except OSError as exc:
            report.warn(f"unreadable file {path.name}: {exc}")
            return
        if len(raw) > self.max_bytes:
            report.warn(f"skipped oversized file: {path.name}")
            return
        report.files_scanned += 1
        text = raw.decode("utf-8", errors="replace")
        if path.suffix.lower() == ".json":
            self._scan_json(path, text, report)
        else:
            self._scan_text(path, text, report)

    def _scan_json(self, path: Path, text: str, report: RecoveryReport) -> None:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            report.warn(f"invalid JSON in {path.name}: {exc.msg}")
            return
        for label, item in self._walk(payload):
            self._extract_from_mapping(path, label, item, report)

    def _walk(self, payload: object, prefix: str = "root") -> Iterable[Tuple[str, Dict[str, object]]]:
        if isinstance(payload, dict):
            yield prefix, payload
            for key, value in payload.items():
                yield from self._walk(value, f"{prefix}.{key}")
        elif isinstance(payload, list):
            for index, value in enumerate(payload):
                yield from self._walk(value, f"{prefix}[{index}]")

    def _extract_from_mapping(
        self,
        path: Path,
        label: str,
        item: Dict[str, object],
        report: RecoveryReport,
    ) -> None:
        address = self._first_string(item, self.ADDRESS_FIELDS)
        name = self._first_string(item, self.LABEL_FIELDS) or label
        for field_name in self.KEY_FIELDS:
            value = item.get(field_name)
            if not isinstance(value, str) or not value.strip():
                continue
            self._record_value(path, name, field_name, value, address, report)

    def _scan_text(self, path: Path, text: str, report: RecoveryReport) -> None:
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if "=" in stripped:
                key, value = stripped.split("=", 1)
                field_name = key.strip().lower()
                if field_name in self.KEY_FIELDS:
                    self._record_value(path, f"line {line_no}", field_name, value.strip(), None, report)
                continue
            self._record_value(path, f"line {line_no}", "mnemonic", stripped, None, report)

    def _record_value(
        self,
        path: Path,
        label: str,
        field_name: str,
        value: str,
        address: Optional[str],
        report: RecoveryReport,
    ) -> None:
        kind, normalized = self._classify(value)
        if kind == "unknown":
            report.warn(f"unrecognized value in {path.name} ({label})")
            return
        if kind == "mnemonic" and self.validator is not None:
            ok, reason = self.validator.validate(normalized)
            if not ok:
                report.warn(f"mnemonic rejected in {path.name} ({label}): {reason}")
                return
        if address is not None and not ADDRESS_RE.match(address):
            report.warn(f"address format warning in {path.name}: {address}")
            address = None
        fingerprint = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
        report.add(
            KeyRecord(
                source=path.name,
                kind=kind,
                label=f"{label}:{field_name}",
                value=normalized,
                address=address,
                fingerprint=fingerprint,
            )
        )

    def _classify(self, value: str) -> Tuple[str, str]:
        cleaned = value.strip()
        words = cleaned.lower().split()
        if len(words) in MnemonicValidator.VALID_LENGTHS and all(WORD_RE.match(w) for w in words):
            return "mnemonic", " ".join(words)
        if HEX_RE.match(cleaned) and len(cleaned) in (64, 128):
            return "hex_key", cleaned.lower()
        try:
            decoded = base64.b64decode(cleaned, validate=True)
        except (ValueError, base64.binascii.Error):
            decoded = b""
        if len(decoded) in (32, 64):
            return "base64_key", cleaned
        return "unknown", cleaned

    @staticmethod
    def _first_string(item: Dict[str, object], fields: Sequence[str]) -> Optional[str]:
        for name in fields:
            value = item.get(name)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None
