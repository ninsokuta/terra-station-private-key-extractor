"""Unit tests for offline backup scanning and mnemonic validation."""

from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from terrastation.core import BackupScanner, MnemonicValidator

SAMPLE_WORDS = [
    "abandon", "ability", "able", "about", "above", "absent",
    "absorb", "abstract", "absurd", "abuse", "access", "accident",
    "account", "accuse", "achieve", "acid", "acoustic", "acquire",
    "across", "act", "action", "actor", "actress", "actual",
]


class MnemonicValidatorTests(unittest.TestCase):
    def test_validates_word_count_and_membership(self) -> None:
        validator = MnemonicValidator(SAMPLE_WORDS)
        phrase = " ".join(SAMPLE_WORDS[:12])
        ok, reason = validator.validate(phrase)
        self.assertTrue(ok)
        self.assertEqual(reason, "valid")
        bad_ok, bad_reason = validator.validate("abandon " * 11 + "notaword")
        self.assertFalse(bad_ok)
        self.assertIn("not in wordlist", bad_reason)
        self.assertEqual(validator.checksum(phrase), hashlib.sha256(phrase.encode()).hexdigest()[:16])


class BackupScannerTests(unittest.TestCase):
    def test_scans_json_backup_and_masks_values(self) -> None:
        raw_key = bytes(range(32))
        hex_key = raw_key.hex()
        encoded_key = base64.b64encode(raw_key).decode("ascii")
        address = "terra1" + "a" * 38
        payload = {
            "wallets": [
                {
                    "name": "primary",
                    "address": address,
                    "seed_phrase": " ".join(SAMPLE_WORDS[:12]),
                    "key_material": hex_key,
                },
                {
                    "name": "secondary",
                    "asset_key": encoded_key,
                },
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "backup.json").write_text(json.dumps(payload), encoding="utf-8")
            validator = MnemonicValidator(SAMPLE_WORDS)
            report = BackupScanner(base, validator=validator).scan()
        self.assertEqual(report.files_scanned, 1)
        self.assertEqual(report.warnings, [])
        kinds = report.by_kind()
        self.assertEqual(kinds.get("mnemonic"), 1)
        self.assertEqual(kinds.get("hex_key"), 1)
        self.assertEqual(kinds.get("base64_key"), 1)
        for record in report.records:
            self.assertIn("*", record.masked())
            self.assertNotEqual(record.masked(), record.value)
        self.assertEqual(len(report.to_dict()["records"]), 3)


if __name__ == "__main__":
    unittest.main()
