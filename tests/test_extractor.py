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
