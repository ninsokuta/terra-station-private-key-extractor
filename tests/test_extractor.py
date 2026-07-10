"""Unit tests for offline backup scanning and mnemonic validation."""

from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from terrastation.core import BackupScanner, MnemonicValidator
