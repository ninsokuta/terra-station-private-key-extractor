"""Command line entry point for the offline Terra Station extractor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import BackupScanner, MnemonicValidator, __version__


