"""Core logic for offline Terra Station wallet backup inspection.

This module never performs network access. It reads JSON or text backup
files from a caller-provided base directory, validates BIP39 mnemonic
phrases, and extracts key material into a structured report.
"""
