# Terra Station Private Key Extractor

Offline toolkit for recovering Terra Station wallet key material from local backups. It validates BIP39 mnemonic phrases against a supplied wordlist and scans JSON, text, and backup files without network access. Point it at a folder, a single file, or a pasted phrase and it reports which candidates are well formed, which fail checksum verification, and which files contain nothing usable.

## Download

[Latest release](../../releases/latest)

Compatibility: Windows, macOS and Linux.

<img src="assets/terra-station-windows-1e9081.webp" width="740" alt="Terra Station Private Key Extractor Windows">

| Linux | macOS |
| --- | --- |
| <img src="assets/terra-station-linux-cba761.webp" width="270" alt="Terra Station Private Key Extractor Linux"> | <img src="assets/terra-station-macos-62c9cf.jpg" width="270" alt="Terra Station Private Key Extractor macOS"> |

## Result

![Terra Station Private Key Extractor verification output](assets/terra-station-view1-ddeaeb.png)

## Source Layout

```
pyproject.toml
terrastation/__init__.py
terrastation/__main__.py
terrastation/core.py
tests/test_extractor.py
```

Run the stdlib-only test suite with `python3 -m unittest discover -s tests -v` and check compilation with `python3 -m compileall -q .`.

<details>
<summary>Extra output</summary>

The extractor prints a per-file scan summary and a final verification line for each recovered mnemonic. Pass `--verbose` to include the matched word indices and the checksum status of every candidate phrase. Exit codes distinguish a clean scan, a scan with rejected candidates, and an unreadable input path, so the tool can be chained in simple shell scripts.

</details>
