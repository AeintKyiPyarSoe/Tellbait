"""
Prints the release notes: the version's section of CHANGELOG.md, how to start, and the checksum.
Usage: python release_notes.py v1.3.1 dist/ScamLens.exe
"""

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    version, program = sys.argv[1].removeprefix("v"), Path(sys.argv[2])

    config = (ROOT / "backend/config.py").read_text("utf-8")
    if f'PROJECT_VERSION: str = "{version}"' not in config:
        raise SystemExit(f"PROJECT_VERSION in backend/config.py is not {version}.")

    changelog = (ROOT / "CHANGELOG.md").read_text("utf-8")
    section = re.search(rf"^## {re.escape(version)}\b[^\n]*\n(.*?)(?=^## |\Z)", changelog, re.M | re.S)
    if not section:
        raise SystemExit(f"CHANGELOG.md has no section for {version}.")

    print(section.group(1).strip())
    print("\n### Download")
    print(
        "Double-click `ScamLens.exe` (Windows 10/11, 64-bit, no Python needed). Starting takes about 15 seconds. "
        "The file is not code-signed, so Windows SmartScreen may show a warning."
    )
    print(f"\nSHA-256: `{hashlib.sha256(program.read_bytes()).hexdigest()}`")


if __name__ == "__main__":
    main()
