"""
Signs the Android app that GitHub built for a release and adds it to that release.

  python android/tools/sign_release.py v1.4.0            signs and uploads
  python android/tools/sign_release.py v1.4.0 --no-upload

Needs Java, the GitHub CLI (gh) and the signing key. The key is looked for in the folder
ScamLens-signing-key in your user folder, or in SCAMLENS_KEY_DIR. Never share or commit that folder.
"""

import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KEY_DIR = Path(os.environ.get("SCAMLENS_KEY_DIR", Path.home() / "ScamLens-signing-key"))
KEY = KEY_DIR / "scamlens.p12"
PASSWORD = KEY_DIR / "password.txt"
NOTES_MARK = "### Android app"


def run(*command):
    done = subprocess.run([str(c) for c in command], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if done.returncode:
        raise SystemExit(f"{command[0]} failed:\n{done.stdout}\n{done.stderr}")
    return done.stdout.strip()


def main():
    tag = sys.argv[1]
    if not KEY.exists() or not PASSWORD.exists():
        raise SystemExit(f"The signing key is not in {KEY_DIR}")
    commit = run("git", "rev-list", "-n", "1", tag)
    builds = run("gh", "run", "list", "--workflow", "android.yml", "--commit", commit, "--status", "success",
                 "--json", "databaseId", "--jq", ".[0].databaseId")
    if not builds:
        raise SystemExit(f"GitHub has no successful Android build of {tag} ({commit[:7]})")

    target = ROOT / "dist/ScamLens.apk"
    target.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        run("gh", "run", "download", builds, "-n", "ScamLens-android", "-D", folder)
        signer = ["java", "-jar", Path(folder) / "apksigner.jar"]
        run(*signer, "sign", "--ks", KEY, "--ks-type", "PKCS12", "--ks-pass", f"file:{PASSWORD}",
            "--v4-signing-enabled", "false", "--out", target, Path(folder) / "ScamLens-unsigned.apk")
        certificate = run(*signer, "verify", "--print-certs", target)
    checksum = hashlib.sha256(target.read_bytes()).hexdigest()
    print(f"{target} ({target.stat().st_size / 1e6:.0f} MB)\nSHA-256 {checksum}\n{certificate}")
    if "--no-upload" in sys.argv:
        return

    run("gh", "release", "upload", tag, target, "--clobber")
    notes = run("gh", "release", "view", tag, "--json", "body", "--jq", ".body")
    notes = re.sub(rf"\n*{NOTES_MARK}.*", "", notes, flags=re.S)
    notes += (
        f"\n\n{NOTES_MARK}\nOpen `ScamLens.apk` on a phone with Android 7 or newer. Android asks you to allow "
        "installing from your browser or file app, because ScamLens does not come from the Play Store.\n\n"
        f"SHA-256: `{checksum}`\n"
    )
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / "notes.md"
        file.write_text(notes, "utf-8")
        run("gh", "release", "edit", tag, "--notes-file", file)
    print(f"Added to the release {tag}")


if __name__ == "__main__":
    main()
