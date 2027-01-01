"""
Signs the two Android files that GitHub built for a release and adds them to that release.

  python android/tools/sign_release.py v1.6.0            signs and uploads
  python android/tools/sign_release.py v1.6.0 --no-upload

Needs Java, the GitHub CLI (gh) and the signing key. The key is looked for in the folder
ScamLens-signing-key in your user folder, or in TELLBAIT_KEY_DIR. Never share or commit that folder.
"""

import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KEY_DIR = Path(os.environ.get("TELLBAIT_KEY_DIR", Path.home() / "ScamLens-signing-key"))
KEY = KEY_DIR / "scamlens.p12"
PASSWORD = KEY_DIR / "password.txt"
NOTES_MARK = "### Android app"
APPS = ("Tellbait-phone.apk", "Tellbait.apk")


def run(*command):
    done = subprocess.run([str(c) for c in command], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if done.returncode:
        raise SystemExit(f"{command[0]} failed:\n{done.stdout}\n{done.stderr}")
    return done.stdout.strip()


def with_android_notes(notes, checksums):
    """The release notes with the Android part added, or replaced if it is already there."""
    notes = re.sub(rf"\n*{NOTES_MARK}.*", "", notes, flags=re.S)
    return notes + (
        f"\n\n{NOTES_MARK}\n"
        "- `Tellbait-phone.apk` (72 MB) is the right file for almost every phone: 64-bit, Android 7 or newer.\n"
        "- `Tellbait.apk` (135 MB) also runs on older 32-bit phones and on emulators. Some phones refuse it with "
        '"There was a problem parsing the package"; use the first file there.\n\n'
        "Android asks you to allow installing from your browser or file app, because Tellbait does not come from "
        "the Play Store.\n\nSHA-256:\n" + "".join(f"- `{name}`: `{checksums[name]}`\n" for name in APPS)
    )


def main():
    tag = sys.argv[1]
    if not KEY.exists() or not PASSWORD.exists():
        raise SystemExit(f"The signing key is not in {KEY_DIR}")
    commit = run("git", "rev-list", "-n", "1", tag)
    builds = run("gh", "run", "list", "--workflow", "android.yml", "--commit", commit, "--status", "success",
                 "--json", "databaseId", "--jq", ".[0].databaseId")
    if not builds:
        raise SystemExit(f"GitHub has no successful Android build of {tag} ({commit[:7]})")

    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    checksums = {}
    with tempfile.TemporaryDirectory() as folder:
        run("gh", "run", "download", builds, "-n", "Tellbait-android", "-D", folder)
        signer = ["java", "-jar", Path(folder) / "apksigner.jar"]
        for name in APPS:
            # The oldest signature type (v1) is not needed by Android 7, but some installers may look for it
            run(*signer, "sign", "--ks", KEY, "--ks-type", "PKCS12", "--ks-pass", f"file:{PASSWORD}",
                "--v1-signing-enabled", "true", "--v1-signer-name", "TELLBAIT", "--v4-signing-enabled", "false",
                "--out", dist / name, Path(folder) / name.replace(".apk", "-unsigned.apk"))
            certificate = run(*signer, "verify", "--print-certs", dist / name)
            checksums[name] = hashlib.sha256((dist / name).read_bytes()).hexdigest()
            print(f"{dist / name} ({(dist / name).stat().st_size / 1e6:.0f} MB)\nSHA-256 {checksums[name]}\n{certificate}")
    if "--no-upload" in sys.argv:
        return

    run("gh", "release", "upload", tag, *(dist / name for name in APPS), "--clobber")
    notes = with_android_notes(run("gh", "release", "view", tag, "--json", "body", "--jq", ".body"), checksums)
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / "notes.md"
        file.write_text(notes, "utf-8")
        run("gh", "release", "edit", tag, "--notes-file", file)
    print(f"Added to the release {tag}")


if __name__ == "__main__":
    main()
