"""
Starts a finished ScamLens program in an empty folder and scans the six demo screenshots with it.
Usage: python smoke_test.py dist/ScamLens.exe
"""

import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE_URL = "http://127.0.0.1:8000"
START_TIMEOUT = 150


def request(path: str, data: bytes = None, headers: dict = None) -> bytes:
    req = urllib.request.Request(BASE_URL + path, data=data, headers=headers or {})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def wait_for_health(process: subprocess.Popen) -> dict:
    deadline = time.time() + START_TIMEOUT
    while time.time() < deadline:
        if process.poll() is not None:
            raise SystemExit(f"The program stopped with exit code {process.returncode}.")
        try:
            return json.loads(request("/api/v1/health"))
        except OSError:
            time.sleep(0.5)
    raise SystemExit(f"The program did not answer within {START_TIMEOUT} seconds.")


def scan(image: bytes) -> dict:
    boundary = uuid.uuid4().hex
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="demo.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
    ).encode() + image + f"\r\n--{boundary}--\r\n".encode()
    return json.loads(request("/api/v1/scan", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"}))


def check(process: subprocess.Popen) -> list:
    problems = []
    started = time.time()
    health = wait_for_health(process)
    print(f"Started in {time.time() - started:.1f} s: {health}")
    if not health["service"].startswith("ScamLens"):
        raise SystemExit("Another program answered on port 8000.")

    expected = re.search(r'PROJECT_VERSION: str = "(.+?)"', (ROOT / "backend/config.py").read_text("utf-8")).group(1)
    if health["version"] != expected:
        problems.append(f"version is {health['version']}, expected {expected}")
    if b"ScamLens" not in request("/"):
        problems.append("the start page does not load")

    samples = json.loads(request("/api/v1/samples"))
    if len(samples) != 6:
        problems.append(f"{len(samples)} demo screenshots, expected 6")
    for sample in samples:
        risk = scan(request(sample["image_url"]))["risk_assessment"]
        tier, wanted = risk["severity_tier"], "LOW" if sample["id"] == "sample-google-clean" else "CRITICAL"
        print(f"{sample['id']}: {tier} ({risk['composite_risk_score']}), expected {wanted}")
        if tier != wanted:
            problems.append(f"{sample['id']} is {tier}, expected {wanted}")
    return problems


def main():
    command = [str(Path(arg).resolve()) if Path(arg).exists() else arg for arg in sys.argv[1:]]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        # The program keeps its database next to itself, so the copy starts without any old data.
        if command[0].endswith(".exe"):
            copy = Path(folder) / Path(command[0]).name
            copy.write_bytes(Path(command[0]).read_bytes())
            command[0] = str(copy)
        process = subprocess.Popen(command, cwd=folder)
        try:
            problems = check(process)
        finally:
            if sys.platform == "win32":  # a one-file program runs as two processes
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], check=False)
            else:
                process.kill()
            process.wait()
    if problems:
        raise SystemExit("FAILED:\n- " + "\n- ".join(problems))
    print("The finished program works.")


if __name__ == "__main__":
    main()
