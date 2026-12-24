"""
Startup Script for ScamLens (Instant AI Scam & Phishing Verification).
Initializes the database, generates test samples, and launches the FastAPI web server.
"""

import json
import os
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Optional

# Safe console encoding for Windows legacy consoles and pipes
if sys.platform == "win32":
    try:
        if sys.stdout is not None and hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if sys.stderr is not None and hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import socket
import urllib.request
import uvicorn

# Ensure repository root is on PYTHONPATH
if getattr(sys, "frozen", False):
    ROOT_DIR = Path(sys._MEIPASS)
else:
    ROOT_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(ROOT_DIR))

from backend.database.connection import init_db
from backend.main import app
from samples.generate_samples import generate_all_samples

START_PORT = 8000
PORT_ATTEMPTS = 20


def is_scamlens_already_running(port: int = START_PORT) -> bool:
    """Checks if another instance of ScamLens (and not some other web server) answers on the port."""
    try:
        url = f"http://127.0.0.1:{port}/api/v1/health"
        req = urllib.request.Request(url, headers={"User-Agent": "ScamLens-Launcher"})
        with urllib.request.urlopen(req, timeout=1.2) as resp:
            if resp.getcode() == 200:
                data = json.loads(resp.read(4096).decode("utf-8", errors="ignore"))
                return isinstance(data, dict) and str(data.get("service", "")).startswith("ScamLens")
    except Exception:
        pass
    return False

def _is_listening(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


def find_running_instance(start_port: int = START_PORT, max_attempts: int = PORT_ATTEMPTS) -> Optional[int]:
    """Port of a running ScamLens, including one that had to move off the default port."""
    for p in range(start_port, start_port + max_attempts):
        if _is_listening(p) and is_scamlens_already_running(p):
            return p
    return None


def find_available_port(start_port: int = START_PORT, max_attempts: int = PORT_ATTEMPTS) -> int:
    """Finds the first available TCP port on 127.0.0.1."""
    for p in range(start_port, start_port + max_attempts):
        if _is_listening(p):
            continue  # a program on 0.0.0.0 would still let Windows bind 127.0.0.1
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            # Windows: refuse to share a port with a program that is already using it
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError(
        f"No free port between {start_port} and {start_port + max_attempts - 1}. Close another local server and try again."
    )

def open_browser(port: int):
    """Opens the web application in the user's default browser as soon as the server answers."""
    deadline = time.time() + 60
    while time.time() < deadline and not is_scamlens_already_running(port):
        time.sleep(0.25)
    try:
        webbrowser.open(f"http://127.0.0.1:{port}")
    except Exception:
        pass

def bootstrap():
    print("=" * 65)
    print("  [+] ScamLens - Instant AI Scam & Phishing Verification")
    print("      AI Computer Vision, Multilingual OCR & Scam Detection")
    print("=" * 65)

    # Check if an existing ScamLens instance is already running
    running_port = find_running_instance()
    if running_port:
        print(f"\n  [+] ScamLens is ALREADY RUNNING on http://127.0.0.1:{running_port}!")
        print("      Opening the application in your browser...")
        try:
            webbrowser.open(f"http://127.0.0.1:{running_port}")
        except Exception:
            pass
        time.sleep(1.5)
        return

    # Find free port (starts at 8000, falls back to 8001, 8002... if busy)
    port = find_available_port()
    if port != START_PORT:
        print(f"\n  [!] Port {START_PORT} is occupied. Switching dynamically to port {port}.")

    # 1. Initialize DB and seed brands
    print("\n[1/3] Initializing local database and seeding Brand Catalog...")
    init_db()
    print("      [OK] Database tables & seed brands verified.")

    # 2. Generate sample screenshots for demonstration
    print("\n[2/3] Generating realistic test screenshot samples...")
    try:
        generate_all_samples()
        print("      [OK] Test samples ready.")
    except Exception as e:
        print(f"      (Notice: {e})")

    # 3. Launch Web Server & Auto-open Browser
    print(f"\n[3/3] Starting ScamLens Server on http://127.0.0.1:{port} ...")
    print(f"      -> UI Application: http://127.0.0.1:{port}")
    print(f"      -> Interactive API Docs: http://127.0.0.1:{port}/docs")
    print("      (Opening your browser automatically. Press Ctrl+C in this console to exit)\n")

    threading.Thread(target=open_browser, args=(port,), daemon=True).start()

    # Run uvicorn without reload for frozen .exe stability
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="info")

if __name__ == "__main__":
    try:
        bootstrap()
    except KeyboardInterrupt:
        print("\n[+] ScamLens shut down gracefully.")
    except Exception as err:
        print("\n" + "=" * 65)
        print("  [ERROR] ScamLens encountered an error during startup:")
        print(f"  {err}")
        print("=" * 65)
        import traceback
        traceback.print_exc()
        print("\nPress Enter to exit...")
        try:
            input()
        except Exception:
            pass

