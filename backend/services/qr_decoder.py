"""
QR Code Detection and Decoding Subsystem.
Implements FR-QR-01 through FR-QR-04 and AC-QR-01 to AC-QR-02.
"""

import logging
import os
import re
import sys
from typing import List, Dict, Any, Tuple

import cv2
import numpy as np


# Ensure PyInstaller bundled DLLs (like libiconv.dll for pyzbar) are discoverable
if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    meipass = sys._MEIPASS
    os.environ["PATH"] = meipass + os.pathsep + os.path.join(meipass, "pyzbar") + os.pathsep + os.environ.get("PATH", "")
    if hasattr(os, "add_dll_directory"):
        try:
            os.add_dll_directory(meipass)
            pyzbar_dir = os.path.join(meipass, "pyzbar")
            if os.path.isdir(pyzbar_dir):
                os.add_dll_directory(pyzbar_dir)
        except Exception:
            pass

try:
    from pyzbar.pyzbar import ZBarSymbol, decode as pyzbar_decode
    HAS_PYZBAR = True
except Exception:
    HAS_PYZBAR = False

logger = logging.getLogger("scamlens.qr")

# Payloads that make the phone do something instead of opening a web page (FR-QR-04)
_ACTION_SCHEMES = re.compile(r"^(?:intent|sms|smsto|mms|mmsto|tel|data|javascript|market|itms-services):", re.IGNORECASE)
_WEB_LINK = re.compile(r"^https?://|^www\.", re.IGNORECASE)


def _describe(payload: str, bounds: Tuple[float, float, float, float], width: int, height: int) -> Dict[str, Any]:
    clamp = lambda v: round(max(0.0, min(1.0, float(v))), 4)  # noqa: E731
    xmin, ymin, xmax, ymax = bounds
    payload = payload.strip()
    return {
        "payload": payload,
        "box": {
            "xmin": clamp(xmin / width), "ymin": clamp(ymin / height),
            "xmax": clamp(xmax / width), "ymax": clamp(ymax / height)
        },
        # Schemes are case-insensitive: QR generators often write 'HTTPS://...' in capitals
        "is_url": bool(_WEB_LINK.match(payload)),
        "is_executable": bool(_ACTION_SCHEMES.match(payload))
    }


def detect_and_decode_qr(np_image: np.ndarray) -> List[Dict[str, Any]]:
    """
    Scans image for 2D Quick Response (QR) matrix barcodes using pyzbar, then OpenCV.
    Returns every detected QR code with its decoded payload and bounding box.
    """
    height, width = np_image.shape[:2]
    detected: List[Dict[str, Any]] = []

    # 1. Try PyZbar first (highly robust on tilted or scaled QR codes)
    if HAS_PYZBAR:
        try:
            for obj in pyzbar_decode(cv2.cvtColor(np_image, cv2.COLOR_RGB2GRAY), symbols=[ZBarSymbol.QRCODE]):
                if obj.type == "QRCODE":
                    r = obj.rect
                    payload = obj.data.decode("utf-8", errors="ignore")
                    detected.append(_describe(payload, (r.left, r.top, r.left + r.width, r.top + r.height), width, height))
        except Exception:
            logger.exception("PyZbar QR pass failed")

    # 2. OpenCV as fallback: all codes at once, then the single-code detector
    if not detected:
        try:
            detector = cv2.QRCodeDetector()
            ok, payloads, points, _ = detector.detectAndDecodeMulti(np_image)
            if not ok or not any(payloads):
                payload, points, _ = detector.detectAndDecode(np_image)
                payloads = [payload] if payload else []
            for payload, pts in zip(payloads, points if points is not None else []):
                if payload:
                    corners = np.asarray(pts).reshape(-1, 2)
                    (x0, y0), (x1, y1) = corners.min(axis=0), corners.max(axis=0)
                    detected.append(_describe(payload, (x0, y0, x1, y1), width, height))
        except Exception:
            logger.exception("OpenCV QR pass failed")

    return detected
