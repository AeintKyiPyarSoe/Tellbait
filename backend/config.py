"""
Configuration settings for Scam Detection System Using Computer Vision (SD-CV).
Aligned with project_charter.md and requirements_specification.md.
"""

import os
import sys
from pathlib import Path
from pydantic import BaseModel

if getattr(sys, "frozen", False):
    # PyInstaller temporary extraction folder (contains bundled code, models, frontend)
    RESOURCE_DIR = Path(sys._MEIPASS)
    # The directory where the actual .exe is located (for persistent user data: database, storage)
    exe_dir = Path(sys.executable).resolve().parent
    try:
        test_dir = exe_dir / ".tellbait_write_test"
        test_dir.mkdir(parents=True, exist_ok=True)
        test_dir.rmdir()
        APP_DIR = exe_dir
    except Exception:
        local_data = Path(os.environ.get("LOCALAPPDATA", Path.home()))
        fallback = local_data / "Tellbait"
        # Before version 1.6 the program was called ScamLens. Its folder stays in use, so old scans are still deleted
        if (local_data / "ScamLens").is_dir():
            fallback = local_data / "ScamLens"
        fallback.mkdir(parents=True, exist_ok=True)
        APP_DIR = fallback
else:
    RESOURCE_DIR = Path(__file__).resolve().parent.parent
    APP_DIR = RESOURCE_DIR

BASE_DIR = APP_DIR
RESOURCE_DIR = RESOURCE_DIR
FRONTEND_DIR = RESOURCE_DIR / "frontend"
BACKEND_DIR = RESOURCE_DIR / "backend"
# TELLBAIT_STORAGE_DIR lets tests (or a locked-down install) keep screenshots somewhere else
STORAGE_DIR = Path(os.environ["TELLBAIT_STORAGE_DIR"]).resolve() if os.environ.get("TELLBAIT_STORAGE_DIR") else APP_DIR / "storage"
UPLOAD_DIR = STORAGE_DIR / "uploads"
ANNOTATED_DIR = STORAGE_DIR / "annotated"
SAMPLES_DIR = APP_DIR / "samples" / "images"

# Ensure directories exist
for directory in [UPLOAD_DIR, ANNOTATED_DIR, SAMPLES_DIR]:
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass


def _env_int(name: str, default: int) -> int:
    """Reads a non-negative whole number from the environment; anything else keeps the default."""
    try:
        value = int(os.getenv(name, "").strip() or default)
        return value if value >= 0 else default
    except ValueError:
        return default


class Settings(BaseModel):
    PROJECT_NAME: str = "Tellbait - Instant AI Scam & Phishing Verification"
    PROJECT_VERSION: str = "1.6.0"
    API_V1_STR: str = "/api/v1"
    
    # Directories
    BASE_DIR: Path = BASE_DIR
    RESOURCE_DIR: Path = RESOURCE_DIR
    FRONTEND_DIR: Path = FRONTEND_DIR
    STORAGE_DIR: Path = STORAGE_DIR
    UPLOAD_DIR: Path = UPLOAD_DIR
    ANNOTATED_DIR: Path = ANNOTATED_DIR
    SAMPLES_DIR: Path = SAMPLES_DIR

    # Storage & Ephemeral Lifecycle
    DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'sdcv.db'}")
    MAX_UPLOAD_SIZE_BYTES: int = 15 * 1024 * 1024  # 15 MB
    MAX_IMAGE_DIMENSION_PX: int = 2560
    MAX_IMAGE_PIXELS: int = 40_000_000  # decoded-pixel ceiling (decompression-bomb guard)
    MAX_TEXT_SCAN_CHARS: int = 50_000
    MAX_URLS_PER_SCAN: int = 25
    IMAGE_TTL_MINUTES: int = 30
    PURGE_INTERVAL_SECONDS: int = 300
    # Scan records (extracted text, findings) are deleted after this many hours. 0 = keep forever.
    SCAN_RECORD_TTL_HOURS: int = _env_int("TELLBAIT_SCAN_TTL_HOURS", 24)

    # Network behaviour. Tellbait is otherwise fully offline. When enabled, short links
    # (bit.ly etc.) are expanded by asking the shortener service only; the destination is never visited.
    ENABLE_URL_UNSHORTENING: bool = os.getenv("TELLBAIT_UNSHORTEN", "1").strip().lower() not in ("0", "false", "no", "off")
    
    # Indicator Weights Schedule (FR-RSK-02)
    WEIGHT_THREAT_INTEL: int = 40
    WEIGHT_BRAND_MISMATCH: int = 25
    WEIGHT_URL_HEURISTICS: int = 25
    WEIGHT_LOOKALIKE_DOMAIN: int = 30
    WEIGHT_IP_HOST: int = 30
    WEIGHT_MALICIOUS_QR: int = 25
    WEIGHT_PASSWORD_FORM: int = 20
    WEIGHT_URGENCY_LANGUAGE: int = 15
    WEIGHT_FINANCIAL_REQUEST: int = 15
    WEIGHT_REWARD_LURE: int = 10
    
    # Overrides & Discounts
    THREAT_OVERRIDE_MIN_SCORE: int = 85
    AUTHENTICITY_DISCOUNT: int = -30
    
    # Severity Tiers (FR-RSK-03)
    TIER_LOW_MAX: int = 25
    TIER_MEDIUM_MAX: int = 50
    TIER_HIGH_MAX: int = 75
    # Above 75 is CRITICAL
    
    # External Integration Constraints
    THREAT_INTEL_TIMEOUT_SECONDS: float = 1.5
    THREAT_CACHE_TTL_SECONDS: int = 3600
    
    # CV & Perception Thresholds
    CV_CONFIDENCE_THRESHOLD: float = 0.45
    BRAND_MATCH_CONFIDENCE_THRESHOLD: float = 0.70

settings = Settings()
