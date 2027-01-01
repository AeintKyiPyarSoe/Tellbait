"""
Connects the Android app to the ScamLens engine in ../backend.

The app calls the same functions as the web version, without a web server. Two settings differ:
  * the database exists only in memory, so nothing about a scan is kept;
  * short links are never expanded, because the app has no internet permission.

All functions must be called from one thread: an in-memory SQLite database belongs to its thread.
"""

import io
import json
import os
import shutil

# Text recognition needs about 150 MB for each megapixel. Three are enough for every screenshot at the
# engine's own limit of 2560 pixels, and keep a large photo from using up the memory of a small phone.
MAX_PIXELS = 3_000_000

_scan = None


def start(cache_dir):
    """Loads the engine. Called once, before the first scan."""
    global _scan
    os.environ["DATABASE_URL"] = "sqlite://"
    os.environ["SCAMLENS_UNSHORTEN"] = "0"
    storage = os.path.join(cache_dir, "scan")
    shutil.rmtree(storage, ignore_errors=True)  # a picture left behind if the app was closed during a scan
    os.environ["SCAMLENS_STORAGE_DIR"] = storage

    from backend.database.connection import init_db
    from backend.routers import scan
    from backend.services.ocr_engine import HAS_RAPIDOCR, warm_up

    if not HAS_RAPIDOCR:
        raise RuntimeError("The text recognition could not be loaded")
    init_db()
    # The app draws the frames itself, so the marked copy of the picture is not needed
    scan.generate_visual_overlay = lambda *args: None
    warm_up()
    _scan = scan


def scan_text(text):
    from backend.config import settings
    from backend.schemas.api_schemas import TextScanRequestSchema

    if len(text.strip()) < 3:
        return _error("There is too little text to check.")
    if len(text) > settings.MAX_TEXT_SCAN_CHARS:
        return _error(f"The text is too long. The limit is {settings.MAX_TEXT_SCAN_CHARS:,} characters.")
    return _run(lambda db: _scan.scan_copied_text(TextScanRequestSchema(text=text), db))[0]


def scan_image(data):
    """Returns the result and the upright picture that the positions in the result refer to."""
    upload = type("Upload", (), {"file": io.BytesIO(_shrink(bytes(data)))})
    return _run(lambda db: _scan.upload_and_scan_screenshot(upload, db))


def _shrink(data):
    from PIL import Image, ImageOps

    try:
        with Image.open(io.BytesIO(data)) as picture:
            pixels = picture.width * picture.height
            if not MAX_PIXELS < pixels <= Image.MAX_IMAGE_PIXELS:
                return data
            scale = (MAX_PIXELS / pixels) ** 0.5
            upright = ImageOps.exif_transpose(picture)
            size = (max(1, int(upright.width * scale)), max(1, int(upright.height * scale)))
            result = io.BytesIO()
            upright.resize(size, Image.Resampling.LANCZOS).save(result, "PNG")
            return result.getvalue()
    except (OSError, ValueError, SyntaxError):
        return data  # the engine explains what is wrong with the file


def _run(scan):
    from fastapi import HTTPException

    from backend.database.connection import SessionLocal
    from backend.database.models import ScanModel

    with SessionLocal() as db:
        try:
            response = scan(db)
        except HTTPException as error:
            return _error(str(error.detail)), None
        record = db.query(ScanModel).filter(ScanModel.scan_id == response.scan_id).first()
        picture = None
        if record.image:
            with open(record.image.storage_uri, "rb") as file:
                picture = file.read()
        _scan.delete_scan(response.scan_id, db)
        return response.json(), picture


def _error(message):
    return json.dumps({"error": message})
