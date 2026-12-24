"""
Ephemeral storage cleanup daemon (FR-HST-04 / NFR-SEC-03).

Runs at startup and then every `PURGE_INTERVAL_SECONDS` while the server is up. Each pass:
  1. deletes screenshot files whose 30-minute lifetime has expired (tracked in the database),
  2. sweeps the storage folders for stray image files older than the lifetime (for example files
     left behind by a crash or by an older build), and
  3. deletes whole scan records (extracted text, findings, feedback) older than
     `SCAN_RECORD_TTL_HOURS`.
"""

import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from sqlalchemy.orm import Session
from backend.config import settings
from backend.database.models import ScanImageModel, ScanModel

PURGED_MARKER = "[PURGED]"


def is_inside_storage(path: Path) -> bool:
    """True only for files that live inside the application's own storage directory."""
    try:
        resolved = path.resolve()
        storage_root = settings.STORAGE_DIR.resolve()
        return resolved.is_relative_to(storage_root)
    except Exception:
        return False


def _safe_unlink(uri: str) -> None:
    """Deletes a stored image, refusing any path that points outside the storage directory."""
    if not uri or uri == PURGED_MARKER:
        return
    path = Path(uri)
    if not is_inside_storage(path):
        return
    try:
        path.unlink(missing_ok=True)
    except Exception:
        pass


def _utc_naive_now() -> datetime:
    # SQLite stores DateTime values without a timezone; compare like with like.
    return datetime.now(timezone.utc).replace(tzinfo=None)


def purge_expired_images(db: Session) -> int:
    """Finds unpurged scan images whose expires_at <= current time and deletes disk files."""
    now = _utc_naive_now()
    purged_count = 0
    while True:
        expired_records = db.query(ScanImageModel).filter(
            ScanImageModel.is_purged == False,  # noqa: E712
            ScanImageModel.expires_at <= now
        ).limit(200).all()
        if not expired_records:
            break
        for img in expired_records:
            _safe_unlink(img.storage_uri)
            _safe_unlink(img.annotated_uri)
            img.is_purged = True
            img.storage_uri = PURGED_MARKER
            img.annotated_uri = PURGED_MARKER
            purged_count += 1
        db.commit()
    return purged_count


def sweep_orphaned_files() -> int:
    """Deletes image files in the storage folders that have outlived the image lifetime."""
    cutoff = time.time() - settings.IMAGE_TTL_MINUTES * 60
    removed = 0
    for folder in (settings.UPLOAD_DIR, settings.ANNOTATED_DIR):
        try:
            entries = list(folder.iterdir())
        except Exception:
            continue
        for entry in entries:
            try:
                if entry.is_file() and not entry.is_symlink() and entry.stat().st_mtime < cutoff:
                    entry.unlink(missing_ok=True)
                    removed += 1
            except Exception:
                continue
    return removed


def purge_old_scan_records(db: Session) -> int:
    """Deletes scan records (and, by cascade, their text, findings and feedback) past their retention."""
    if settings.SCAN_RECORD_TTL_HOURS <= 0:
        return 0
    cutoff = _utc_naive_now() - timedelta(hours=settings.SCAN_RECORD_TTL_HOURS)
    old_scans = db.query(ScanModel).filter(ScanModel.created_at < cutoff).limit(500).all()
    for scan in old_scans:
        if scan.image:
            _safe_unlink(scan.image.storage_uri)
            _safe_unlink(scan.image.annotated_uri)
        db.delete(scan)
    if old_scans:
        db.commit()
    return len(old_scans)


def run_purge_cycle(db: Session) -> dict:
    """Runs one complete privacy clean-up pass."""
    return {
        "images_purged": purge_expired_images(db),
        "orphan_files_removed": sweep_orphaned_files(),
        "scan_records_deleted": purge_old_scan_records(db),
    }
