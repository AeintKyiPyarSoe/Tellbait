"""
FastAPI router for screenshot scanning, text scanning, status retrieval, and image streaming.

The scan endpoints are plain `def` functions on purpose: FastAPI runs them in its worker thread
pool, so the CPU-heavy OCR / CV pipeline never blocks the server's event loop.
"""

import time
import uuid
import hashlib
import logging
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Literal, Optional
from fastapi import APIRouter, Depends, File, UploadFile, HTTPException, Query, status
from fastapi import Path as PathParam
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from backend.database.connection import get_db
from backend.database.models import (
    ScanModel, ScanImageModel, DetectedObjectModel, OcrExtractionModel,
    DetectedUrlModel, RiskAssessmentModel, RiskIndicatorModel, RemediationActionModel, BrandModel
)
from backend.database.purge_daemon import is_inside_storage, PURGED_MARKER
from backend.schemas.api_schemas import (
    ScanResponseSchema, TextScanRequestSchema, DetectedObjectSchema, OcrExtractionSchema,
    OcrTokenSchema, DetectedUrlSchema, RiskAssessmentSchema,
    RiskIndicatorSchema, RemediationActionSchema, BoundingBox,
    SentenceClassificationSchema
)
from backend.services.image_preprocessor import process_and_save_image
from backend.services.ocr_engine import extract_text_from_image, mask_pii, mask_tokens
from backend.services.qr_decoder import detect_and_decode_qr
from backend.services.cv_detector import detect_visual_elements
from backend.services.url_analyzer import analyze_extracted_urls, locate_urls
from backend.services.brand_matcher import verify_brand_integrity
from backend.services.nlp_analyzer import analyze_text_semantics, classify_sentence, analyze_languages, split_sentences
from backend.services.risk_engine import calculate_scam_risk
from backend.services.xai_generator import generate_visual_overlay
from backend.services.remediation_engine import generate_remediation_plan
from backend.config import settings

logger = logging.getLogger("scamlens.scan")

router = APIRouter(prefix="/scan", tags=["Scan & Analysis"])

# Scan identifiers are always server-generated UUIDs; anything else is rejected before touching the DB
SCAN_ID_PATTERN = r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$"

_READ_CHUNK = 1024 * 1024


def _read_upload_limited(file: UploadFile) -> bytes:
    """Reads the upload in chunks and stops as soon as it exceeds the size limit (FR-IMG-02)."""
    limit = settings.MAX_UPLOAD_SIZE_BYTES
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = file.file.read(_READ_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise HTTPException(
                status_code=413,
                detail=f"Image exceeds maximum allowable size of {limit // (1024 * 1024)}MB."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _clip(value: Optional[str], limit: int) -> str:
    return (value or "")[:limit]


def _expires_at() -> datetime:
    return datetime.now(timezone.utc) + timedelta(minutes=settings.IMAGE_TTL_MINUTES)


# Kept for backward compatibility with earlier imports
models_expires_at = _expires_at


def _persist_scan(
    db: Session,
    *,
    scan_id: str,
    file_sha256: str,
    mime_type: str,
    file_size: int,
    latency_ms: float,
    sanitized_text: str,
    tokens: List[Dict[str, Any]],
    lines: List[Dict[str, Any]],
    avg_confidence: float,
    cv_objects: List[Dict[str, Any]],
    url_results: List[Dict[str, Any]],
    risk_assessment: Dict[str, Any],
    primary_category: str,
    remediation_plan: List[Dict[str, Any]],
    image_info: Optional[Dict[str, Any]] = None
) -> ScanModel:
    """Writes one complete scan (and all child rows) in a single transaction."""
    scan_record = ScanModel(
        scan_id=scan_id,
        file_sha256=file_sha256,
        mime_type=mime_type,
        file_size_bytes=file_size,
        processing_status="COMPLETED",
        total_latency_ms=latency_ms
    )
    db.add(scan_record)
    db.flush()

    if image_info:
        db.add(ScanImageModel(
            scan_id=scan_id,
            width_px=image_info["width"],
            height_px=image_info["height"],
            storage_uri=image_info["storage_path"],
            annotated_uri=image_info.get("annotated_path"),
            expires_at=_expires_at()
        ))

    brand_ids = {b.brand_name: b.brand_id for b in db.query(BrandModel).all()} if cv_objects else {}
    for obj in cv_objects:
        db.add(DetectedObjectModel(
            scan_id=scan_id,
            object_class=obj["object_class"],
            confidence=obj["confidence"],
            box_xmin=obj["box"]["xmin"],
            box_ymin=obj["box"]["ymin"],
            box_xmax=obj["box"]["xmax"],
            box_ymax=obj["box"]["ymax"],
            matched_brand_id=brand_ids.get(obj.get("matched_brand"))
        ))

    # Only PII-masked text is ever written to disk
    db.add(OcrExtractionModel(
        scan_id=scan_id,
        raw_text_sanitized=sanitized_text,
        word_count=len(tokens),
        avg_confidence=avg_confidence,
        token_coordinates=mask_tokens(tokens, sanitized_text),
        line_coordinates=[{"text": mask_pii(l.get("text", "")), "box": l.get("box")} for l in lines]
    ))

    for u in url_results:
        db.add(DetectedUrlModel(
            scan_id=scan_id,
            # A link can carry a one-time code or card number, so it is masked like the text
            full_url=_clip(mask_pii(u["full_url"]), 2048),
            scheme=_clip(u.get("scheme"), 16),
            root_domain=_clip(u["root_domain"], 255),
            public_suffix=_clip(u.get("public_suffix"), 64),
            is_homoglyph=bool(u.get("is_homoglyph")),
            is_ip_host=bool(u.get("is_ip_host")),
            subdomain_depth=int(u.get("subdomain_depth") or 0),
            source_type=u["source_type"],
            threat_status=u.get("threat_status") or "CLEAN"
        ))

    assessment_model = RiskAssessmentModel(
        scan_id=scan_id,
        composite_risk_score=risk_assessment["composite_risk_score"],
        severity_tier=risk_assessment["severity_tier"],
        primary_category=_clip(primary_category, 120),
        executive_summary=risk_assessment["executive_summary"],
        text_phishing_score=int(risk_assessment.get("text_phishing_score") or 0),
        threat_override_applied=risk_assessment["threat_override_applied"]
    )
    db.add(assessment_model)
    db.flush()

    for ind in risk_assessment["indicators"]:
        box = ind.get("box")
        db.add(RiskIndicatorModel(
            assessment_id=assessment_model.assessment_id,
            indicator_code=_clip(ind["code"], 50),
            category=_clip(ind["category"], 120),
            weight_applied=ind["weight"],
            title=_clip(ind["title"], 150),
            # Explanations may quote on-screen text, so they are masked as well
            layman_explanation=mask_pii(ind["explanation"]),
            box_xmin=box["xmin"] if box else None,
            box_ymin=box["ymin"] if box else None,
            box_xmax=box["xmax"] if box else None,
            box_ymax=box["ymax"] if box else None
        ))

    for act in remediation_plan:
        db.add(RemediationActionModel(
            assessment_id=assessment_model.assessment_id,
            priority_rank=act["priority"],
            action_type=act["action_type"],
            instruction_text=act["instruction"]
        ))

    db.commit()
    return scan_record


def _image_quality_warning(ocr_result: Dict[str, Any], has_qr: bool) -> Optional[str]:
    """Explains why a low score may mean little: nothing readable, poor OCR, or partly read Japanese."""
    readable = sum(ch.isalnum() for ch in ocr_result["raw_text"])
    if not has_qr and (readable < 8 or ocr_result["avg_confidence"] < 0.6):
        return (
            "Image text unclear; results may be limited. "
            "Try a sharper or larger screenshot, or paste the message as text."
        )
    if "ja" in ocr_result.get("detected_languages", []):
        return (
            "Japanese screenshots are only partly readable; results may be limited. "
            "For a complete check, paste the message as text."
        )
    return None


def _discard_files(*paths: Optional[str]) -> None:
    for p in paths:
        try:
            if p and is_inside_storage(Path(p)):
                Path(p).unlink(missing_ok=True)
        except Exception:
            pass


@router.post("", response_model=ScanResponseSchema, status_code=status.HTTP_201_CREATED)
def upload_and_scan_screenshot(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """
    Main multimodal scan endpoint. Accepts screenshot, executes CV, OCR, QR, URL,
    Brand, NLP, and Risk Engine analysis, and outputs explainable results.
    """
    start_time = time.time()
    file_bytes = _read_upload_limited(file)

    # 1. Ingestion & Preprocessing (validates size, magic bytes, dimensions)
    img_data = process_and_save_image(file_bytes)
    scan_id = str(uuid.uuid4())
    annotated_path: Optional[str] = None

    try:
        # 2. Perception
        ocr_result = extract_text_from_image(img_data.get("ocr_image") or img_data["pil_image"])
        qr_detections = detect_and_decode_qr(img_data["np_image"])
        qr_payloads = [q["payload"] for q in qr_detections]
        cv_objects = detect_visual_elements(img_data["np_image"], ocr_result["tokens"], qr_detections)

        # 3. Analytics
        url_results = analyze_extracted_urls(ocr_result["raw_text"], qr_payloads, db=db)
        locate_urls(url_results, ocr_result["lines"], qr_detections)
        brand_integrity = verify_brand_integrity(cv_objects, url_results, ocr_result["raw_text"], db=db)
        nlp_results = analyze_text_semantics(
            ocr_result["raw_text"], ocr_result["tokens"], ocr_lines=ocr_result.get("lines")
        )

        # 4. Multi-Factor Risk Engine
        risk_assessment = calculate_scam_risk(
            cv_objects, brand_integrity, url_results, nlp_results, qr_detections,
            image_quality_warning=_image_quality_warning(ocr_result, bool(qr_detections))
        )

        # 5. XAI Visual Overlay (file name is unique per scan)
        annotated_path = generate_visual_overlay(img_data["np_image"], risk_assessment, scan_id.replace("-", ""))

        # 6. Remediation Advice
        remediation_plan = generate_remediation_plan(
            risk_assessment, brand_integrity, nlp_results.get("detected_languages", [])
        )

        # 7. Persist
        scan_record = _persist_scan(
            db,
            scan_id=scan_id,
            file_sha256=img_data["file_sha256"],
            mime_type=img_data["mime_type"],
            file_size=img_data["file_size"],
            latency_ms=round((time.time() - start_time) * 1000.0, 2),
            sanitized_text=ocr_result["sanitized_text"],
            tokens=ocr_result["tokens"],
            lines=ocr_result.get("lines") or [],
            avg_confidence=ocr_result["avg_confidence"],
            cv_objects=cv_objects,
            url_results=url_results,
            risk_assessment=risk_assessment,
            primary_category=risk_assessment["primary_category"],
            remediation_plan=remediation_plan,
            image_info={**img_data, "annotated_path": annotated_path}
        )
    except HTTPException:
        db.rollback()
        _discard_files(img_data.get("storage_path"), annotated_path)
        raise
    except Exception:
        # Do not leave the screenshot on disk, and do not leak internals to the client
        db.rollback()
        _discard_files(img_data.get("storage_path"), annotated_path)
        logger.exception("Screenshot scan failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="The screenshot could not be analyzed. Please try again with a different image."
        )

    return format_scan_response(scan_record, db)


@router.post("/text", response_model=ScanResponseSchema, status_code=status.HTTP_201_CREATED)
def scan_copied_text(
    payload: TextScanRequestSchema,
    db: Session = Depends(get_db)
):
    """
    Direct Text & Copied Message Phishing Verification Endpoint.
    Analyzes raw copied SMS, email text, instant messages, and suspicious URLs without requiring a screenshot image.
    """
    start_time = time.time()
    raw_text = payload.text.replace("\x00", "").strip()
    if not raw_text:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provided text content cannot be empty."
        )

    try:
        # 1. PII Sanitization (all analysis and storage use the masked text)
        sanitized_text = mask_pii(raw_text)
        file_bytes = sanitized_text.encode("utf-8")

        # 2-3. URLs and brand verification
        url_results = analyze_extracted_urls(sanitized_text, qr_payloads=[], db=db)
        brand_integrity = verify_brand_integrity([], url_results, sanitized_text, db=db)

        # 4. Multilingual NLP Classification
        lines = [{"text": s, "box": None} for s in split_sentences(sanitized_text)]
        tokens = [{"text": w, "confidence": 1.0, "box": None} for w in sanitized_text.split()]
        nlp_results = analyze_text_semantics(sanitized_text, tokens, ocr_lines=lines)

        # 5-6. Risk and remediation
        risk_assessment = calculate_scam_risk([], brand_integrity, url_results, nlp_results, [])
        remediation_plan = generate_remediation_plan(
            risk_assessment, brand_integrity, nlp_results.get("detected_languages", [])
        )

        # 7. Persist
        scan_record = _persist_scan(
            db,
            scan_id=str(uuid.uuid4()),
            file_sha256=hashlib.sha256(file_bytes).hexdigest(),
            mime_type="text/plain",
            file_size=len(file_bytes),
            latency_ms=round((time.time() - start_time) * 1000, 2),
            sanitized_text=sanitized_text,
            tokens=tokens,
            lines=lines,
            avg_confidence=1.0,
            cv_objects=[],
            url_results=url_results,
            risk_assessment=risk_assessment,
            primary_category=risk_assessment["primary_category"],
            remediation_plan=remediation_plan
        )
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        logger.exception("Text scan failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="The text could not be analyzed. Please try again."
        )

    return format_scan_response(scan_record, db)


def _to_box(b: Any) -> Optional[BoundingBox]:
    if not isinstance(b, dict):
        return None
    try:
        clamp = lambda v, d: max(0.0, min(1.0, float(b.get(v, d))))  # noqa: E731
        return BoundingBox(xmin=clamp("xmin", 0.0), ymin=clamp("ymin", 0.0), xmax=clamp("xmax", 1.0), ymax=clamp("ymax", 1.0))
    except (TypeError, ValueError):
        return None


def format_scan_response(scan: ScanModel, db: Session) -> ScanResponseSchema:
    image = scan.image
    assessment = scan.risk_assessment
    ocr = scan.ocr_extraction

    cv_schemas = [
        DetectedObjectSchema(
            object_id=o.object_id,
            object_class=o.object_class,
            confidence=round(o.confidence, 2),
            box=BoundingBox(
                xmin=max(0.0, min(1.0, o.box_xmin)), ymin=max(0.0, min(1.0, o.box_ymin)),
                xmax=max(0.0, min(1.0, o.box_xmax)), ymax=max(0.0, min(1.0, o.box_ymax))
            ),
            matched_brand=o.matched_brand.brand_name if o.matched_brand else None
        )
        for o in scan.detected_objects
    ]

    tokens = []
    if ocr and isinstance(ocr.token_coordinates, list):
        for t in ocr.token_coordinates:
            if not isinstance(t, dict):
                continue
            tokens.append(OcrTokenSchema(
                text=str(t.get("text", "")),
                confidence=float(t.get("confidence", 0.9) or 0.0),
                box=_to_box(t.get("box"))
            ))

    ocr_text = ocr.raw_text_sanitized if (ocr and ocr.raw_text_sanitized) else ""
    lang_info = analyze_languages(ocr_text) if ocr_text else {
        "detected_languages": ["en"],
        "is_language_supported": True,
        "unsupported_languages": [],
        "language_warning": None
    }
    ocr_langs = lang_info["detected_languages"]
    ocr_schema = OcrExtractionSchema(
        raw_text=ocr_text,
        word_count=ocr.word_count or 0,
        avg_confidence=ocr.avg_confidence or 0.0,
        detected_languages=ocr_langs,
        tokens=tokens
    ) if ocr else None

    url_schemas = [
        DetectedUrlSchema(
            url_id=u.url_id,
            full_url=u.full_url,
            root_domain=u.root_domain,
            is_homoglyph=bool(u.is_homoglyph),
            is_ip_host=bool(u.is_ip_host),
            subdomain_depth=u.subdomain_depth or 0,
            source_type=u.source_type,
            threat_status=u.threat_status or ("SUSPICIOUS" if (u.is_homoglyph or u.is_ip_host) else "CLEAN")
        )
        for u in scan.detected_urls
    ]

    indicator_schemas = []
    action_schemas = []
    if assessment:
        for ind in assessment.indicators:
            box = None
            if ind.box_xmin is not None:
                box = _to_box({"xmin": ind.box_xmin, "ymin": ind.box_ymin, "xmax": ind.box_xmax, "ymax": ind.box_ymax})
            indicator_schemas.append(RiskIndicatorSchema(
                indicator_code=ind.indicator_code,
                category=ind.category,
                weight_applied=ind.weight_applied,
                title=ind.title,
                layman_explanation=ind.layman_explanation,
                box=box
            ))
        for act in sorted(assessment.actions, key=lambda a: a.priority_rank):
            action_schemas.append(RemediationActionSchema(
                priority_rank=act.priority_rank,
                action_type=act.action_type,
                instruction_text=act.instruction_text
            ))

    # Line-by-line classification, with on-screen coordinates when the scan came from an image
    stored_lines = ocr.line_coordinates if (ocr and isinstance(ocr.line_coordinates, list) and ocr.line_coordinates) else None
    if stored_lines is None:
        stored_lines = [{"text": l, "box": None} for l in ocr_text.split("\n")]
    sentence_class_schemas = []
    for line in stored_lines:
        if not isinstance(line, dict):
            continue
        line_text = str(line.get("text") or "").strip()
        if len(line_text) < 3:
            continue
        c = classify_sentence(line_text)
        sentence_class_schemas.append(SentenceClassificationSchema(
            sentence=c["sentence"],
            is_phishing_cue=c["is_phishing_cue"],
            category=c["category"],
            threat_level=c["threat_level"],
            weight=c["weight"],
            explanation=c["explanation"],
            box=_to_box(line.get("box"))
        ))

    risk_schema = RiskAssessmentSchema(
        composite_risk_score=assessment.composite_risk_score,
        severity_tier=assessment.severity_tier,
        primary_category=assessment.primary_category,
        executive_summary=assessment.executive_summary,
        threat_override_applied=bool(assessment.threat_override_applied),
        detected_languages=ocr_langs,
        is_language_supported=lang_info.get("is_language_supported", True),
        unsupported_languages=lang_info.get("unsupported_languages", []),
        language_warning=lang_info.get("language_warning"),
        text_phishing_score=assessment.text_phishing_score or 0,
        sentence_classifications=sentence_class_schemas,
        indicators=indicator_schemas,
        actions=action_schemas
    ) if assessment else None

    has_raw = bool(image and image.storage_uri and image.storage_uri != PURGED_MARKER)
    has_annotated = bool(image and image.annotated_uri and image.annotated_uri != PURGED_MARKER)

    return ScanResponseSchema(
        scan_id=scan.scan_id,
        processing_status=scan.processing_status,
        file_sha256=scan.file_sha256,
        file_size_bytes=scan.file_size_bytes,
        mime_type=scan.mime_type,
        total_latency_ms=scan.total_latency_ms,
        created_at=scan.created_at,
        raw_image_url=f"/api/v1/scan/{scan.scan_id}/image?type=raw" if has_raw else None,
        annotated_image_url=f"/api/v1/scan/{scan.scan_id}/image?type=annotated" if has_annotated else None,
        detected_objects=cv_schemas,
        ocr_extraction=ocr_schema,
        detected_urls=url_schemas,
        risk_assessment=risk_schema
    )


# NOTE: declared before '/{scan_id}' so the literal path is never captured by the parameter route
@router.get("/history/recent", response_model=List[ScanResponseSchema])
def get_recent_scans(
    limit: int = Query(10, ge=1, le=50),
    db: Session = Depends(get_db)
):
    """Fetches recently processed scans (at most 50)."""
    scans = db.query(ScanModel).order_by(ScanModel.created_at.desc()).limit(limit).all()
    return [format_scan_response(s, db) for s in scans]


@router.get("/{scan_id}", response_model=ScanResponseSchema)
def get_scan_details(
    scan_id: str = PathParam(..., pattern=SCAN_ID_PATTERN),
    db: Session = Depends(get_db)
):
    """Retrieves full scan analysis record by scan_id."""
    scan = db.query(ScanModel).filter(ScanModel.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return format_scan_response(scan, db)


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(
    scan_id: str = PathParam(..., pattern=SCAN_ID_PATTERN),
    db: Session = Depends(get_db)
):
    """Immediately deletes a scan record together with its stored images."""
    scan = db.query(ScanModel).filter(ScanModel.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    if scan.image:
        _discard_files(scan.image.storage_uri, scan.image.annotated_uri)
    db.delete(scan)
    db.commit()


@router.get("/{scan_id}/image")
def stream_scan_image(
    scan_id: str = PathParam(..., pattern=SCAN_ID_PATTERN),
    type: Literal["raw", "annotated"] = Query("annotated"),
    db: Session = Depends(get_db)
):
    """Streams either the original raw screenshot or the XAI-annotated overlay image."""
    scan = db.query(ScanModel).filter(ScanModel.scan_id == scan_id).first()
    if not scan or not scan.image:
        raise HTTPException(status_code=404, detail="Image record not found.")

    target_path_str = scan.image.annotated_uri if type == "annotated" else scan.image.storage_uri
    if not target_path_str or target_path_str == PURGED_MARKER:
        raise HTTPException(status_code=410, detail="Image has been purged due to 30-minute privacy expiration.")

    target_path = Path(target_path_str)
    # Defense in depth: only ever serve files from the application's own storage folder
    if not is_inside_storage(target_path) or not target_path.is_file():
        raise HTTPException(status_code=404, detail="Image file not found on disk.")

    return FileResponse(
        target_path,
        media_type="image/png",
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    )
