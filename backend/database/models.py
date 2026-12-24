"""
SQLAlchemy models for Scam Detection System Using Computer Vision.
Directly implements the schema defined in docs/database_design.md.
"""

from datetime import datetime, timezone
import uuid
from sqlalchemy import (
    Column, String, Integer, Float, Boolean, Text, DateTime, ForeignKey, JSON
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()

def generate_uuid() -> str:
    return str(uuid.uuid4())

def utc_now() -> datetime:
    return datetime.now(timezone.utc)

class SessionModel(Base):
    __tablename__ = "sessions"
    
    session_id = Column(String(36), primary_key=True, default=generate_uuid)
    ip_hash = Column(String(64), nullable=False, index=True)
    user_agent = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    last_active_at = Column(DateTime, default=utc_now)
    
    scans = relationship("ScanModel", back_populates="session", cascade="all, delete-orphan")

class ScanModel(Base):
    __tablename__ = "scans"
    
    scan_id = Column(String(36), primary_key=True, default=generate_uuid)
    session_id = Column(String(36), ForeignKey("sessions.session_id", ondelete="SET NULL"), nullable=True)
    file_sha256 = Column(String(64), nullable=False, index=True)
    mime_type = Column(String(32), nullable=False)
    file_size_bytes = Column(Integer, nullable=False)
    processing_status = Column(String(20), default="PENDING", index=True)
    total_latency_ms = Column(Float, nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now, index=True)
    
    session = relationship("SessionModel", back_populates="scans")
    image = relationship("ScanImageModel", uselist=False, back_populates="scan", cascade="all, delete-orphan")
    detected_objects = relationship("DetectedObjectModel", back_populates="scan", cascade="all, delete-orphan")
    ocr_extraction = relationship("OcrExtractionModel", uselist=False, back_populates="scan", cascade="all, delete-orphan")
    detected_urls = relationship("DetectedUrlModel", back_populates="scan", cascade="all, delete-orphan")
    risk_assessment = relationship("RiskAssessmentModel", uselist=False, back_populates="scan", cascade="all, delete-orphan")
    feedback = relationship("UserFeedbackModel", back_populates="scan", cascade="all, delete-orphan")

class ScanImageModel(Base):
    __tablename__ = "scan_images"
    
    image_id = Column(String(36), primary_key=True, default=generate_uuid)
    scan_id = Column(String(36), ForeignKey("scans.scan_id", ondelete="CASCADE"), unique=True, nullable=False)
    width_px = Column(Integer, nullable=False)
    height_px = Column(Integer, nullable=False)
    storage_uri = Column(String(512), nullable=False)
    annotated_uri = Column(String(512), nullable=True)
    expires_at = Column(DateTime, nullable=False)
    is_purged = Column(Boolean, default=False, index=True)
    created_at = Column(DateTime, default=utc_now)
    
    scan = relationship("ScanModel", back_populates="image")

class BrandModel(Base):
    __tablename__ = "brand_catalog"
    
    brand_id = Column(Integer, primary_key=True, autoincrement=True)
    brand_name = Column(String(100), unique=True, nullable=False, index=True)
    category = Column(String(50), nullable=False)
    official_website = Column(String(255), nullable=False)
    logo_signature_vector = Column(JSON, nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utc_now)
    
    domains = relationship("BrandDomainModel", back_populates="brand", cascade="all, delete-orphan")
    detected_objects = relationship("DetectedObjectModel", back_populates="matched_brand")

class BrandDomainModel(Base):
    __tablename__ = "brand_domains"
    
    domain_id = Column(Integer, primary_key=True, autoincrement=True)
    brand_id = Column(Integer, ForeignKey("brand_catalog.brand_id", ondelete="CASCADE"), nullable=False)
    domain_pattern = Column(String(255), nullable=False, index=True)
    is_primary = Column(Boolean, default=False)
    
    brand = relationship("BrandModel", back_populates="domains")

class DetectedObjectModel(Base):
    __tablename__ = "detected_objects"
    
    object_id = Column(String(36), primary_key=True, default=generate_uuid)
    scan_id = Column(String(36), ForeignKey("scans.scan_id", ondelete="CASCADE"), nullable=False, index=True)
    object_class = Column(String(50), nullable=False, index=True)
    confidence = Column(Float, nullable=False)
    box_xmin = Column(Float, nullable=False)
    box_ymin = Column(Float, nullable=False)
    box_xmax = Column(Float, nullable=False)
    box_ymax = Column(Float, nullable=False)
    matched_brand_id = Column(Integer, ForeignKey("brand_catalog.brand_id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=utc_now)
    
    scan = relationship("ScanModel", back_populates="detected_objects")
    matched_brand = relationship("BrandModel", back_populates="detected_objects")

class OcrExtractionModel(Base):
    __tablename__ = "ocr_extractions"
    
    extraction_id = Column(String(36), primary_key=True, default=generate_uuid)
    scan_id = Column(String(36), ForeignKey("scans.scan_id", ondelete="CASCADE"), unique=True, nullable=False)
    raw_text_sanitized = Column(Text, nullable=False)
    word_count = Column(Integer, default=0)
    avg_confidence = Column(Float, nullable=False)
    token_coordinates = Column(JSON, default=list)
    line_coordinates = Column(JSON, default=list)  # [{text (sanitized), box}] for per-line highlights
    created_at = Column(DateTime, default=utc_now)
    
    scan = relationship("ScanModel", back_populates="ocr_extraction")

class DetectedUrlModel(Base):
    __tablename__ = "detected_urls"
    
    url_id = Column(String(36), primary_key=True, default=generate_uuid)
    scan_id = Column(String(36), ForeignKey("scans.scan_id", ondelete="CASCADE"), nullable=False, index=True)
    full_url = Column(Text, nullable=False)
    scheme = Column(String(16), nullable=True)
    root_domain = Column(String(255), nullable=False, index=True)
    public_suffix = Column(String(64), nullable=True)
    is_homoglyph = Column(Boolean, default=False)
    is_ip_host = Column(Boolean, default=False)
    subdomain_depth = Column(Integer, default=0)
    source_type = Column(String(20), nullable=False)  # 'OCR_TEXT' or 'QR_CODE'
    threat_status = Column(String(20), default="CLEAN")  # 'CLEAN', 'SUSPICIOUS', 'MALICIOUS'
    created_at = Column(DateTime, default=utc_now)
    
    scan = relationship("ScanModel", back_populates="detected_urls")

class ThreatIntelCacheModel(Base):
    __tablename__ = "threat_intel_cache"
    
    domain_or_url = Column(String(512), primary_key=True)
    threat_provider = Column(String(50), nullable=False)
    reputation_status = Column(String(30), nullable=False)  # 'CLEAN', 'SUSPICIOUS', 'MALICIOUS', 'UNKNOWN'
    threat_score = Column(Integer, default=0)
    raw_payload = Column(JSON, nullable=True)
    queried_at = Column(DateTime, default=utc_now)
    expires_at = Column(DateTime, nullable=False, index=True)

class RiskAssessmentModel(Base):
    __tablename__ = "risk_assessments"
    
    assessment_id = Column(String(36), primary_key=True, default=generate_uuid)
    scan_id = Column(String(36), ForeignKey("scans.scan_id", ondelete="CASCADE"), unique=True, nullable=False)
    composite_risk_score = Column(Integer, nullable=False)
    severity_tier = Column(String(20), nullable=False, index=True)
    primary_category = Column(String(120), nullable=False)
    executive_summary = Column(Text, nullable=False)
    text_phishing_score = Column(Integer, default=0)
    threat_override_applied = Column(Boolean, default=False)
    evaluated_at = Column(DateTime, default=utc_now)
    
    scan = relationship("ScanModel", back_populates="risk_assessment")
    indicators = relationship("RiskIndicatorModel", back_populates="assessment", cascade="all, delete-orphan")
    actions = relationship("RemediationActionModel", back_populates="assessment", cascade="all, delete-orphan")

class RiskIndicatorModel(Base):
    __tablename__ = "risk_indicators"
    
    indicator_id = Column(String(36), primary_key=True, default=generate_uuid)
    assessment_id = Column(String(36), ForeignKey("risk_assessments.assessment_id", ondelete="CASCADE"), nullable=False)
    indicator_code = Column(String(50), nullable=False)
    category = Column(String(120), nullable=False)
    weight_applied = Column(Integer, nullable=False)
    title = Column(String(150), nullable=False)
    layman_explanation = Column(Text, nullable=False)
    box_xmin = Column(Float, nullable=True)
    box_ymin = Column(Float, nullable=True)
    box_xmax = Column(Float, nullable=True)
    box_ymax = Column(Float, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    
    assessment = relationship("RiskAssessmentModel", back_populates="indicators")

class RemediationActionModel(Base):
    __tablename__ = "remediation_actions"
    
    action_id = Column(String(36), primary_key=True, default=generate_uuid)
    assessment_id = Column(String(36), ForeignKey("risk_assessments.assessment_id", ondelete="CASCADE"), nullable=False)
    priority_rank = Column(Integer, nullable=False)
    action_type = Column(String(50), nullable=False)
    instruction_text = Column(Text, nullable=False)
    
    assessment = relationship("RiskAssessmentModel", back_populates="actions")

class UserFeedbackModel(Base):
    __tablename__ = "user_feedback"
    
    feedback_id = Column(String(36), primary_key=True, default=generate_uuid)
    scan_id = Column(String(36), ForeignKey("scans.scan_id", ondelete="CASCADE"), nullable=False)
    is_helpful = Column(Boolean, nullable=False)
    perceived_accuracy_rating = Column(Integer, nullable=True)
    clarity_rating = Column(Integer, nullable=True)
    user_comment = Column(Text, nullable=True)
    submitted_at = Column(DateTime, default=utc_now)
    
    scan = relationship("ScanModel", back_populates="feedback")
