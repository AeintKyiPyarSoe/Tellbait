"""
Pydantic API Schemas for request validation and response serialization.
"""

from typing import List, Optional
from datetime import datetime
from pydantic import BaseModel, Field

class BoundingBox(BaseModel):
    xmin: float = Field(..., ge=0.0, le=1.0)
    ymin: float = Field(..., ge=0.0, le=1.0)
    xmax: float = Field(..., ge=0.0, le=1.0)
    ymax: float = Field(..., ge=0.0, le=1.0)

class DetectedObjectSchema(BaseModel):
    object_id: str
    object_class: str
    confidence: float
    box: BoundingBox
    matched_brand: Optional[str] = None

class OcrTokenSchema(BaseModel):
    text: str
    confidence: float
    box: Optional[BoundingBox] = None

class OcrExtractionSchema(BaseModel):
    raw_text: str
    word_count: int
    avg_confidence: float
    detected_languages: List[str] = []
    tokens: List[OcrTokenSchema] = []

class DetectedUrlSchema(BaseModel):
    url_id: str
    full_url: str
    root_domain: str
    is_homoglyph: bool
    is_ip_host: bool
    subdomain_depth: int
    source_type: str
    threat_status: Optional[str] = "CLEAN"

class RiskIndicatorSchema(BaseModel):
    indicator_code: str
    category: str
    weight_applied: int
    title: str
    layman_explanation: str
    box: Optional[BoundingBox] = None

class RemediationActionSchema(BaseModel):
    priority_rank: int
    action_type: str
    instruction_text: str

class SentenceClassificationSchema(BaseModel):
    sentence: str
    is_phishing_cue: bool
    category: str
    threat_level: str
    weight: int
    explanation: str
    box: Optional[BoundingBox] = None

class RiskAssessmentSchema(BaseModel):
    composite_risk_score: int
    severity_tier: str  # 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
    primary_category: str
    executive_summary: str
    threat_override_applied: bool
    detected_languages: List[str] = []
    is_language_supported: bool = True
    unsupported_languages: List[str] = []
    language_warning: Optional[str] = None
    text_phishing_score: Optional[int] = 0
    sentence_classifications: List[SentenceClassificationSchema] = []
    indicators: List[RiskIndicatorSchema] = []
    actions: List[RemediationActionSchema] = []

class TextScanRequestSchema(BaseModel):
    text: str = Field(..., min_length=3, max_length=50000, description="Raw copied text from SMS, email, messaging app, or website")

class ScanResponseSchema(BaseModel):
    scan_id: str
    processing_status: str
    file_sha256: str
    file_size_bytes: int
    mime_type: str
    total_latency_ms: Optional[float] = None
    created_at: datetime
    raw_image_url: Optional[str] = None
    annotated_image_url: Optional[str] = None
    detected_objects: List[DetectedObjectSchema] = []
    ocr_extraction: Optional[OcrExtractionSchema] = None
    detected_urls: List[DetectedUrlSchema] = []
    risk_assessment: Optional[RiskAssessmentSchema] = None

class FeedbackCreateRequest(BaseModel):
    is_helpful: bool
    perceived_accuracy_rating: Optional[int] = Field(None, ge=1, le=5)
    clarity_rating: Optional[int] = Field(None, ge=1, le=5)
    user_comment: Optional[str] = Field(None, max_length=2000)

class FeedbackResponseSchema(BaseModel):
    feedback_id: str
    scan_id: str
    is_helpful: bool
    submitted_at: datetime
    message: str = "Thank you for your feedback!"

class SampleScreenshotSchema(BaseModel):
    id: str
    title: str
    category: str
    description: str
    image_url: str
