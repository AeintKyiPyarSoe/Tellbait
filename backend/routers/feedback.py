"""
FastAPI router for user feedback and survey responses.
Implements FR-HST-02 and AC-HST-02.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi import Path as PathParam
from sqlalchemy.orm import Session
from backend.database.connection import get_db
from backend.database.models import ScanModel, UserFeedbackModel
from backend.schemas.api_schemas import FeedbackCreateRequest, FeedbackResponseSchema
from backend.services.ocr_engine import mask_pii

router = APIRouter(prefix="/feedback", tags=["User Feedback"])

@router.post("/{scan_id}", response_model=FeedbackResponseSchema, status_code=status.HTTP_201_CREATED)
def submit_scan_feedback(
    feedback_in: FeedbackCreateRequest,
    scan_id: str = PathParam(..., pattern=r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$"),
    db: Session = Depends(get_db)
):
    """Submits user accuracy rating and usability feedback for a scan."""
    scan = db.query(ScanModel).filter(ScanModel.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")
        
    feedback = UserFeedbackModel(
        scan_id=scan.scan_id,
        is_helpful=feedback_in.is_helpful,
        perceived_accuracy_rating=feedback_in.perceived_accuracy_rating,
        clarity_rating=feedback_in.clarity_rating,
        # Free-text comments may contain pasted message content, so mask PII before storing
        user_comment=mask_pii(feedback_in.user_comment) if feedback_in.user_comment else None
    )
    db.add(feedback)
    db.commit()
    db.refresh(feedback)
    
    return FeedbackResponseSchema(
        feedback_id=feedback.feedback_id,
        scan_id=feedback.scan_id,
        is_helpful=feedback.is_helpful,
        submitted_at=feedback.submitted_at,
        message="Thank you! Your feedback helps us improve detection accuracy for everyone."
    )
