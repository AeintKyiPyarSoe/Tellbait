"""
FastAPI router providing pre-packaged sample scam screenshots for 1-click testing.
"""

from pathlib import Path
from typing import List
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from backend.config import settings
from backend.schemas.api_schemas import SampleScreenshotSchema

router = APIRouter(prefix="/samples", tags=["Sample Scenarios"])

SAMPLE_METADATA = [
    {
        "id": "sample-paypal-phish",
        "title": "Fake PayPal Account Suspension Alert",
        "category": "Account Verification Phishing",
        "description": "Urgent alert claiming your PayPal account was suspended, with a link to a fake login page on a deceptive domain.",
        "filename": "sample_paypal_phish.png"
    },
    {
        "id": "sample-netflix-sms",
        "title": "Fake Netflix Subscription Billing SMS",
        "category": "Financial Scam",
        "description": "SMS warning that payment failed and subscription has expired, pointing to 'netflix-payment-update.xyz'.",
        "filename": "sample_netflix_sms.png"
    },
    {
        "id": "sample-delivery-quish",
        "title": "Postal Delivery On Hold (QR Phishing)",
        "category": "Delivery / Courier Scam",
        "description": "Notice claiming an express package is delayed with a QR code directing to an external payment verification portal.",
        "filename": "sample_delivery_quish.png"
    },
    {
        "id": "sample-google-clean",
        "title": "Legitimate Google Security Sign-In Notice",
        "category": "Legitimate Communication",
        "description": "Authentic sign-in alert from accounts.google.com with official links and non-alarmist informative language.",
        "filename": "sample_google_clean.png"
    },
    {
        "id": "sample-thai-kbank-phish",
        "title": "🇹🇭 Fake KBank Account Security Suspension (กสิกรไทย)",
        "category": "Thai Banking Phishing",
        "description": "Fake Kasikornbank alert threatening account suspension within 24 hours, asking for PIN and account login.",
        "filename": "sample_thai_kbank_phish.png"
    },
    {
        "id": "sample-thai-post-smishing",
        "title": "🇹🇭 Fake Thailand Post Parcel Fee SMS (ไปรษณีย์ไทย)",
        "category": "Thai Delivery Smishing",
        "description": "Deceptive SMS claiming package held due to invalid address and demanding a 35 Baht fee on an unauthorized domain.",
        "filename": "sample_thai_post_smishing.png"
    }
]

@router.get("", response_model=List[SampleScreenshotSchema])
def list_sample_screenshots():
    """Returns catalog of realistic test screenshots for 1-click demonstration."""
    results = []
    for s in SAMPLE_METADATA:
        results.append(SampleScreenshotSchema(
            id=s["id"],
            title=s["title"],
            category=s["category"],
            description=s["description"],
            image_url=f"/api/v1/samples/{s['id']}/image"
        ))
    return results

@router.get("/{sample_id}/image")
def stream_sample_image(sample_id: str):
    """Streams a sample screenshot image directly."""
    meta = next((s for s in SAMPLE_METADATA if s["id"] == sample_id), None)
    if not meta:
        raise HTTPException(status_code=404, detail="Sample screenshot not found.")
        
    img_path = settings.SAMPLES_DIR / meta["filename"]
    if not img_path.exists():
        raise HTTPException(status_code=404, detail="Sample image asset file missing.")
        
    return FileResponse(img_path, media_type="image/png")
