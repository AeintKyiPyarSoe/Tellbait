"""
Integration tests for FastAPI application endpoints.
"""

import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.config import settings
from backend.database.connection import init_db

init_db()
client = TestClient(app)

def test_health_check_endpoint():
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert "version" in data

def test_samples_catalog_endpoint():
    resp = client.get("/api/v1/samples")
    assert resp.status_code == 200
    samples = resp.json()
    assert len(samples) >= 4
    assert any(s["id"] == "sample-paypal-phish" for s in samples)

def test_scan_sample_paypal_phish():
    # Use pre-generated sample image
    sample_path = settings.SAMPLES_DIR / "sample_paypal_phish.png"
    assert sample_path.exists(), "Sample image should exist before running test"

    with open(sample_path, "rb") as f:
        file_bytes = f.read()

    resp = client.post(
        "/api/v1/scan",
        files={"file": ("sample_paypal_phish.png", file_bytes, "image/png")}
    )
    assert resp.status_code == 201
    data = resp.json()
    assert "scan_id" in data
    assert data["processing_status"] == "COMPLETED"
    
    assessment = data["risk_assessment"]
    assert assessment is not None
    assert assessment["composite_risk_score"] >= 50
    assert assessment["severity_tier"] in ("HIGH", "CRITICAL")
    assert len(assessment["indicators"]) > 0

    scan_id = data["scan_id"]

    # Test retrieval by ID
    get_resp = client.get(f"/api/v1/scan/{scan_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["scan_id"] == scan_id

    # Test feedback submission
    feedback_resp = client.post(
        f"/api/v1/feedback/{scan_id}",
        json={
            "is_helpful": True,
            "clarity_rating": 5,
            "perceived_accuracy_rating": 5,
            "user_comment": "Accurately flagged the fake PayPal link."
        }
    )
    assert feedback_resp.status_code == 201
    assert feedback_resp.json()["is_helpful"] is True
