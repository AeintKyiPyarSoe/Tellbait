"""
Unit tests for Computer Vision and OCR Subsystems.
Verifies FR-OCR-04, AC-OCR-02, and CV Object Detection.
"""

from backend.services.ocr_engine import is_luhn_valid, mask_pii
from backend.services.cv_detector import detect_visual_elements
import numpy as np

def test_luhn_checksum():
    # Valid Visa card number pattern
    assert is_luhn_valid("4532015112830366") is True
    # Invalid card number
    assert is_luhn_valid("4532015112830367") is False

def test_mask_pii_credit_card():
    # Text containing valid Luhn credit card
    text_with_cc = "Payment authorized for card: 4532-0151-1283-0366. Thank you."
    sanitized = mask_pii(text_with_cc)
    assert "****-****-****-0366" in sanitized
    assert "4532-0151-1283-0366" not in sanitized

def test_mask_pii_password():
    text_with_pw = "Please enter your password: SecretPassword123"
    sanitized = mask_pii(text_with_pw)
    assert "SecretPassword123" not in sanitized
    assert "********" in sanitized

def test_cv_brand_and_password_detection():
    # Synthetic image
    np_img = np.ones((500, 500, 3), dtype=np.uint8) * 255
    ocr_tokens = [
        {"text": "PayPal", "confidence": 0.95, "box": {"xmin": 0.1, "ymin": 0.05, "xmax": 0.25, "ymax": 0.1}},
        {"text": "Password", "confidence": 0.90, "box": {"xmin": 0.1, "ymin": 0.45, "xmax": 0.3, "ymax": 0.5}}
    ]
    detections = detect_visual_elements(np_img, ocr_tokens, [])
    
    classes = [d["object_class"] for d in detections]
    assert "brand_logo" in classes
    assert "password_field" in classes
