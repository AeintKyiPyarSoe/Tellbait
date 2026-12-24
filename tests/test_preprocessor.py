"""
Unit tests for Image Preprocessor Subsystem.
Verifies FR-IMG-01 to FR-IMG-04 and AC-IMG-01 to AC-IMG-02.
"""

import pytest
import io
from PIL import Image
from fastapi import HTTPException
from backend.services.image_preprocessor import validate_magic_bytes, process_and_save_image

def test_validate_magic_bytes_valid_png():
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    assert validate_magic_bytes(png_bytes) == "image/png"

def test_validate_magic_bytes_valid_jpeg():
    jpeg_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF"
    assert validate_magic_bytes(jpeg_bytes) == "image/jpeg"

def test_validate_magic_bytes_invalid_rejected():
    invalid_bytes = b"MZ\x90\x00\x03\x00\x00\x00"  # Executable PE header
    with pytest.raises(HTTPException) as exc_info:
        validate_magic_bytes(invalid_bytes)
    assert exc_info.value.status_code == 415

def test_process_and_save_image_dimensions():
    # Create test image in memory
    img = Image.new("RGB", (3000, 1500), color="blue")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    file_bytes = buf.getvalue()

    result = process_and_save_image(file_bytes, "test_large.png")
    assert result["width"] <= 2560
    assert result["mime_type"] == "image/png"
    assert len(result["file_sha256"]) == 64
