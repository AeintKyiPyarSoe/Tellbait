"""
Image Ingestion and Preprocessing Subsystem.
Implements FR-IMG-01 through FR-IMG-05 and AC-IMG-01 to AC-IMG-03.
"""

import hashlib
import io
import uuid
import warnings
from typing import Dict, Any
from PIL import Image, ImageOps
import cv2
import numpy as np
from fastapi import HTTPException, status
from backend.config import settings

# Decompression-bomb guard: Pillow raises once an image exceeds twice this many pixels,
# and anything above the limit is additionally rejected before it is decoded (see below).
Image.MAX_IMAGE_PIXELS = settings.MAX_IMAGE_PIXELS

ALLOWED_MIME_TYPES = {
    "image/png": b"\x89PNG\r\n\x1a\n",
    "image/jpeg": b"\xff\xd8\xff",
    "image/webp": b"RIFF"  # Followed by WEBP
}

def validate_magic_bytes(content: bytes) -> str:
    """Verifies file authenticity using magic bytes to prevent spoofing (FR-IMG-03)."""
    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    elif content.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    elif content.startswith(b"RIFF") and len(content) > 12 and content[8:12] == b"WEBP":
        return "image/webp"
    else:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Unsupported or invalid image format. Please upload a valid PNG, JPG, or WEBP screenshot."
        )

def process_and_save_image(file_bytes: bytes, filename: str = "") -> Dict[str, Any]:
    """
    Ingests raw image bytes, validates constraints, computes hash, normalizes dimensions,
    and saves to storage. `filename` is accepted for API compatibility but is never used
    to build a path.
    """
    # 1. Payload size check (FR-IMG-02)
    if len(file_bytes) > settings.MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Image exceeds maximum allowable size of {settings.MAX_UPLOAD_SIZE_BYTES // (1024*1024)}MB."
        )
    if not file_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The uploaded file is empty.")

    # 2. Magic bytes validation
    mime_type = validate_magic_bytes(file_bytes)

    # 3. SHA-256 computation
    file_sha256 = hashlib.sha256(file_bytes).hexdigest()

    # 4. Open with PIL and normalize dimensions (FR-IMG-04).
    #    The header is inspected first so an oversized image is rejected *before* it is decoded,
    #    and only the three allowed decoders are enabled.
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            image = Image.open(io.BytesIO(file_bytes), formats=("PNG", "JPEG", "WEBP"))
            if image.width * image.height > settings.MAX_IMAGE_PIXELS:
                raise HTTPException(
                    status_code=413,
                    detail="Image dimensions are too large to process safely."
                )
            if getattr(image, "is_animated", False):
                image.seek(0)
            image.load()
            # Phones store a photo sideways and add a note on how to turn it. Text can only be read
            # (and positions only match) once the picture itself is upright.
            image = ImageOps.exif_transpose(image)
            if image.mode.startswith("I;16"):  # 16-bit grey: Pillow's own conversion turns it all white
                image = Image.fromarray((np.asarray(image) >> 8).astype(np.uint8))
    except HTTPException:
        raise
    except Exception:
        # Never echo decoder internals back to the client
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The image could not be read. It may be corrupted or not a real PNG, JPG or WEBP file."
        )
    if image.width < 1 or image.height < 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The image is empty.")

    # Convert RGBA / P to RGB for standard processing if needed
    if image.mode in ("RGBA", "LA") or (image.mode == "P" and "transparency" in image.info):
        rgba = image.convert("RGBA")
        rgb_image = Image.new("RGB", rgba.size, (255, 255, 255))
        rgb_image.paste(rgba, mask=rgba.split()[3])
        image = rgb_image
    elif image.mode != "RGB":
        image = image.convert("RGB")

    width, height = image.size

    # Resize if exceeding max dimension
    max_dim = settings.MAX_IMAGE_DIMENSION_PX
    if max(width, height) > max_dim:
        scale = max_dim / float(max(width, height))
        new_w = max(1, int(width * scale))
        new_h = max(1, int(height * scale))
        image = image.resize((new_w, new_h), Image.Resampling.LANCZOS)
        width, height = new_w, new_h

    # 5. Check contrast & enhance for OCR (FR-IMG-05)
    np_img = np.array(image)
    gray = cv2.cvtColor(np_img, cv2.COLOR_RGB2GRAY)
    contrast = float(gray.std())
    enhanced = False

    # OCR works on a derived copy: contrast-enhanced when the screenshot is washed out, and
    # upscaled when it is small (tiny text is the main cause of missed words). Coordinates stay
    # valid because all boxes are normalized to 0..1.
    ocr_image = image
    if contrast < 35.0:  # Low contrast threshold
        ocr_image = enhance_image_for_ocr(ocr_image)
        enhanced = True
    if 0 < max(width, height) < 900:
        factor = min(2.0, 1400.0 / max(width, height))
        ocr_image = ocr_image.resize(
            (max(1, int(width * factor)), max(1, int(height * factor))), Image.Resampling.LANCZOS
        )

    # 6. Save raw image to storage directory.
    #    The stored name is generated server-side; the client-supplied filename is never used
    #    in a path (prevents path traversal, reserved device names and alternate data streams).
    save_filename = f"{file_sha256[:16]}_{uuid.uuid4().hex[:12]}.png"
    save_path = settings.UPLOAD_DIR / save_filename
    image.save(save_path, format="PNG")

    return {
        "storage_path": str(save_path),
        "filename": save_filename,
        "width": width,
        "height": height,
        "file_sha256": file_sha256,
        "mime_type": mime_type,
        "file_size": len(file_bytes),
        "enhanced": enhanced,
        "pil_image": image,
        "ocr_image": ocr_image,
        "np_image": np_img
    }

def enhance_image_for_ocr(pil_img: Image.Image) -> Image.Image:
    """
    Applies adaptive contrast enhancement, unsharp masking, and sharpening
    to rescue degraded, compressed, or blurry screenshots for OCR processing.
    """
    try:
        np_img = np.array(pil_img)
        if len(np_img.shape) == 3 and np_img.shape[2] == 3:
            # Convert to LAB color space to enhance L channel without distorting chromatic channels
            lab = cv2.cvtColor(np_img, cv2.COLOR_RGB2LAB)
            l, a, b = cv2.split(lab)
            clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8))
            cl = clahe.apply(l)
            limg = cv2.merge((cl, a, b))
            enhanced = cv2.cvtColor(limg, cv2.COLOR_LAB2RGB)
        else:
            clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8))
            enhanced = clahe.apply(np_img)

        # Unsharp Masking for text stroke sharpening
        gaussian = cv2.GaussianBlur(enhanced, (0, 0), 2.0)
        sharpened = cv2.addWeighted(enhanced, 1.4, gaussian, -0.4, 0)
        return Image.fromarray(sharpened)
    except Exception:
        return pil_img
