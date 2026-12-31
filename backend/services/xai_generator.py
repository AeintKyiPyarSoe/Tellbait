"""
Explainable AI (XAI) Visual Overlay Generator.
Renders semantic bounding boxes and synchronized layman indicators on the screenshot.
Implements FR-XAI-01 through FR-XAI-05 and AC-XAI-01 to AC-XAI-03.
"""

from typing import Dict, Any, List, Tuple
import cv2
import numpy as np
from backend.config import settings

# BGR color mapping for OpenCV drawing (B, G, R)
TIER_COLORS_BGR = {
    "CRITICAL": (38, 38, 220),   # #DC2626 Red
    "HIGH": (12, 88, 234),       # #EA580C Orange
    "MEDIUM": (6, 119, 217),     # #D97706 Amber
    "LOW": (235, 99, 37)         # #2563EB Blue
}

def _extract_concise_reason(ind: Dict[str, Any]) -> str:
    """Extracts a clear, concise layman reason from the indicator for visual display."""
    expl = ind.get("explanation") or ind.get("layman_explanation") or ""
    # If formatted as "quote" — explanation, get the explanation part
    if "—" in expl:
        expl = expl.split("—")[-1].strip()
    elif " - " in expl:
        expl = expl.split(" - ")[-1].strip()
    # Strip common redundant prefixes
    for prefix in ["Contains ", "Prompts for ", "The message ", "This screenshot ", "Cites "]:
        if expl.startswith(prefix):
            expl = expl[len(prefix):]
            break
    if expl:
        expl = expl[0].upper() + expl[1:]
    return expl[:42]

def _rect_overlap_area(r1: Tuple[int, int, int, int], r2: Tuple[int, int, int, int]) -> int:
    dx = max(0, min(r1[2], r2[2]) - max(r1[0], r2[0]))
    dy = max(0, min(r1[3], r2[3]) - max(r1[1], r2[1]))
    return dx * dy

def _find_best_badge_position(
    xmin: int, ymin: int, xmax: int, ymax: int,
    bw: int, bh: int,
    img_w: int, img_h: int,
    occupied: List[Tuple[int, int, int, int]]
) -> Tuple[int, int]:
    """Finds position for badge minimizing collisions with boxes and existing badges."""
    candidates = [
        # 1. Above left
        (xmin, ymin - bh - 2),
        # 2. Above right
        (max(2, xmax - bw), ymin - bh - 2),
        # 3. Below left
        (xmin, ymax + 3),
        # 4. Below right
        (max(2, xmax - bw), ymax + 3),
        # 5. Right of box
        (xmax + 6, ymin),
        # 6. Left of box
        (xmin - bw - 6, ymin),
    ]
    best_pos = None
    min_overlap = float("inf")
    for (cx, cy) in candidates:
        if cx + bw > img_w - 2 or cy + bh > img_h - 2 or cy < 2 or cx < 2:
            continue
        cand_rect = (cx, cy, cx + bw, cy + bh)
        total_overlap = 0
        for occ in occupied:
            total_overlap += _rect_overlap_area(cand_rect, occ)
        if total_overlap == 0:
            return cx, cy
        if total_overlap < min_overlap:
            min_overlap = total_overlap
            best_pos = (cx, cy)
    return best_pos if best_pos else (max(2, min(img_w - bw - 2, xmin)), max(2, ymin - bh - 2))

def generate_visual_overlay(
    np_image: np.ndarray,
    risk_assessment: Dict[str, Any],
    file_sha256: str
) -> str:
    # NOTE: `file_sha256` is only used to name the output file; callers pass a per-scan unique id
    # so two scans of the same picture never share (and never purge) each other's overlay.
    """
    Renders visual bounding box highlights onto an image copy and saves it to ANNOTATED_DIR.
    Features:
    - Thin, non-intrusive bounding boxes with slight outward padding (preserves original text legibility).
    - Subtle 8% translucent highlight wash so text remains 100% visible.
    - Compact, collision-aware pill badges displaying both the threat indicator and the reason.
    - Correct BGR color mapping matching severity tiers.
    """
    # Convert incoming PIL RGB array to OpenCV BGR
    if len(np_image.shape) == 2:
        annotated = cv2.cvtColor(np_image, cv2.COLOR_GRAY2BGR)
    elif np_image.shape[2] == 4:
        annotated = cv2.cvtColor(np_image, cv2.COLOR_RGBA2BGR)
    else:
        annotated = cv2.cvtColor(np_image, cv2.COLOR_RGB2BGR)
        
    height, width = annotated.shape[:2]
    indicators = risk_assessment.get("indicators", [])
    
    # 1. Collect boxes and add outward padding to prevent clipping glyphs
    box_coords = []
    occupied_rects: List[Tuple[int, int, int, int]] = []
    pad_x = max(3, int(width * 0.004))
    pad_y = max(3, int(height * 0.004))
    
    # Numbers match the finding cards ([1] is the first finding, boxed or not). Findings about the
    # same spot, such as several problems with one link, share a single frame: "[1,2,4]".
    grouped: Dict[Tuple[float, ...], List[Tuple[int, Dict[str, Any]]]] = {}
    for number, ind in enumerate(indicators, start=1):
        box = ind.get("box")
        if box and isinstance(box, dict):
            key = tuple(round(float(box.get(k, 0.0)), 3) for k in ("xmin", "ymin", "xmax", "ymax"))
            grouped.setdefault(key, []).append((number, ind))

    for members in grouped.values():
        ind = max((m[1] for m in members), key=lambda i: i.get("weight", 0))
        numbers = ",".join(str(m[0]) for m in members)
        box = ind.get("box")
        if box:
            xmin = max(0, int(box.get("xmin", 0.0) * width) - pad_x)
            ymin = max(0, int(box.get("ymin", 0.0) * height) - pad_y)
            xmax = min(width, int(box.get("xmax", 1.0) * width) + pad_x)
            ymax = min(height, int(box.get("ymax", 1.0) * height) + pad_y)
            
            # Indicator color based on weight
            w = ind.get("weight", ind.get("weight_applied", 15))
            if w >= 25:
                color = TIER_COLORS_BGR["CRITICAL"]
            elif w >= 15:
                color = TIER_COLORS_BGR["HIGH"]
            elif w > 0:
                color = TIER_COLORS_BGR["MEDIUM"]
            else:
                color = TIER_COLORS_BGR["LOW"]
                
            box_coords.append((xmin, ymin, xmax, ymax, color, ind, numbers))
            # Track bounding boxes so badges avoid occluding them
            occupied_rects.append((xmin, ymin, xmax, ymax))
            
    # 2. Subtle translucent highlight fill (8% opacity so underlying text remains completely legible)
    if box_coords:
        overlay_fill = annotated.copy()
        for (xmin, ymin, xmax, ymax, color, ind, idx) in box_coords:
            cv2.rectangle(overlay_fill, (xmin, ymin), (xmax, ymax), color, -1)
        cv2.addWeighted(overlay_fill, 0.08, annotated, 0.92, 0, annotated)
        
    # 3. Draw thin, crisp anti-aliased border (1 to 2 px max)
    border_thickness = max(1, min(2, int(round(width / 900.0))))
    for (xmin, ymin, xmax, ymax, color, ind, idx) in box_coords:
        cv2.rectangle(annotated, (xmin, ymin), (xmax, ymax), color, border_thickness, cv2.LINE_AA)
        
    # 4. Prepare compact pill badges with Title and Reason
    font = cv2.FONT_HERSHEY_SIMPLEX
    scale = 0.36
    font_thickness = 1
    badge_data = []
    
    for (xmin, ymin, xmax, ymax, color, ind, idx) in box_coords:
        title_raw = ind.get("title", "Threat Indicator")
        if "Flagged Sentence: " in title_raw:
            title_clean = title_raw.replace("Flagged Sentence: ", "")
        else:
            title_clean = title_raw
        if len(title_clean) > 22:
            title_clean = title_clean[:20] + "..."
            
        reason_text = _extract_concise_reason(ind)
        if reason_text:
            badge_text = f"[{idx}] {title_clean} - {reason_text}"
        else:
            badge_text = f"[{idx}] {title_clean}"
            
        # OpenCV's built-in fonts only contain ASCII; drop anything else rather than drawing '?'
        badge_text = badge_text.encode("ascii", "ignore").decode("ascii").strip(" -")
        (tw, th), _ = cv2.getTextSize(badge_text, font, scale, font_thickness)
        bw = tw + 14
        bh = th + 10
        
        bx, by = _find_best_badge_position(xmin, ymin, xmax, ymax, bw, bh, width, height, occupied_rects)
        occupied_rects.append((bx, by, bx + bw, by + bh))
        badge_data.append((bx, by, bw, bh, color, badge_text, th))
        
    # 5. Render semi-transparent badge pills
    if badge_data:
        badge_layer = annotated.copy()
        for (bx, by, bw, bh, color, badge_text, th) in badge_data:
            cv2.rectangle(badge_layer, (bx, by), (bx + bw, by + bh), (15, 20, 30), -1)
            cv2.rectangle(badge_layer, (bx, by), (bx + 3, by + bh), color, -1)
        cv2.addWeighted(badge_layer, 0.85, annotated, 0.15, 0, annotated)
        
        for (bx, by, bw, bh, color, badge_text, th) in badge_data:
            cv2.putText(annotated, badge_text, (bx + 7, by + th + 4), font, scale, (255, 255, 255), font_thickness, cv2.LINE_AA)

    # Save to storage
    safe_id = "".join(c for c in str(file_sha256) if c.isalnum())[:32] or "scan"
    out_filename = f"annotated_{safe_id}.png"
    out_path = settings.ANNOTATED_DIR / out_filename
    
    # cv2.imwrite() cannot open paths with non-ASCII letters on Windows (for example a Thai folder
    # name) and only returns False, so the picture is encoded in memory and written by Python.
    encoded_ok, png = cv2.imencode(".png", annotated)
    if not encoded_ok:
        raise RuntimeError("The annotated picture could not be encoded")
    out_path.write_bytes(png.tobytes())
    return str(out_path)
