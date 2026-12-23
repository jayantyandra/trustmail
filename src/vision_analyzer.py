"""Safe Computer Vision, QR Code & OCR analyzer for image attachments.

Capabilities:
- Detects and decodes QR codes using OpenCV (`cv2.QRCodeDetector`) WITHOUT opening destinations.
- Extracts text via OCR (`pytesseract` + system Tesseract) when installed; clearly reports
  `unavailable` status when Tesseract binary is missing.
- Optional visual impersonation check against local reference logos placed in
  `data/reference_logos/` using normalized histogram correlation (no external API calls).
"""

from __future__ import annotations

import re
from pathlib import Path

from src.email_parser import extract_urls
from src.models import AttachmentData, EmailData, Finding, ModuleResult

DEFAULT_REFERENCE_LOGOS_DIR = Path("data/reference_logos")
_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".webp", ".tiff"}

_OCR_SUSPICIOUS_PATTERNS = [
    (re.compile(r"\b(verify\s+your\s+account|password|otp|one[- ]time\s+code|sign\s+in)\b", re.IGNORECASE), "Credential-harvest wording in image", "high", 24.0),
    (re.compile(r"\b(urgent|suspended|locked|expires?\s+today|scan\s+(?:the\s+)?qr)\b", re.IGNORECASE), "Urgency / QR lure wording in image", "medium", 16.0),
]


def _is_image(att: AttachmentData) -> bool:
    if att.content_type.startswith("image/"):
        return True
    lower = (att.filename or "").lower()
    return any(lower.endswith(ext) for ext in _IMAGE_EXTENSIONS)


def _decode_qr_codes(image_bytes: bytes) -> tuple[list[str], str | None]:
    try:
        import cv2
        import numpy as np
    except ImportError:
        return [], "OpenCV/NumPy not installed; QR decoding unavailable."

    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return [], "Could not decode image bytes."

    detector = cv2.QRCodeDetector()
    decoded: list[str] = []

    try:
        retval, decoded_info, _, _ = detector.detectAndDecodeMulti(img)
        if retval and decoded_info is not None:
            for item in decoded_info:
                if item and item.strip():
                    decoded.append(item.strip())
    except Exception:
        pass

    if not decoded:
        try:
            text, _, _ = detector.detectAndDecode(img)
            if text and text.strip():
                decoded.append(text.strip())
        except Exception:
            pass

    return list(dict.fromkeys(decoded)), None


def _run_ocr(image_bytes: bytes) -> tuple[str, str | None]:
    try:
        from io import BytesIO
        import pytesseract
        from PIL import Image
    except ImportError:
        return "", "pytesseract/Pillow not installed; OCR unavailable."

    try:
        with Image.open(BytesIO(image_bytes)) as img:
            text = pytesseract.image_to_string(img)
            return (text or "").strip(), None
    except Exception as exc:
        # Most commonly Tesseract binary is not installed on PATH
        return "", f"OCR unavailable ({exc.__class__.__name__}: ensure Tesseract OCR binary is installed)."


def _check_reference_logos(
    image_bytes: bytes,
    reference_dir: Path = DEFAULT_REFERENCE_LOGOS_DIR,
) -> tuple[list[tuple[str, float]], bool]:
    """Compare uploaded image against local reference logos if any exist.

    Returns (matches, reference_available).
    """
    if not reference_dir.exists():
        return [], False
    ref_files = [
        p for p in reference_dir.iterdir()
        if p.is_file() and p.suffix.lower() in _IMAGE_EXTENSIONS
    ]
    if not ref_files:
        return [], False

    try:
        import cv2
        import numpy as np
    except ImportError:
        return [], True

    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    query = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if query is None:
        return [], True

    q_resized = cv2.resize(query, (160, 160))
    q_hsv = cv2.cvtColor(q_resized, cv2.COLOR_BGR2HSV)
    q_hist = cv2.calcHist([q_hsv], [0, 1], None, [30, 32], [0, 180, 0, 256])
    cv2.normalize(q_hist, q_hist, 0, 1, cv2.NORM_MINMAX)

    matches: list[tuple[str, float]] = []
    for ref_path in ref_files:
        ref = cv2.imread(str(ref_path))
        if ref is None:
            continue
        r_resized = cv2.resize(ref, (160, 160))
        r_hsv = cv2.cvtColor(r_resized, cv2.COLOR_BGR2HSV)
        r_hist = cv2.calcHist([r_hsv], [0, 1], None, [30, 32], [0, 180, 0, 256])
        cv2.normalize(r_hist, r_hist, 0, 1, cv2.NORM_MINMAX)
        sim = float(cv2.compareHist(q_hist, r_hist, cv2.HISTCMP_CORREL))
        if sim >= 0.85:
            matches.append((ref_path.stem, round(sim, 3)))

    matches.sort(key=lambda x: x[1], reverse=True)
    return matches, True


def analyze_images(
    email_data: EmailData,
    extra_images: list[AttachmentData] | None = None,
    reference_dir: Path = DEFAULT_REFERENCE_LOGOS_DIR,
) -> ModuleResult:
    """Analyze image attachments for QR codes, OCR text, and optional logo similarity."""
    images = [a for a in list(email_data.attachments) + list(extra_images or []) if _is_image(a)]

    if not images:
        return ModuleResult(
            module_name="vision_analyzer",
            display_name="Vision, OCR & QR Analysis",
            status="unavailable",
            method="static_analysis",
            risk_score=None,
            confidence=None,
            label="No Image Attachments",
            summary="No image attachments were provided for QR decoding, OCR, or visual comparison.",
            metadata={"image_count": 0, "qr_payloads": [], "ocr_texts": {}, "extracted_urls": []},
        )

    findings: list[Finding] = []
    all_qr: list[str] = []
    ocr_texts: dict[str, str] = {}
    extracted_urls: list[str] = []
    notes: list[str] = []
    score = 0.0
    logo_refs_available = False

    for img_att in images:
        # 1. QR Code detection & safe decoding
        qr_payloads, qr_err = _decode_qr_codes(img_att.payload)
        if qr_err:
            notes.append(f"QR ({img_att.filename}): {qr_err}")
        for payload in qr_payloads:
            all_qr.append(payload)
            urls = extract_urls(payload)
            extracted_urls.extend(urls)
            score += 22.0  # Embedded QR codes in emails ("quishing") warrant elevated scrutiny
            findings.append(
                Finding(
                    category="qr_code",
                    severity="medium",
                    title=f"QR code decoded in {img_att.filename} (not visited)",
                    detail="Emails containing QR codes ('quishing') often bypass text-based filters. Destination was NOT opened.",
                    evidence=payload[:140],
                    score_impact=22.0,
                    source_module="vision_analyzer",
                )
            )

        # 2. OCR text extraction
        ocr_text, ocr_err = _run_ocr(img_att.payload)
        if ocr_err:
            notes.append(f"OCR ({img_att.filename}): {ocr_err}")
        elif ocr_text:
            ocr_texts[img_att.filename] = ocr_text[:3000]
            extracted_urls.extend(extract_urls(ocr_text))
            for pattern, title, sev, pts in _OCR_SUSPICIOUS_PATTERNS:
                m = pattern.search(ocr_text)
                if m:
                    score += pts
                    findings.append(
                        Finding(
                            category="ocr",
                            severity=sev,  # type: ignore[arg-type]
                            title=f"{title} ({img_att.filename})",
                            detail="Suspicious wording was extracted from image pixels using local OCR.",
                            evidence=f'"{m.group(0)}"',
                            score_impact=pts,
                            source_module="vision_analyzer",
                        )
                    )

        # 3. Optional local reference-logo comparison
        logo_matches, refs_ok = _check_reference_logos(img_att.payload, reference_dir=reference_dir)
        logo_refs_available = logo_refs_available or refs_ok
        if logo_matches:
            top_name, top_sim = logo_matches[0]
            findings.append(
                Finding(
                    category="visual_impersonation",
                    severity="info",
                    title=f"Visual similarity to reference logo '{top_name}' ({top_sim:.2f})",
                    detail=(
                        "Histogram similarity matched a local reference logo. Compare with the sender's "
                        "actual domain to check for visual impersonation."
                    ),
                    evidence=f"{img_att.filename} ~ {top_name} ({top_sim:.2f})",
                    score_impact=0.0,
                    source_module="vision_analyzer",
                )
            )

    if not logo_refs_available:
        notes.append("No reference logos found in `data/reference_logos/`; visual impersonation comparison skipped.")

    final_score = min(100.0, score)
    if final_score >= 50:
        label = "Suspicious Image / QR Indicators"
    elif final_score >= 20:
        label = "QR / Image Cues Detected"
    else:
        label = "No Major Visual Threats Found"

    summary = f"Inspected {len(images)} image(s): decoded {len(all_qr)} QR code(s), extracted OCR text from {len(ocr_texts)} image(s)."
    if notes:
        summary += " Note: " + " | ".join(notes[:2])

    return ModuleResult(
        module_name="vision_analyzer",
        display_name="Vision, OCR & QR Analysis",
        status="ok",
        method="static_analysis",
        risk_score=round(final_score, 1),
        confidence=0.65,
        label=label,
        summary=summary,
        findings=findings,
        highlights=list(dict.fromkeys(all_qr))[:5],
        metadata={
            "image_count": len(images),
            "qr_payloads": list(dict.fromkeys(all_qr)),
            "ocr_texts": ocr_texts,
            "extracted_urls": list(dict.fromkeys(extracted_urls)),
            "logo_refs_available": logo_refs_available,
            "notes": notes,
        },
    )
