"""Deterministic local QR and barcode decoder using Pillow and zxing-cpp."""

from __future__ import annotations

import io
from typing import Any
from urllib.parse import parse_qs, urlsplit

import zxingcpp
from PIL import Image, ImageEnhance, ImageOps


def _normalize_to_rgb(img: Image.Image) -> Image.Image:
    """Composite transparent images onto a white background and convert to RGB."""
    if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
        rgba = img.convert("RGBA")
        background = Image.new("RGB", rgba.size, (255, 255, 255))
        background.paste(rgba, mask=rgba.split()[3])
        return background
    if img.mode != "RGB":
        return img.convert("RGB")
    return img


def _parse_qr_payload(raw_text: str, fmt_name: str) -> dict[str, Any]:
    """Classify and parse a decoded QR/barcode payload into UPI, URL, or text metadata."""
    lowered = raw_text.lower()
    if lowered.startswith("upi://"):
        parsed = urlsplit(raw_text)
        params = parse_qs(parsed.query, keep_blank_values=False)

        def _param(key: str) -> str | None:
            values = params.get(key)
            if not values:
                return None
            cleaned = values[0].strip()
            return cleaned or None

        return {
            "text": raw_text,
            "format": fmt_name,
            "type": "upi",
            "vpa": _param("pa"),
            "payee_name": _param("pn"),
            "amount": _param("am"),
            "note": _param("tn"),
            "merchant_code": _param("mc"),
            "mode": _param("mode"),
        }

    if lowered.startswith(("http://", "https://")):
        return {
            "text": raw_text,
            "format": fmt_name,
            "type": "url",
        }

    return {
        "text": raw_text,
        "format": fmt_name,
        "type": "text",
    }


def decode_qr_payloads(image_bytes: bytes) -> list[dict[str, Any]]:
    """Decode QR/barcode payloads locally from raw image bytes without raising on failures."""
    if not image_bytes:
        return []

    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            barcodes = zxingcpp.read_barcodes(img)

            if not barcodes:
                rgb_img = _normalize_to_rgb(img)
                if rgb_img is not img:
                    barcodes = zxingcpp.read_barcodes(rgb_img)

                if not barcodes:
                    # Retry once with grayscale autocontrast + contrast boost for logo-overlay QRs.
                    gray_img = ImageOps.autocontrast(rgb_img.convert("L"))
                    enhanced_img = ImageEnhance.Contrast(gray_img).enhance(2.0)
                    barcodes = zxingcpp.read_barcodes(enhanced_img)

            results: list[dict[str, Any]] = []
            seen_texts: set[str] = set()
            for barcode in barcodes or []:
                raw_text = str(getattr(barcode, "text", "") or "").strip()
                if not raw_text or raw_text in seen_texts:
                    continue
                seen_texts.add(raw_text)
                raw_fmt = getattr(barcode, "format", None)
                fmt_name = getattr(raw_fmt, "name", None) or str(raw_fmt or "QRCode").split(".")[-1]
                results.append(_parse_qr_payload(raw_text, fmt_name))
            return results
    except Exception:
        return []
