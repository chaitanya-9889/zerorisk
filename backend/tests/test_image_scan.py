"""Offline mocked tests for multimodal Screenshot & QR Code scanning (POST /reports/submit-image)."""

from __future__ import annotations

import base64
import io
import json
import socket
import uuid
from typing import Any
from urllib.parse import urlsplit

import httpx
import numpy as np
import pytest
import zxingcpp
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import delete

from app.database import SessionLocal
from app.main import app
from app.models import Report, ReviewLog, RiskFeature, User
from app.services.qr_decoder import decode_qr_payloads

# Minimal valid 1x1 transparent PNG payload (never persisted in Neon).
MINIMAL_PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


def _make_qr_png(payload: str) -> bytes:
    """Generate a real in-memory QR PNG via zxing-cpp and Pillow for offline tests."""
    barcode = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    raw_img = (
        barcode.to_image(scale=5)
        if hasattr(barcode, "to_image")
        else zxingcpp.write_barcode_to_image(barcode, scale=5)
    )
    arr = np.asarray(raw_img, dtype=np.uint8)
    if arr.ndim == 3 and arr.shape[2] == 1:
        arr = arr[:, :, 0]
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, format="PNG")
    return buf.getvalue()


def _register_and_login(client: TestClient, suffix: str) -> tuple[int, dict[str, str]]:
    email = f"img-test-{suffix}@example.com"
    password = "StrongPassword123!"
    reg = client.post("/auth/register", json={"email": email, "password": password, "role": "User"})
    assert reg.status_code == 201, reg.text
    uid = reg.json()["id"]
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return uid, {"Authorization": f"Bearer {login.json()['access_token']}"}


def _cleanup(user_ids: list[int], report_ids: list[int]) -> None:
    with SessionLocal() as db:
        if report_ids:
            db.execute(delete(ReviewLog).where(ReviewLog.report_id.in_(report_ids)))
            db.execute(delete(RiskFeature).where(RiskFeature.report_id.in_(report_ids)))
            db.execute(delete(Report).where(Report.id.in_(report_ids)))
        if user_ids:
            db.execute(delete(User).where(User.id.in_(user_ids)))
        db.commit()


def _logical_url(url: str, kwargs: dict[str, Any]) -> str:
    parsed = urlsplit(str(url))
    headers = kwargs.get("headers") or {}
    host = headers.get("Host") or headers.get("host") or parsed.netloc
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme}://{host}{path}{query}"


def test_submit_image_valid_png_with_url_intel_and_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Valid PNG upload invokes Gemini multimodal + URL intel, saves summary only, and cleans up."""
    suffix = uuid.uuid4().hex[:10]
    monkeypatch.setenv("GEMINI_API_KEY", "mock-key-for-test")

    short_url = f"https://bit.ly/qr-{suffix}"
    final_url = f"https://sbi-kyc-verify-{suffix}.xyz/login"
    expected_b64 = base64.b64encode(MINIMAL_PNG_BYTES).decode("ascii")

    monkeypatch.setattr(
        "app.services.url_intel.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    real_head = httpx.Client.head

    def fake_head(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        if "testserver" in str(url):
            return real_head(self, url, **kwargs)
        target = _logical_url(url, kwargs)
        if target == short_url:
            return httpx.Response(status_code=301, headers={"Location": final_url})
        return httpx.Response(status_code=200)

    monkeypatch.setattr(httpx.Client, "head", fake_head)

    gemini_payload = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {
                            "text": json.dumps(
                                {
                                    "risk_score": 76,
                                    "image_type": "qr_code",
                                    "extracted_text": "Scan QR now to complete urgent SBI KYC verification.",
                                    "extracted_urls": [short_url],
                                    "verdict_summary": "QR code redirects through a shortener to an unofficial KYC phishing site.",
                                    "signals": [
                                        {
                                            "feature_name": "qr_shortened_link",
                                            "feature_value": short_url,
                                            "impact_score": 0.72,
                                            "description": "QR payload points to a shortened URL.",
                                        },
                                        {
                                            "feature_name": "kyc_urgency_lure",
                                            "feature_value": "Urgent SBI KYC",
                                            "impact_score": 0.8,
                                            "description": "Screenshot pressures victim with urgent bank KYC text.",
                                        },
                                    ],
                                }
                            )
                        }
                    ]
                }
            }
        ]
    }

    real_post = httpx.Client.post

    def fake_post(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        if "generativelanguage.googleapis.com" not in str(url):
            return real_post(self, url, **kwargs)
        sent_json = kwargs.get("json") or {}
        parts = sent_json["contents"][0]["parts"]
        assert "inline_data" in parts[0]
        assert parts[0]["inline_data"]["mime_type"] == "image/png"
        sent_bytes = base64.b64decode(parts[0]["inline_data"]["data"])
        with Image.open(io.BytesIO(sent_bytes)) as clean_img:
            assert clean_img.size == (1, 1)
            assert "exif" not in clean_img.info
        assert "text" in parts[1]
        assert "WhatsApp" in parts[1]["text"]
        assert sent_json["generationConfig"]["responseMimeType"] == "application/json"
        return httpx.Response(status_code=200, json=gemini_payload)

    monkeypatch.setattr(httpx.Client, "post", fake_post)

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(client, suffix)
            user_ids.append(uid)

            res = client.post(
                "/reports/submit-image",
                files={"file": ("qr-scam.png", MINIMAL_PNG_BYTES, "image/png")},
                data={"context_note": "Received via WhatsApp"},
                headers=headers,
            )
            assert res.status_code == 201, res.text
            body = res.json()
            report_ids.append(body["id"])

            assert body["channel"] == "image"
            assert body["status"] == "Auto-scored"
            assert body["risk_score"] >= 82
            assert body["content"].startswith("[Image/QR Scan - qr_code]")
            assert len(body["content"]) <= 1000
            assert expected_b64 not in body["content"]

            assert body["url_intel"] is not None
            assert body["url_intel"]["is_shortener"] is True
            assert body["url_intel"]["redirect_count"] == 1
            assert body["url_intel"]["final_url"] == final_url
            assert "sbi" in body["url_intel"]["lookalike_brands"]

            get_res = client.get(f"/reports/{body['id']}", headers=headers)
            assert get_res.status_code == 200, get_res.text
            detail = get_res.json()
            assert detail["channel"] == "image"
            assert detail["url_intel"] is not None
            assert detail["url_intel"]["final_url"] == final_url
            assert "sbi" in detail["url_intel"]["lookalike_brands"]
    finally:
        _cleanup(user_ids, report_ids)


def test_submit_image_validation_rejects_bad_mime_and_oversized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject unauthenticated, unsupported MIME types (400), and >5 MB uploads (413)."""
    suffix = uuid.uuid4().hex[:10]
    user_ids: list[int] = []
    try:
        with TestClient(app) as client:
            unauth = client.post(
                "/reports/submit-image",
                files={"file": ("test.png", MINIMAL_PNG_BYTES, "image/png")},
            )
            assert unauth.status_code == 401

            uid, headers = _register_and_login(client, suffix)
            user_ids.append(uid)

            bad_mime = client.post(
                "/reports/submit-image",
                files={"file": ("notes.txt", b"hello world", "text/plain")},
                headers=headers,
            )
            assert bad_mime.status_code == 400

            empty_file = client.post(
                "/reports/submit-image",
                files={"file": ("empty.png", b"", "image/png")},
                headers=headers,
            )
            assert empty_file.status_code == 400

            oversized_bytes = b"\x00" * ((5 * 1024 * 1024) + 1)
            too_big = client.post(
                "/reports/submit-image",
                files={"file": ("huge.png", oversized_bytes, "image/png")},
                headers=headers,
            )
            assert too_big.status_code == 413
    finally:
        _cleanup(user_ids, [])


def test_submit_image_returns_503_on_gemini_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    """Gemini timeout, HTTP 429, and invalid JSON return clean 503 Service Unavailable."""
    suffix = uuid.uuid4().hex[:10]
    monkeypatch.setenv("GEMINI_API_KEY", "mock-key-for-test")
    real_post = httpx.Client.post
    user_ids: list[int] = []

    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(client, suffix)
            user_ids.append(uid)

            def timeout_post(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
                if "generativelanguage.googleapis.com" not in str(url):
                    return real_post(self, url, **kwargs)
                raise httpx.ReadTimeout("Gemini timeout")

            monkeypatch.setattr(httpx.Client, "post", timeout_post)
            res_timeout = client.post(
                "/reports/submit-image",
                files={"file": ("shot.png", MINIMAL_PNG_BYTES, "image/png")},
                headers=headers,
            )
            assert res_timeout.status_code == 503

            def rate_limit_post(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
                if "generativelanguage.googleapis.com" not in str(url):
                    return real_post(self, url, **kwargs)
                return httpx.Response(status_code=429, json={"error": "rate limit"})

            monkeypatch.setattr(httpx.Client, "post", rate_limit_post)
            res_429 = client.post(
                "/reports/submit-image",
                files={"file": ("shot.png", MINIMAL_PNG_BYTES, "image/png")},
                headers=headers,
            )
            assert res_429.status_code == 503

            def invalid_json_post(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
                if "generativelanguage.googleapis.com" not in str(url):
                    return real_post(self, url, **kwargs)
                return httpx.Response(
                    status_code=200,
                    json={"candidates": [{"content": {"parts": [{"text": "{bad json"}]}}]},
                )

            monkeypatch.setattr(httpx.Client, "post", invalid_json_post)
            res_bad_json = client.post(
                "/reports/submit-image",
                files={"file": ("shot.png", MINIMAL_PNG_BYTES, "image/png")},
                headers=headers,
            )
            assert res_bad_json.status_code == 503
    finally:
        _cleanup(user_ids, [])


def test_decode_qr_payloads_upi_url_and_invalid_inputs() -> None:
    """Local zxing-cpp decoder extracts UPI fields, handles low-contrast PNGs, and never throws."""
    upi_uri = "upi://pay?pa=merchant@okaxis&pn=Local%20Shop&cu=INR"
    qr_png = _make_qr_png(upi_uri)
    decoded = decode_qr_payloads(qr_png)
    assert len(decoded) == 1
    assert decoded[0]["type"] == "upi"
    assert decoded[0]["text"] == upi_uri
    assert decoded[0]["vpa"] == "merchant@okaxis"
    assert decoded[0]["payee_name"] == "Local Shop"

    # Low-contrast grayscale QR still decodes via autocontrast/contrast retry path.
    with Image.open(io.BytesIO(qr_png)) as pil_qr:
        low_contrast = pil_qr.convert("L").point(lambda px: 120 if px < 128 else 155)
        low_buf = io.BytesIO()
        low_contrast.save(low_buf, format="PNG")
    low_decoded = decode_qr_payloads(low_buf.getvalue())
    assert len(low_decoded) == 1
    assert low_decoded[0]["vpa"] == "merchant@okaxis"

    assert decode_qr_payloads(b"not-a-valid-image") == []
    assert decode_qr_payloads(b"") == []
    assert decode_qr_payloads(MINIMAL_PNG_BYTES) == []


def test_submit_image_benign_upi_qr_low_risk_and_refund_trap_high_risk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Decoded UPI QR stays Low Risk alone and turns High Risk with receive-money refund framing."""
    suffix = uuid.uuid4().hex[:10]
    monkeypatch.setenv("GEMINI_API_KEY", "mock-key-for-test")

    upi_uri = "upi://pay?pa=merchant@okaxis&pn=Local%20Shop&cu=INR"
    refund_note = "Scan this QR to receive your Rs 5000 refund"
    qr_png = _make_qr_png(upi_uri)
    real_post = httpx.Client.post

    def fake_post(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        if "generativelanguage.googleapis.com" not in str(url):
            return real_post(self, url, **kwargs)

        sent_json = kwargs.get("json") or {}
        prompt_text = sent_json["contents"][0]["parts"][1]["text"]
        assert "merchant@okaxis" in prompt_text
        assert "Local Shop" in prompt_text

        is_refund_trap = refund_note.lower() in prompt_text.lower()
        if is_refund_trap:
            payload = {
                "risk_score": 91,
                "image_type": "qr_code",
                "extracted_text": "",
                "extracted_urls": [upi_uri],
                "verdict_summary": "Receive-money QR scam asking victim to scan a UPI payment link for a refund.",
                "signals": [
                    {
                        "feature_name": "upi_receive_money_trap",
                        "feature_value": "upi://pay + refund lure",
                        "impact_score": 0.95,
                        "description": "User context claims scanning receives a Rs 5000 refund, but UPI QRs only pay out.",
                    },
                    {
                        "feature_name": "deceptive_payment_framing",
                        "feature_value": "merchant@okaxis",
                        "impact_score": 0.85,
                        "description": "Payment QR paired with false refund framing.",
                    },
                ],
            }
        else:
            payload = {
                "risk_score": 8,
                "image_type": "qr_code",
                "extracted_text": "",
                "extracted_urls": [upi_uri],
                "verdict_summary": "Standard UPI payment QR; confirm recipient identity in your UPI app before paying.",
                "signals": [
                    {
                        "feature_name": "standard_upi_payment_qr",
                        "feature_value": "merchant@okaxis",
                        "impact_score": -0.7,
                        "description": "Valid merchant UPI payment QR without deceptive urgency or phishing links.",
                    },
                    {
                        "feature_name": "no_coercive_framing",
                        "feature_value": "Clean QR",
                        "impact_score": -0.6,
                        "description": "No refund/cashback lure or impersonation indicators found.",
                    },
                ],
            }
        return httpx.Response(
            status_code=200,
            json={"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]},
        )

    monkeypatch.setattr(httpx.Client, "post", fake_post)

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(client, suffix)
            user_ids.append(uid)

            benign_res = client.post(
                "/reports/submit-image",
                files={"file": ("gpay-qr.png", qr_png, "image/png")},
                headers=headers,
            )
            assert benign_res.status_code == 201, benign_res.text
            benign_body = benign_res.json()
            report_ids.append(benign_body["id"])
            assert benign_body["channel"] == "image"
            assert benign_body["risk_score"] <= 25
            assert benign_body["url_intel"] is None
            assert "[UPI_ID]" in benign_body["content"]
            assert "merchant@okaxis" not in benign_body["content"]
            assert "Local Shop" in benign_body["content"]
            assert any(f["feature_name"] == "pii_upi_hash" for f in benign_body["risk_features"])

            trap_res = client.post(
                "/reports/submit-image",
                files={"file": ("refund-qr.png", qr_png, "image/png")},
                data={"context_note": refund_note},
                headers=headers,
            )
            assert trap_res.status_code == 201, trap_res.text
            trap_body = trap_res.json()
            report_ids.append(trap_body["id"])
            assert trap_body["risk_score"] >= 70
    finally:
        _cleanup(user_ids, report_ids)


def test_submit_image_qr_lookalike_url_triggers_url_intel_without_gemini_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Decoded http(s) QR URL triggers url_intel and ML even if Gemini returns empty extracted_urls."""
    suffix = uuid.uuid4().hex[:10]
    monkeypatch.setenv("GEMINI_API_KEY", "mock-key-for-test")

    lookalike_url = "https://paypa1-secure-update.xyz/login"
    qr_png = _make_qr_png(lookalike_url)

    monkeypatch.setattr(
        "app.services.url_intel.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    real_head = httpx.Client.head
    monkeypatch.setattr(
        httpx.Client,
        "head",
        lambda self, url, **kwargs: (
            real_head(self, url, **kwargs)
            if "testserver" in str(url)
            else httpx.Response(status_code=200)
        ),
    )

    real_post = httpx.Client.post

    def fake_post(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        if "generativelanguage.googleapis.com" not in str(url):
            return real_post(self, url, **kwargs)
        sent_json = kwargs.get("json") or {}
        prompt_text = sent_json["contents"][0]["parts"][1]["text"]
        assert lookalike_url in prompt_text

        payload = {
            "risk_score": 40,
            "image_type": "qr_code",
            "extracted_text": "QR code image",
            "extracted_urls": [],
            "verdict_summary": "QR code contains an external login URL.",
            "signals": [
                {
                    "feature_name": "qr_external_url",
                    "feature_value": lookalike_url,
                    "impact_score": 0.5,
                    "description": "QR code resolves to an external login page.",
                },
                {
                    "feature_name": "no_surrounding_text",
                    "feature_value": "Cropped QR",
                    "impact_score": 0.1,
                    "description": "No surrounding visual context provided.",
                },
            ],
        }
        return httpx.Response(
            status_code=200,
            json={"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]},
        )

    monkeypatch.setattr(httpx.Client, "post", fake_post)

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(client, suffix)
            user_ids.append(uid)

            res = client.post(
                "/reports/submit-image",
                files={"file": ("lookalike-qr.png", qr_png, "image/png")},
                headers=headers,
            )
            assert res.status_code == 201, res.text
            body = res.json()
            report_ids.append(body["id"])

            assert body["risk_score"] >= 82
            assert lookalike_url in body["content"]
            assert body["url_intel"] is not None
            assert "paypal" in body["url_intel"]["lookalike_brands"]
    finally:
        _cleanup(user_ids, report_ids)
