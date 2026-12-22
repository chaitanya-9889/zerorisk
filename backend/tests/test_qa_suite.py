"""Comprehensive Black-Box (EP, BVA, Decision Table), White-Box, and NFR Latency QA suite."""

from __future__ import annotations

import base64
import io
import json
import socket
import time
import uuid
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import delete, func, select

from app.database import SessionLocal
from app.main import app
from app.models import Report, ReportChannel, ReportStatus, ReviewLog, RiskFeature, User, UserRole, WhoisData
from app.routers.reports import _compute_risk_level
from app.schemas.whois import WhoisResponse
from app.services.clustering import attach_wave_clusters
from app.services.url_intel import UrlIntelResult, analyze_url_intel, inspect_domain_spoofing
from app.services.whois_service import FALLBACK_STATUS, lookup_whois, normalize_domain

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MINIMAL_PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


@dataclass
class _MockClusterFeature:
    feature_name: str
    feature_value: str
    impact_score: float = 0.5
    description: str = ""


@dataclass
class _MockClusterReport:
    id: int
    channel: ReportChannel
    content: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    risk_features: list[_MockClusterFeature] = field(default_factory=list)


def _register_and_login(
    client: TestClient,
    email: str,
    password: str,
    role: str = "User",
) -> tuple[int, dict[str, str]]:
    reg = client.post("/auth/register", json={"email": email, "password": password})
    assert reg.status_code == 201, reg.text
    uid = reg.json()["id"]
    if role != "User":
        with SessionLocal() as db:
            user = db.get(User, uid)
            assert user is not None
            user.role = UserRole(role)
            db.commit()
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return uid, {"Authorization": f"Bearer {login.json()['access_token']}"}


def _make_sample_image_bytes(fmt: str) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (4, 4), (34, 211, 238)).save(buf, format=fmt)
    return buf.getvalue()


def _cleanup(
    user_ids: list[int],
    report_ids: list[int],
    domains: list[str] | None = None,
) -> None:
    with SessionLocal() as db:
        if report_ids:
            db.execute(delete(ReviewLog).where(ReviewLog.report_id.in_(report_ids)))
            db.execute(delete(RiskFeature).where(RiskFeature.report_id.in_(report_ids)))
            db.execute(delete(Report).where(Report.id.in_(report_ids)))
        if domains:
            db.execute(delete(WhoisData).where(WhoisData.domain.in_(domains)))
        if user_ids:
            db.execute(delete(User).where(User.id.in_(user_ids)))
        db.commit()


def _mock_offline_external_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stub URL intel, WHOIS lookups, DNS, HEAD hops, and Gemini REST calls without DB/network I/O."""
    def _mock_analyze_url_intel(raw_url: str) -> UrlIntelResult:
        cleaned = (raw_url or "").strip()
        if cleaned.startswith("//"):
            normalized = f"https:{cleaned}"
        elif "://" in cleaned:
            normalized = cleaned
        else:
            normalized = f"https://{cleaned}"
        spoof = inspect_domain_spoofing(normalized)
        return UrlIntelResult(
            original_url=normalized,
            final_url=normalized,
            redirect_count=0,
            hop_chain=[],
            is_shortener=False,
            trace_status="ok",
            has_punycode=spoof.has_punycode,
            decoded_domain=spoof.decoded_domain,
            has_mixed_script=spoof.has_mixed_script,
            lookalike_brands=list(spoof.lookalike_brands),
            lookalike_targets=list(spoof.lookalike_targets),
            spoofing_signals=[],
        )

    def _mock_lookup_whois(_db: Any, url_or_domain: str) -> WhoisResponse:
        domain = normalize_domain(url_or_domain)
        now = datetime.now(timezone.utc)
        return WhoisResponse(
            domain=domain,
            registrar="QA Mock Registrar",
            creation_date=now - timedelta(days=10),
            domain_age_days=10,
            status="OK",
            fetched_at=now,
            cached=False,
        )

    def _mock_get_cached_whois(_db: Any, url_or_domain: str) -> WhoisResponse | None:
        try:
            domain = normalize_domain(url_or_domain)
        except ValueError:
            return None
        now = datetime.now(timezone.utc)
        return WhoisResponse(
            domain=domain,
            registrar="QA Mock Registrar",
            creation_date=now - timedelta(days=10),
            domain_age_days=10,
            status="OK",
            fetched_at=now,
            cached=True,
        )

    monkeypatch.setattr("app.routers.reports.analyze_url_intel", _mock_analyze_url_intel)
    monkeypatch.setattr("app.routers.reports.lookup_whois", _mock_lookup_whois)
    monkeypatch.setattr("app.services.lifecycle.get_cached_whois", _mock_get_cached_whois)
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)
    monkeypatch.setattr(
        "app.routers.reports.check_threat_feeds",
        lambda _url: {"matched": False, "sources": [], "match_type": None},
    )
    monkeypatch.setattr("app.routers.reports.lookup_ct_certificate_age", lambda _domain: None)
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
    monkeypatch.setattr(
        "app.services.whois_service.whois.whois",
        lambda domain: {
            "domain_name": domain,
            "registrar": "QA Mock Registrar",
            "creation_date": datetime.now(timezone.utc) - timedelta(days=10),
        },
    )


# ---------------------------------------------------------------------------
# A. Black-Box Testing: Equivalence Partitioning & Boundary Value Analysis
# ---------------------------------------------------------------------------


def test_blackbox_ep_bva_text_url_and_risk_bands(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify EP & BVA for /reports/submit, /reports/quick-scan, and _compute_risk_level."""
    _mock_offline_external_calls(monkeypatch)
    suffix = uuid.uuid4().hex[:10]
    password = "StrongPassword123!"
    short_domain = f"qa-{suffix}.io"

    # Risk score band BVA against live _compute_risk_level (0-29 Low, 30-69 Medium, 70-100 High).
    assert _compute_risk_level(0.0) == "Low"
    assert _compute_risk_level(29.0) == "Low"
    assert _compute_risk_level(29.9) == "Low"
    assert _compute_risk_level(30.0) == "Medium"
    assert _compute_risk_level(69.0) == "Medium"
    assert _compute_risk_level(69.9) == "Medium"
    assert _compute_risk_level(70.0) == "High"
    assert _compute_risk_level(100.0) == "High"

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(client, f"qa-bva-{suffix}@example.com", password)
            user_ids.append(uid)

            # Empty / whitespace partitions -> 422
            for bad_content in ("", "   \n\t  "):
                assert (
                    client.post(
                        "/reports/submit",
                        json={"channel": "sms", "content": bad_content},
                        headers=headers,
                    ).status_code
                    == 422
                )
                assert (
                    client.post(
                        "/reports/quick-scan",
                        json={"channel": "sms", "content": bad_content},
                        headers=headers,
                    ).status_code
                    == 422
                )

            # Invalid channel partitions -> 422
            for bad_channel in ("ftp", "whatsapp", "image"):
                assert (
                    client.post(
                        "/reports/submit",
                        json={"channel": bad_channel, "content": "https://example.com"},
                        headers=headers,
                    ).status_code
                    == 422
                )

            # Minimal valid & nominal valid partitions -> 201 / 200
            r_url = client.post(
                "/reports/submit",
                json={"channel": "url", "content": short_domain},
                headers=headers,
            )
            assert r_url.status_code == 201, r_url.text
            report_ids.append(r_url.json()["id"])

            r_email = client.post(
                "/reports/submit",
                json={"channel": "email", "content": "Verify your payroll login"},
                headers=headers,
            )
            assert r_email.status_code == 201, r_email.text
            report_ids.append(r_email.json()["id"])

            qs_sms = client.post(
                "/reports/quick-scan",
                json={"channel": "sms", "content": "hi"},
                headers=headers,
            )
            assert qs_sms.status_code == 200, qs_sms.text

            # Upper length boundary: max_length=20000 valid vs 20001 invalid
            at_max_content = "x" * 20000
            over_max_content = "x" * 20001

            r_max = client.post(
                "/reports/submit",
                json={"channel": "sms", "content": at_max_content},
                headers=headers,
            )
            assert r_max.status_code == 201, r_max.text
            report_ids.append(r_max.json()["id"])

            assert (
                client.post(
                    "/reports/quick-scan",
                    json={"channel": "sms", "content": at_max_content},
                    headers=headers,
                ).status_code
                == 200
            )
            assert (
                client.post(
                    "/reports/submit",
                    json={"channel": "sms", "content": over_max_content},
                    headers=headers,
                ).status_code
                == 422
            )
            assert (
                client.post(
                    "/reports/quick-scan",
                    json={"channel": "sms", "content": over_max_content},
                    headers=headers,
                ).status_code
                == 422
            )
    finally:
        _cleanup(user_ids, report_ids, domains=[short_domain])


def test_blackbox_ep_bva_image_upload_mime_and_size(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify allowed MIME types, unsupported MIME 400, and exact 5 MB boundary 201 vs 413."""
    suffix = uuid.uuid4().hex[:10]
    monkeypatch.setenv("GEMINI_API_KEY", "mock-key-for-qa")

    gemini_ok = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {
                            "text": json.dumps(
                                {
                                    "risk_score": 18,
                                    "image_type": "general_screenshot",
                                    "extracted_text": "Benign screenshot",
                                    "extracted_urls": [],
                                    "verdict_summary": "No scam indicators present.",
                                    "signals": [
                                        {
                                            "feature_name": "no_scam_lure",
                                            "feature_value": "Clean",
                                            "impact_score": -0.5,
                                            "description": "No phishing or payment demand detected.",
                                        },
                                        {
                                            "feature_name": "no_url_present",
                                            "feature_value": "None",
                                            "impact_score": -0.4,
                                            "description": "No external URL extracted.",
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
    monkeypatch.setattr(
        httpx.Client,
        "post",
        lambda self, url, **kwargs: (
            real_post(self, url, **kwargs)
            if "generativelanguage.googleapis.com" not in str(url)
            else httpx.Response(status_code=200, json=gemini_ok)
        ),
    )

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(
                client, f"qa-img-{suffix}@example.com", "StrongPassword123!"
            )
            user_ids.append(uid)

            # Allowed MIME types under 5 MB with matching magic bytes -> 201
            for mime, filename, payload_bytes in (
                ("image/png", "sample.png", MINIMAL_PNG_BYTES),
                ("image/jpeg", "sample.jpg", _make_sample_image_bytes("JPEG")),
                ("image/webp", "sample.webp", _make_sample_image_bytes("WEBP")),
            ):
                res = client.post(
                    "/reports/submit-image",
                    files={"file": (filename, payload_bytes, mime)},
                    headers=headers,
                )
                assert res.status_code == 201, res.text
                report_ids.append(res.json()["id"])

            # Unsupported MIME types -> 400
            for bad_mime, fname in (("text/plain", "a.txt"), ("application/pdf", "a.pdf")):
                res = client.post(
                    "/reports/submit-image",
                    files={"file": (fname, b"dummy content", bad_mime)},
                    headers=headers,
                )
                assert res.status_code == 400

            # Exact 5 MB boundary -> 201
            exact_5mb = MINIMAL_PNG_BYTES + (b"\x00" * (MAX_IMAGE_BYTES - len(MINIMAL_PNG_BYTES)))
            assert len(exact_5mb) == MAX_IMAGE_BYTES
            res_exact = client.post(
                "/reports/submit-image",
                files={"file": ("exact5mb.png", exact_5mb, "image/png")},
                headers=headers,
            )
            assert res_exact.status_code == 201, res_exact.text
            report_ids.append(res_exact.json()["id"])

            # 5 MB + 1 byte -> 413 without DB insert
            with SessionLocal() as db:
                before_count = int(db.scalar(select(func.count(Report.id))) or 0)

            over_5mb = exact_5mb + b"\x00"
            res_over = client.post(
                "/reports/submit-image",
                files={"file": ("over5mb.png", over_5mb, "image/png")},
                headers=headers,
            )
            assert res_over.status_code == 413

            with SessionLocal() as db:
                after_count = int(db.scalar(select(func.count(Report.id))) or 0)
            assert after_count == before_count
    finally:
        _cleanup(user_ids, report_ids)


# ---------------------------------------------------------------------------
# B. Black-Box Decision Table: 5-State Lifecycle & RBAC Matrix
# ---------------------------------------------------------------------------


def test_decision_table_lifecycle_transitions_and_rbac(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exhaustively verify role permissions, state transition guards, feed visibility, and analytics."""
    _mock_offline_external_calls(monkeypatch)
    suffix = uuid.uuid4().hex[:10]
    password = "StrongPassword123!"

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            # Unauthenticated -> 401
            assert client.post("/reports/submit", json={"channel": "sms", "content": "hi"}).status_code == 401
            assert client.post("/reports/quick-scan", json={"channel": "sms", "content": "hi"}).status_code == 401
            assert client.get("/analyst/queue").status_code == 401
            assert client.get("/admin/analytics").status_code == 401

            u_id, user_hdr = _register_and_login(client, f"dt-u-{suffix}@example.com", password, "User")
            a_id, analyst_hdr = _register_and_login(
                client, f"dt-a-{suffix}@example.com", password, "Analyst"
            )
            ad_id, admin_hdr = _register_and_login(
                client, f"dt-ad-{suffix}@example.com", password, "Admin"
            )
            user_ids.extend([u_id, a_id, ad_id])

            # RBAC privilege boundaries
            assert client.get("/analyst/queue", headers=user_hdr).status_code == 403
            assert client.get("/admin/analytics", headers=user_hdr).status_code == 403
            assert client.get("/admin/analytics", headers=analyst_hdr).status_code == 403
            assert client.get("/analyst/queue", headers=analyst_hdr).status_code == 200

            # Seed 2 reports in Auto-scored
            r_confirm = client.post(
                "/reports/submit",
                json={"channel": "sms", "content": f"URGENT {suffix}: Share OTP now to avoid KYC block"},
                headers=user_hdr,
            )
            r_fp = client.post(
                "/reports/submit",
                json={"channel": "sms", "content": f"Parcel update {suffix}: AWB 12345 delivered"},
                headers=user_hdr,
            )
            assert r_confirm.status_code == 201 and r_fp.status_code == 201
            rc_id, rfp_id = r_confirm.json()["id"], r_fp.json()["id"]
            report_ids.extend([rc_id, rfp_id])

            # User cannot transition -> 403
            assert (
                client.patch(
                    f"/reports/{rc_id}/status",
                    json={"new_status": "Under Review"},
                    headers=user_hdr,
                ).status_code
                == 403
            )

            # Skipping Under Review -> 400
            for skipped_target in ("Confirmed", "False Positive"):
                assert (
                    client.patch(
                        f"/reports/{rc_id}/status",
                        json={"new_status": skipped_target, "notes": "Invalid jump"},
                        headers=analyst_hdr,
                    ).status_code
                    == 400
                )

            # Valid: Auto-scored -> Under Review (Analyst) and Under Review -> Confirmed (Analyst)
            assert (
                client.patch(
                    f"/reports/{rc_id}/status",
                    json={"new_status": "Under Review", "notes": "Claimed by Analyst"},
                    headers=analyst_hdr,
                ).status_code
                == 200
            )
            conf_res = client.patch(
                f"/reports/{rc_id}/status",
                json={"new_status": "Confirmed", "notes": "Confirmed scam OTP lure"},
                headers=analyst_hdr,
            )
            assert conf_res.status_code == 200
            assert len(conf_res.json()["review_logs"]) == 2

            # Valid: Auto-scored -> Under Review -> False Positive (Admin)
            assert (
                client.patch(
                    f"/reports/{rfp_id}/status",
                    json={"new_status": "Under Review", "notes": "Claimed by Admin"},
                    headers=admin_hdr,
                ).status_code
                == 200
            )
            fp_res = client.patch(
                f"/reports/{rfp_id}/status",
                json={"new_status": "False Positive", "notes": "Confirmed benign notification"},
                headers=admin_hdr,
            )
            assert fp_res.status_code == 200
            assert len(fp_res.json()["review_logs"]) == 2

            # Terminal locks -> all 400
            for terminal_id, locked_target in (
                (rc_id, "Under Review"),
                (rc_id, "False Positive"),
                (rfp_id, "Under Review"),
                (rfp_id, "Confirmed"),
            ):
                assert (
                    client.patch(
                        f"/reports/{terminal_id}/status",
                        json={"new_status": locked_target},
                        headers=admin_hdr,
                    ).status_code
                    == 400
                )

            # Confirmed visible on unauthenticated feed; False Positive excluded
            feed_ids = {
                it["id"]
                for it in client.get("/reports/feed", params={"search": suffix}).json()["items"]
            }
            assert rc_id in feed_ids
            assert rfp_id not in feed_ids

            # Admin analytics reflects confirmed & false_positive counts and valid FP rate
            analytics = client.get("/admin/analytics", headers=admin_hdr).json()
            assert analytics["confirmed_count"] >= 1
            assert analytics["false_positive_count"] >= 1
            assert 0.0 <= analytics["false_positive_rate"] <= 1.0
    finally:
        _cleanup(user_ids, report_ids)


# ---------------------------------------------------------------------------
# C. White-Box Branch & Path Coverage Tests
# ---------------------------------------------------------------------------


def test_whitebox_url_intel_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise all control-flow paths in url_intel.py."""
    monkeypatch.setattr(
        "app.services.url_intel.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: (
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
            if host != "dead-domain.example"
            else (_ for _ in ()).throw(socket.gaierror("NXDOMAIN"))
        ),
    )

    real_head = httpx.Client.head

    def branch_head(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        if "testserver" in str(url):
            return real_head(self, url, **kwargs)
        parsed = urlsplit(str(url))
        headers = kwargs.get("headers") or {}
        host = headers.get("Host") or headers.get("host") or parsed.netloc
        target = f"{parsed.scheme}://{host}{parsed.path or '/'}"
        if target == "https://direct.example/ok":
            return httpx.Response(status_code=200)
        if target == "https://bit.ly/chain1":
            return httpx.Response(status_code=301, headers={"Location": "https://mid.example/step"})
        if target == "https://mid.example/step":
            return httpx.Response(status_code=302, headers={"Location": "https://paypa1-secure.xyz/login"})
        if target == "https://paypa1-secure.xyz/login":
            return httpx.Response(status_code=200)
        if target.startswith("https://loop"):
            idx = int(target.split("loop")[1].split(".")[0])
            return httpx.Response(status_code=302, headers={"Location": f"https://loop{idx + 1}.example/"})
        if target == "https://slow.example/":
            raise httpx.ReadTimeout("Timeout")
        return httpx.Response(status_code=200)

    monkeypatch.setattr(httpx.Client, "head", branch_head)

    direct = analyze_url_intel("https://direct.example/ok")
    assert direct.trace_status == "ok" and direct.redirect_count == 0

    chain = analyze_url_intel("https://bit.ly/chain1")
    assert chain.is_shortener is True and chain.redirect_count == 2 and "paypal" in chain.lookalike_brands

    capped = analyze_url_intel("https://loop0.example/")
    assert capped.trace_status == "max_hops_reached" and len(capped.hop_chain) == 5

    for blocked in ("http://127.0.0.1/", "http://10.0.0.1/", "http://169.254.169.254/", "http://localhost/", "file:///etc/hosts"):
        assert analyze_url_intel(blocked).trace_status == "blocked_private_ip"

    assert analyze_url_intel("https://slow.example/").trace_status == "timeout"
    assert analyze_url_intel("https://dead-domain.example/").trace_status == "unreachable"

    puny = inspect_domain_spoofing("https://xn--pple-43d.com/verify")
    assert puny.has_punycode is True and puny.has_mixed_script is True and "apple" in puny.lookalike_brands

    safe_google = inspect_domain_spoofing("https://accounts.google.com/signin")
    safe_github = inspect_domain_spoofing("https://github.com/login")
    assert safe_google.lookalike_brands == [] and safe_github.lookalike_brands == []


def test_whitebox_clustering_branches() -> None:
    """Exercise all signature tiers, short-text guard, and singleton paths in clustering.py."""
    r_dom1 = _MockClusterReport(id=1, channel=ReportChannel.URL, content="https://portal.fakebank.co.in/a")
    r_dom2 = _MockClusterReport(id=2, channel=ReportChannel.URL, content="http://www.fakebank.co.in:8443/b")
    r_upi1 = _MockClusterReport(id=3, channel=ReportChannel.SMS, content="Pay to kyc@okaxis now")
    r_upi2 = _MockClusterReport(id=4, channel=ReportChannel.IMAGE, content="[Image/QR Scan - qr_code] VPA: kyc@okaxis")
    r_mob1 = _MockClusterReport(id=5, channel=ReportChannel.SMS, content="Call +91 98765 43210 immediately")
    r_mob2 = _MockClusterReport(id=6, channel=ReportChannel.SMS, content="Dial 9876543210 for refund")
    r_txt1 = _MockClusterReport(
        id=7,
        channel=ReportChannel.SMS,
        content="Dear customer your bank KYC verification expired today share OTP urgently to prevent block",
    )
    r_txt2 = _MockClusterReport(
        id=8,
        channel=ReportChannel.SMS,
        content="Dear customer your bank KYC verification expired now share OTP immediately to prevent block",
    )
    r_short1 = _MockClusterReport(id=9, channel=ReportChannel.SMS, content="Hello ok")
    r_short2 = _MockClusterReport(id=10, channel=ReportChannel.SMS, content="Hello ok")
    r_uniq = _MockClusterReport(
        id=11,
        channel=ReportChannel.EMAIL,
        content="Annual tax receipt from accountant@gmail.com for fiscal filing",
    )

    corpus = [r_dom1, r_dom2, r_upi1, r_upi2, r_mob1, r_mob2, r_txt1, r_txt2, r_short1, r_short2, r_uniq]
    clusters = attach_wave_clusters(corpus, corpus)

    assert clusters[1].cluster_key == "domain:fakebank.co.in" and clusters[1].match_count == 2
    assert clusters[3].cluster_key == "upi:kyc@okaxis" and clusters[4].cluster_key == "upi:kyc@okaxis"
    assert clusters[5].cluster_key == "contact:+91-9876543210" and clusters[6].match_count == 2
    assert clusters[7].cluster_type == "text_similarity" and clusters[7].is_active_wave is True
    assert clusters[9].cluster_type == "text_similarity" and clusters[9].indicator == "Unique Indicator"
    assert clusters[11].is_active_wave is False and clusters[11].match_count == 1


def test_whitebox_whois_service_cache_stale_timeout_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise fresh cache hit, stale cache refresh, timeout fallback, and invalid input in whois_service.py."""
    suffix = uuid.uuid4().hex[:10]
    domain = f"qa-whois-{suffix}.example"
    calls = 0

    def fake_whois_ok(target_domain: str) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {
            "domain_name": target_domain,
            "registrar": "WhiteBox Registrar",
            "creation_date": datetime.now(timezone.utc) - timedelta(days=15),
        }

    monkeypatch.setattr("app.services.whois_service.whois.whois", fake_whois_ok)

    with pytest.raises(ValueError):
        normalize_domain("   ")

    try:
        with SessionLocal() as db:
            # 1. Cache miss -> live lookup
            res1 = lookup_whois(db, f"https://www.{domain}/path")
            assert res1.cached is False and res1.status == "OK" and calls == 1

            # 2. Fresh cache hit -> external lookup skipped
            res2 = lookup_whois(db, domain)
            assert res2.cached is True and res2.status == "OK" and calls == 1

            # 3. Stale cache (> 7 days) -> refreshed
            cached_row = db.scalar(select(WhoisData).where(WhoisData.domain == domain))
            assert cached_row is not None
            cached_row.fetched_at = datetime.now(timezone.utc) - timedelta(days=8)
            db.commit()

            res3 = lookup_whois(db, domain)
            assert res3.cached is False and calls == 2

            # 4. Timeout fallback -> safe status without throwing
            cached_row = db.scalar(select(WhoisData).where(WhoisData.domain == domain))
            assert cached_row is not None
            cached_row.fetched_at = datetime.now(timezone.utc) - timedelta(days=8)
            db.commit()

            monkeypatch.setattr(
                "app.services.whois_service._fetch_whois_with_timeout",
                lambda *_args, **_kwargs: (_ for _ in ()).throw(FuturesTimeoutError()),
            )
            res4 = lookup_whois(db, domain)
            assert res4.status == FALLBACK_STATUS and res4.domain_age_days is None

            # 5. Exception fallback -> safe status without throwing
            cached_row = db.scalar(select(WhoisData).where(WhoisData.domain == domain))
            assert cached_row is not None
            cached_row.fetched_at = datetime.now(timezone.utc) - timedelta(days=8)
            db.commit()

            monkeypatch.setattr(
                "app.services.whois_service._fetch_whois_with_timeout",
                lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("WHOIS socket failure")),
            )
            res5 = lookup_whois(db, domain)
            assert res5.status == FALLBACK_STATUS and res5.domain_age_days is None
    finally:
        _cleanup([], [], domains=[domain])


# ---------------------------------------------------------------------------
# D. Non-Functional Latency Benchmark (NFR-01 < 3.0s)
# ---------------------------------------------------------------------------


def test_nfr01_endpoint_latency_under_3_seconds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Measure local ML + FastAPI + Neon PostgreSQL latency for core endpoints (< 3.0s SLA)."""
    _mock_offline_external_calls(monkeypatch)
    suffix = uuid.uuid4().hex[:10]
    password = "StrongPassword123!"
    bench_domain = f"bench-{suffix}.xyz"
    bench_url = f"https://{bench_domain}/login"

    user_ids: list[int] = []
    report_ids: list[int] = []
    timings: list[tuple[str, float]] = []

    try:
        with TestClient(app) as client:
            # Ensure Neon connection pool is awake before timing API endpoints.
            assert client.get("/health/db").status_code == 200

            u_id, user_hdr = _register_and_login(client, f"lat-u-{suffix}@example.com", password, "User")
            ad_id, admin_hdr = _register_and_login(
                client, f"lat-ad-{suffix}@example.com", password, "Admin"
            )
            user_ids.extend([u_id, ad_id])

            t0 = time.perf_counter()
            res_url = client.post(
                "/reports/submit",
                json={"channel": "url", "content": bench_url},
                headers=user_hdr,
            )
            timings.append(("POST /reports/submit (url)", time.perf_counter() - t0))
            assert res_url.status_code == 201
            report_ids.append(res_url.json()["id"])

            t0 = time.perf_counter()
            res_sms = client.post(
                "/reports/submit",
                json={"channel": "sms", "content": f"URGENT {suffix}: Update SBI KYC at http://sbi-kyc.tk"},
                headers=user_hdr,
            )
            timings.append(("POST /reports/submit (sms)", time.perf_counter() - t0))
            assert res_sms.status_code == 201
            report_ids.append(res_sms.json()["id"])

            t0 = time.perf_counter()
            res_qs = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": bench_url},
                headers=user_hdr,
            )
            timings.append(("POST /reports/quick-scan (url)", time.perf_counter() - t0))
            assert res_qs.status_code == 200

            t0 = time.perf_counter()
            res_feed = client.get("/reports/feed", params={"limit": 20})
            timings.append(("GET /reports/feed", time.perf_counter() - t0))
            assert res_feed.status_code == 200

            t0 = time.perf_counter()
            res_admin = client.get("/admin/analytics", headers=admin_hdr)
            timings.append(("GET /admin/analytics", time.perf_counter() - t0))
            assert res_admin.status_code == 200

            print("\n[NFR-01 Latency Benchmark]")
            for label, elapsed in timings:
                print(f"  {label:<32} {elapsed:.4f}s (SLA < 3.0s)")
            for label, elapsed in timings:
                assert elapsed < 3.0, f"{label} exceeded 3.0s NFR-01 SLA: {elapsed:.4f}s"
    finally:
        _cleanup(user_ids, report_ids, domains=[bench_domain])
