"""Offline mocked tests for extended Admin Analytics, stateless /reports/quick-scan, and MV3 CORS."""

from __future__ import annotations

import socket
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select

from app.database import SessionLocal
from app.main import app
from app.models import Report, ReviewLog, RiskFeature, User, UserRole, WhoisData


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


def _cleanup(user_ids: list[int], report_ids: list[int], domains: list[str] | None = None) -> None:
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


def test_admin_analytics_rbac_and_extended_metrics(monkeypatch: pytest.MonkeyPatch) -> None:
    """GET /admin/analytics enforces Admin-only 403 and returns verdict, vector, and wave metrics."""
    suffix = uuid.uuid4().hex[:10]
    password = "StrongPassword123!"
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)
    monkeypatch.setattr(
        "app.routers.reports.predict_text",
        lambda _t: {
            "risk_score": 89,
            "top_features": [
                {
                    "feature_name": "has_urgency_or_threat",
                    "feature_value": "True",
                    "impact_score": 0.88,
                    "description": "Contains urgent KYC suspension threat.",
                }
            ],
        },
    )

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            u_id, user_hdr = _register_and_login(client, f"adm-u-{suffix}@example.com", password, "User")
            a_id, analyst_hdr = _register_and_login(
                client, f"adm-a-{suffix}@example.com", password, "Analyst"
            )
            ad_id, admin_hdr = _register_and_login(
                client, f"adm-ad-{suffix}@example.com", password, "Admin"
            )
            user_ids.extend([u_id, a_id, ad_id])

            assert client.get("/admin/analytics", headers=user_hdr).status_code == 403
            assert client.get("/admin/analytics", headers=analyst_hdr).status_code == 403

            shared_vpa = f"wave{suffix}@ybl"
            # Two distinct user accounts trigger a verified multi-reporter wave (anti-wave poisoning).
            for idx, hdr in enumerate((user_hdr, analyst_hdr)):
                res = client.post(
                    "/reports/submit",
                    json={
                        "channel": "sms",
                        "content": f"URGENT #{idx} {suffix}: Pay KYC fee to {shared_vpa}",
                    },
                    headers=hdr,
                )
                assert res.status_code == 201, res.text
                report_ids.append(res.json()["id"])

            analytics_res = client.get("/admin/analytics", headers=admin_hdr)
            assert analytics_res.status_code == 200, analytics_res.text
            body = analytics_res.json()

            assert body["total_reports"] >= 2
            assert set(body["counts_by_channel"].keys()) == {"url", "sms", "email", "image"}
            assert 0.0 <= body["false_positive_rate"] <= 1.0
            assert body["reviewed_count"] == body["confirmed_count"] + body["false_positive_count"]
            assert body["pending_review_count"] >= 2
            assert body["high_risk_count"] >= 2

            verdict_statuses = {item["status"] for item in body["verdict_breakdown"]}
            assert {"Confirmed", "False Positive", "Under Review", "Auto-scored", "Submitted"}.issubset(
                verdict_statuses
            )
            assert len(body["trending_vectors"]) >= 1
            first_vec = body["trending_vectors"][0]
            assert {"vector_name", "label", "count", "avg_impact"}.issubset(first_vec.keys())
            assert first_vec["avg_impact"] > 0

            assert any(
                wave["cluster_type"] == "upi"
                and wave["indicator"] == "Redacted UPI Handle"
                and shared_vpa not in wave["indicator"]
                for wave in body["top_waves"]
            )
    finally:
        _cleanup(user_ids, report_ids)


def test_quick_scan_is_stateless_and_authenticated(monkeypatch: pytest.MonkeyPatch) -> None:
    """POST /reports/quick-scan requires auth, scores URL/SMS, and leaves Neon reports unchanged."""
    suffix = uuid.uuid4().hex[:10]
    password = "StrongPassword123!"
    lookalike_domain = f"paypa1-secure-{suffix}.xyz"
    lookalike_url = f"https://{lookalike_domain}/login"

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
            "registrar": "Test Registrar",
            "creation_date": datetime.now(timezone.utc) - timedelta(days=4),
        },
    )
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)
    monkeypatch.setattr(
        "app.routers.reports.check_threat_feeds",
        lambda _url: {"matched": False, "sources": [], "match_type": None},
    )
    monkeypatch.setattr("app.routers.reports.lookup_ct_certificate_age", lambda _domain: None)

    user_ids: list[int] = []
    try:
        with TestClient(app) as client:
            unauth = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": lookalike_url},
            )
            assert unauth.status_code == 401

            uid, headers = _register_and_login(client, f"qs-{suffix}@example.com", password, "User")
            user_ids.append(uid)

            with SessionLocal() as db:
                reports_before = int(db.scalar(select(func.count(Report.id))) or 0)
                features_before = int(db.scalar(select(func.count(RiskFeature.id))) or 0)

            url_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": lookalike_url},
                headers=headers,
            )
            assert url_res.status_code == 200, url_res.text
            url_body = url_res.json()
            assert url_body["channel"] == "url"
            assert url_body["risk_score"] >= 80
            assert url_body["risk_level"] == "High"
            assert url_body["url_intel"] is not None
            assert "paypal" in url_body["url_intel"]["lookalike_brands"]
            assert url_body["whois"]["domain"] == lookalike_domain
            url_impacts = [f["impact_score"] for f in url_body["risk_features"]]
            assert url_impacts == sorted(url_impacts, reverse=True)

            sms_res = client.post(
                "/reports/quick-scan",
                json={
                    "channel": "sms",
                    "content": "URGENT: Your SBI KYC will expire today. Update UPI PIN now at http://sbi-kyc.tk",
                },
                headers=headers,
            )
            assert sms_res.status_code == 200, sms_res.text
            sms_body = sms_res.json()
            assert sms_body["channel"] == "sms"
            assert sms_body["risk_score"] >= 70
            assert sms_body["risk_level"] == "High"
            assert len(sms_body["risk_features"]) >= 1

            with SessionLocal() as db:
                reports_after = int(db.scalar(select(func.count(Report.id))) or 0)
                features_after = int(db.scalar(select(func.count(RiskFeature.id))) or 0)
            assert reports_after == reports_before
            assert features_after == features_before
    finally:
        _cleanup(user_ids, [], domains=[lookalike_domain])


def test_chrome_extension_cors_preflight_for_quick_scan_and_submit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CORS preflight allows only explicitly configured ALLOWED_EXTENSION_IDS origins."""
    origin = "chrome-extension://abcdefghijklmnop"
    monkeypatch.setenv("ALLOWED_EXTENSION_IDS", "abcdefghijklmnop")
    with TestClient(app) as client:
        for path in ("/reports/quick-scan", "/reports/submit"):
            preflight = client.options(
                path,
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "authorization,content-type",
                },
            )
            assert preflight.status_code == 200
            assert preflight.headers.get("access-control-allow-origin") == origin

        blocked = client.options(
            "/reports/quick-scan",
            headers={
                "Origin": "chrome-extension://unlistedbadextid",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert blocked.headers.get("access-control-allow-origin") is None
