"""End-to-end API tests for Auth, RBAC, Reports, Lifecycle, Feed, Analytics, CORS, and OpenAPI."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from app.database import SessionLocal
from app.main import app
from app.models import Report, ReviewLog, RiskFeature, User, UserRole, WhoisData


def _register_and_login(
    client: TestClient,
    email: str,
    password: str,
    role: str = "User",
) -> tuple[int, str]:
    reg = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert reg.status_code == 201, reg.text
    user_id = reg.json()["id"]

    if role != "User":
        with SessionLocal() as db:
            user = db.get(User, user_id)
            assert user is not None
            user.role = UserRole(role)
            db.commit()

    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    return user_id, token


def test_openapi_routes_and_cors_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    """All API routes appear in /openapi.json and CORS permits localhost & allowlisted extensions."""
    monkeypatch.setenv("ALLOWED_EXTENSION_IDS", "abcdefghijklmnop")
    with TestClient(app) as client:
        openapi_res = client.get("/openapi.json")
        assert openapi_res.status_code == 200
        paths = set(openapi_res.json()["paths"].keys())
        expected_paths = {
            "/health",
            "/health/db",
            "/auth/register",
            "/auth/login",
            "/auth/me",
            "/whois/{domain}",
            "/reports/submit",
            "/reports/submit-image",
            "/reports/my",
            "/reports/feed",
            "/reports/{report_id}",
            "/analyst/queue",
            "/reports/{report_id}/status",
            "/admin/analytics",
        }
        assert expected_paths.issubset(paths)

        for origin in ("http://localhost:5173", "chrome-extension://abcdefghijklmnop"):
            preflight = client.options(
                "/auth/login",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert preflight.status_code == 200
            assert preflight.headers.get("access-control-allow-origin") == origin

        blocked_preflight = client.options(
            "/auth/login",
            headers={
                "Origin": "chrome-extension://evilunlistedid000",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert blocked_preflight.headers.get("access-control-allow-origin") is None


def test_full_api_workflow_rbac_lifecycle_feed_and_analytics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify registration, RBAC 401/403, submission, state machine, feed, and analytics."""
    suffix = uuid.uuid4().hex[:10]
    user_email = f"user-{suffix}@example.com"
    other_email = f"other-{suffix}@example.com"
    analyst_email = f"analyst-{suffix}@example.com"
    admin_email = f"admin-{suffix}@example.com"
    password = "StrongPassword123!"

    phishing_domain = f"secure-sbi-kyc-{suffix}.xyz"
    phishing_url = f"https://{phishing_domain}/verify"
    sms_text = (
        f"URGENT {suffix}: Your SBI Bank KYC will expire today. "
        "Update UPI PIN now or account blocked."
    )
    email_text = (
        f"Subject: Security alert {suffix}. Click verify login immediately to restore bank access."
    )

    def fake_whois(domain: str) -> dict[str, object]:
        return {
            "domain_name": domain,
            "registrar": "Test Registrar",
            "creation_date": datetime.now(timezone.utc) - timedelta(days=5),
        }

    monkeypatch.setattr("app.services.whois_service.whois.whois", fake_whois)
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)
    monkeypatch.setattr(
        "app.routers.reports.check_threat_feeds",
        lambda _url: {"matched": False, "sources": [], "match_type": None},
    )
    monkeypatch.setattr("app.routers.reports.lookup_ct_certificate_age", lambda _domain: None)

    created_user_ids: list[int] = []
    created_report_ids: list[int] = []

    try:
        with TestClient(app) as client:
            # 1. Auth checks: missing/invalid tokens -> 401, weak password -> 422, duplicate -> 409
            assert client.get("/auth/me").status_code == 401
            assert (
                client.get("/auth/me", headers={"Authorization": "Bearer bad.token.value"}).status_code
                == 401
            )
            assert (
                client.post(
                    "/auth/register",
                    json={"email": user_email, "password": "short"},
                ).status_code
                == 422
            )

            user_id, user_token = _register_and_login(client, user_email, password, "User")
            other_id, other_token = _register_and_login(client, other_email, password, "User")
            analyst_id, analyst_token = _register_and_login(
                client, analyst_email, password, "Analyst"
            )
            admin_id, admin_token = _register_and_login(client, admin_email, password, "Admin")
            created_user_ids.extend([user_id, other_id, analyst_id, admin_id])

            dup = client.post(
                "/auth/register",
                json={"email": user_email, "password": password},
            )
            assert dup.status_code == 409

            wrong_pw = client.post(
                "/auth/login",
                json={"email": user_email, "password": "WrongPassword999"},
            )
            assert wrong_pw.status_code == 401

            me_res = client.get("/auth/me", headers={"Authorization": f"Bearer {user_token}"})
            assert me_res.status_code == 200
            assert me_res.json()["email"] == user_email
            assert "password_hash" not in me_res.json()

            user_hdr = {"Authorization": f"Bearer {user_token}"}
            other_hdr = {"Authorization": f"Bearer {other_token}"}
            analyst_hdr = {"Authorization": f"Bearer {analyst_token}"}
            admin_hdr = {"Authorization": f"Bearer {admin_token}"}

            # 2. RBAC 403 enforcement
            assert client.get("/analyst/queue", headers=user_hdr).status_code == 403
            assert client.get("/admin/analytics", headers=user_hdr).status_code == 403
            assert client.get("/admin/analytics", headers=analyst_hdr).status_code == 403

            # 3. Multi-channel submissions & validation
            assert (
                client.post(
                    "/reports/submit",
                    json={"channel": "url", "content": "   "},
                    headers=user_hdr,
                ).status_code
                == 422
            )

            r_url = client.post(
                "/reports/submit",
                json={"channel": "url", "content": phishing_url},
                headers=user_hdr,
            )
            assert r_url.status_code == 201, r_url.text
            url_body = r_url.json()
            created_report_ids.append(url_body["id"])
            assert url_body["status"] == "Auto-scored"
            assert 0 <= url_body["risk_score"] <= 100
            assert url_body["whois"]["domain"] == phishing_domain
            assert url_body["whois"]["domain_age_days"] in (4, 5)
            feature_names = {f["feature_name"] for f in url_body["risk_features"]}
            assert "whois_domain_age" in feature_names

            r_sms = client.post(
                "/reports/submit",
                json={"channel": "sms", "content": sms_text},
                headers=user_hdr,
            )
            assert r_sms.status_code == 201, r_sms.text
            sms_body = r_sms.json()
            created_report_ids.append(sms_body["id"])
            assert sms_body["status"] == "Auto-scored"
            assert sms_body["risk_score"] >= 70
            assert len(sms_body["risk_features"]) >= 3

            r_email = client.post(
                "/reports/submit",
                json={"channel": "email", "content": email_text},
                headers=user_hdr,
            )
            assert r_email.status_code == 201, r_email.text
            email_body = r_email.json()
            created_report_ids.append(email_body["id"])

            # 4. /reports/my & /reports/{id} ownership RBAC
            my_res = client.get("/reports/my", headers=user_hdr)
            assert my_res.status_code == 200
            my_ids = [item["id"] for item in my_res.json()["items"]]
            assert my_ids[:3] == [email_body["id"], sms_body["id"], url_body["id"]]

            assert client.get(f"/reports/{url_body['id']}", headers=other_hdr).status_code == 403
            assert client.get(f"/reports/{url_body['id']}", headers=user_hdr).status_code == 200
            assert client.get(f"/reports/{url_body['id']}", headers=analyst_hdr).status_code == 200

            # 5. Analyst queue & strict 5-state machine
            q_res = client.get(
                "/analyst/queue",
                params={"status": "Auto-scored", "channel": "url"},
                headers=analyst_hdr,
            )
            assert q_res.status_code == 200
            assert any(item["id"] == url_body["id"] for item in q_res.json()["items"])

            # Standard user cannot transition status (403)
            assert (
                client.patch(
                    f"/reports/{url_body['id']}/status",
                    json={"new_status": "Under Review"},
                    headers=user_hdr,
                ).status_code
                == 403
            )

            # Invalid jump Auto-scored -> Confirmed (400)
            bad_jump = client.patch(
                f"/reports/{url_body['id']}/status",
                json={"new_status": "Confirmed"},
                headers=analyst_hdr,
            )
            assert bad_jump.status_code == 400

            # Valid: Auto-scored -> Under Review
            step1 = client.patch(
                f"/reports/{url_body['id']}/status",
                json={"new_status": "Under Review", "notes": "Claimed for triage."},
                headers=analyst_hdr,
            )
            assert step1.status_code == 200
            assert step1.json()["status"] == "Under Review"

            # Valid: Under Review -> Confirmed
            step2 = client.patch(
                f"/reports/{url_body['id']}/status",
                json={"new_status": "Confirmed", "notes": "Matches SBI KYC phishing pattern."},
                headers=analyst_hdr,
            )
            assert step2.status_code == 200
            step2_body = step2.json()
            assert step2_body["status"] == "Confirmed"
            assert len(step2_body["review_logs"]) == 2

            # Terminal state cannot be edited (400)
            terminal_edit = client.patch(
                f"/reports/{url_body['id']}/status",
                json={"new_status": "False Positive"},
                headers=analyst_hdr,
            )
            assert terminal_edit.status_code == 400

            # Transition SMS report to False Positive: Auto-scored -> Under Review -> False Positive
            assert (
                client.patch(
                    f"/reports/{sms_body['id']}/status",
                    json={"new_status": "Under Review"},
                    headers=analyst_hdr,
                ).status_code
                == 200
            )
            assert (
                client.patch(
                    f"/reports/{sms_body['id']}/status",
                    json={"new_status": "False Positive", "notes": "Marked FP in test."},
                    headers=analyst_hdr,
                ).status_code
                == 200
            )

            # 6. Public Community Feed shows Confirmed only (no auth required)
            feed_res = client.get("/reports/feed", params={"search": suffix, "channel": "url"})
            assert feed_res.status_code == 200
            feed_ids = {item["id"] for item in feed_res.json()["items"]}
            assert url_body["id"] in feed_ids
            assert sms_body["id"] not in feed_ids
            assert email_body["id"] not in feed_ids

            # Confirmed report becomes readable via /reports/{id} for another authenticated user
            assert client.get(f"/reports/{url_body['id']}", headers=other_hdr).status_code == 200

            # 7. Admin Analytics aggregation
            analytics_res = client.get("/admin/analytics", headers=admin_hdr)
            assert analytics_res.status_code == 200
            analytics = analytics_res.json()
            assert analytics["total_reports"] >= 3
            assert analytics["confirmed_count"] >= 1
            assert analytics["false_positive_count"] >= 1
            assert 0.0 <= analytics["false_positive_rate"] <= 1.0
            assert set(analytics["counts_by_channel"].keys()) == {"url", "sms", "email", "image"}
            assert len(analytics["daily_trend"]) == 14
    finally:
        with SessionLocal() as db:
            if created_report_ids:
                db.execute(delete(ReviewLog).where(ReviewLog.report_id.in_(created_report_ids)))
                db.execute(delete(RiskFeature).where(RiskFeature.report_id.in_(created_report_ids)))
                db.execute(delete(Report).where(Report.id.in_(created_report_ids)))
            db.execute(delete(WhoisData).where(WhoisData.domain == phishing_domain))
            if created_user_ids:
                db.execute(delete(User).where(User.id.in_(created_user_ids)))
            db.commit()
