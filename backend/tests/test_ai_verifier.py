"""Mocked tests for Layer 2 Gemini semantic verifier and hybrid report scoring."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from app.database import SessionLocal
from app.main import app
from app.models import Report, ReviewLog, RiskFeature, User, WhoisData
from app.services.ai_verifier import verify_with_gemini


def _register_and_get_headers(client: TestClient, suffix: str) -> tuple[int, dict[str, str]]:
    email = f"ai-test-{suffix}@example.com"
    password = "StrongPassword123!"
    reg = client.post("/auth/register", json={"email": email, "password": password, "role": "User"})
    assert reg.status_code == 201, reg.text
    user_id = reg.json()["id"]
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return user_id, {"Authorization": f"Bearer {login.json()['access_token']}"}


def _cleanup_user_and_reports(user_ids: list[int], report_ids: list[int], domains: list[str] | None = None) -> None:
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


def test_submit_sms_refined_by_mocked_gemini(monkeypatch: pytest.MonkeyPatch) -> None:
    """Layer 2 Gemini JSON refines an overly high Layer 1 SMS score to Low Risk cleanly."""
    suffix = uuid.uuid4().hex[:10]
    monkeypatch.setenv("GEMINI_API_KEY", "mock-key-for-test")

    # Simulate an unseen passive bank SMS where Layer 1 false-positived at 78.
    monkeypatch.setattr(
        "app.routers.reports.predict_text",
        lambda _text: {
            "risk_score": 78,
            "top_features": [
                {
                    "feature_name": "term:call",
                    "feature_value": "tfidf=0.310",
                    "impact_score": 0.42,
                    "description": "Phrase 'call' increased baseline score.",
                },
                {
                    "feature_name": "has_no_url",
                    "feature_value": "True",
                    "impact_score": -1.0,
                    "description": "No clickable link present.",
                },
            ],
        },
    )

    gemini_payload = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {
                            "text": json.dumps(
                                {
                                    "risk_score": 4,
                                    "verdict_summary": "Passive bank transaction alert with reference ID and no action link.",
                                    "signals": [
                                        {
                                            "feature_name": "passive_transaction_notice",
                                            "feature_value": "Past-tense debit alert",
                                            "impact_score": -45.0,
                                            "description": "Reports an already completed debit with a reference number.",
                                        },
                                        {
                                            "feature_name": "no_credential_or_link_demand",
                                            "feature_value": "None requested",
                                            "impact_score": -0.75,
                                            "description": "Does not ask for OTP, PIN, or clicking an external link.",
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
        assert "x-goog-api-key" in (kwargs.get("headers") or {})
        sent_json = kwargs.get("json") or {}
        assert sent_json["generationConfig"]["temperature"] == 0.0
        prompt_text = sent_json["contents"][0]["parts"][0]["text"]
        assert "78/100" not in prompt_text
        assert "preliminary" not in prompt_text.lower()
        assert "<untrusted_input>" in prompt_text
        return httpx.Response(status_code=200, json=gemini_payload)

    monkeypatch.setattr(httpx.Client, "post", fake_post)

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_get_headers(client, suffix)
            user_ids.append(uid)

            res = client.post(
                "/reports/submit",
                json={
                    "channel": "sms",
                    "content": "A/C XX4321 debited by Rs.240.00 on 12-12-26 Ref No 998877665544 -Bank",
                },
                headers=headers,
            )
            assert res.status_code == 201, res.text
            body = res.json()
            report_ids.append(body["id"])

            # Strict monotonic scoring: Gemini cannot lower score below Layer 1 (78) on its own.
            assert body["risk_score"] == 78.0
            assert body["status"] == "Auto-scored"
            feat_map = {f["feature_name"]: f for f in body["risk_features"]}
            assert "ai_semantic_verdict" in feat_map
            assert "passive_transaction_notice" in feat_map
            assert "no_credential_or_link_demand" in feat_map
            for name in ("ai_semantic_verdict", "passive_transaction_notice", "no_credential_or_link_demand"):
                assert -1.0 <= feat_map[name]["impact_score"] <= 1.0
            assert feat_map["passive_transaction_notice"]["impact_score"] == -1.0
            assert feat_map["ai_semantic_verdict"]["impact_score"] < 0
    finally:
        _cleanup_user_and_reports(user_ids, report_ids)


def test_ai_verifier_fallbacks_never_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing key, timeout, HTTP 429, and invalid JSON return None and fall back to Layer 1."""
    real_post = httpx.Client.post

    # 1. Missing API key
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert verify_with_gemini("sms", "Test message", 65, []) is None

    monkeypatch.setenv("GEMINI_API_KEY", "mock-key-for-test")

    # 2. HTTP timeout
    def raise_timeout(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        raise httpx.ReadTimeout("Timed out")

    monkeypatch.setattr(httpx.Client, "post", raise_timeout)
    assert verify_with_gemini("sms", "Test timeout", 65, []) is None

    # 3. HTTP 429 rate limit
    monkeypatch.setattr(
        httpx.Client,
        "post",
        lambda self, url, **kwargs: httpx.Response(status_code=429, json={"error": "rate limit"}),
    )
    assert verify_with_gemini("sms", "Test 429", 65, []) is None

    # 4. Invalid / non-JSON response
    monkeypatch.setattr(
        httpx.Client,
        "post",
        lambda self, url, **kwargs: httpx.Response(
            status_code=200,
            json={"candidates": [{"content": {"parts": [{"text": "not valid json {"}]}}]},
        ),
    )
    assert verify_with_gemini("sms", "Test bad json", 65, []) is None

    # 5. End-to-end POST /reports/submit stays 201 and falls back to Layer 1 during 429
    def rate_limited_gemini(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        if "generativelanguage.googleapis.com" not in str(url):
            return real_post(self, url, **kwargs)
        return httpx.Response(status_code=429, json={"error": "rate limit"})

    monkeypatch.setattr(httpx.Client, "post", rate_limited_gemini)
    monkeypatch.setattr(
        "app.routers.reports.predict_text",
        lambda _text: {
            "risk_score": 82,
            "top_features": [
                {
                    "feature_name": "has_urgency_or_threat",
                    "feature_value": "True",
                    "impact_score": 5.0,
                    "description": "Urgent blocking language detected.",
                }
            ],
        },
    )

    suffix = uuid.uuid4().hex[:10]
    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_get_headers(client, suffix)
            user_ids.append(uid)

            res = client.post(
                "/reports/submit",
                json={"channel": "sms", "content": "URGENT: Your account will be blocked."},
                headers=headers,
            )
            assert res.status_code == 201, res.text
            body = res.json()
            report_ids.append(body["id"])
            assert body["risk_score"] == 82.0
            assert body["risk_features"][0]["feature_name"] == "has_urgency_or_threat"
    finally:
        _cleanup_user_and_reports(user_ids, report_ids)


def test_url_layer2_called_only_when_ambiguous(monkeypatch: pytest.MonkeyPatch) -> None:
    """Layer 2 runs for ambiguous URLs (25-75) and skips clear safe/phishing URLs."""
    suffix = uuid.uuid4().hex[:10]
    calls = 0

    def fake_whois(domain: str) -> dict[str, object]:
        return {
            "domain_name": domain,
            "registrar": "Test Registrar",
            "creation_date": datetime.now(timezone.utc) - timedelta(days=400),
        }

    def fake_verify(**kwargs: Any) -> None:
        nonlocal calls
        calls += 1
        return None

    monkeypatch.setattr("app.services.whois_service.whois.whois", fake_whois)
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", fake_verify)
    monkeypatch.setattr(
        "app.routers.reports.check_threat_feeds",
        lambda _url: {"matched": False, "sources": [], "match_type": None},
    )
    monkeypatch.setattr("app.routers.reports.lookup_ct_certificate_age", lambda _domain: None)

    domain = f"ambig-{suffix}.example"
    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_get_headers(client, suffix)
            user_ids.append(uid)

            # Clear safe URL (score=5) -> skips Gemini
            monkeypatch.setattr(
                "app.routers.reports.predict_url",
                lambda _u: {"risk_score": 5, "top_features": []},
            )
            r1 = client.post(
                "/reports/submit",
                json={"channel": "url", "content": f"https://{domain}"},
                headers=headers,
            )
            assert r1.status_code == 201
            report_ids.append(r1.json()["id"])
            assert calls == 0

            # Ambiguous URL (score=52) -> invokes Gemini
            monkeypatch.setattr(
                "app.routers.reports.predict_url",
                lambda _u: {"risk_score": 52, "top_features": []},
            )
            r2 = client.post(
                "/reports/submit",
                json={"channel": "url", "content": f"https://{domain}/portal"},
                headers=headers,
            )
            assert r2.status_code == 201
            report_ids.append(r2.json()["id"])
            assert calls == 1
    finally:
        _cleanup_user_and_reports(user_ids, report_ids, [domain])
