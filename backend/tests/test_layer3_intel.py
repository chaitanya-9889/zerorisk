"""Offline tests for Layer 3 threat feeds, crt.sh CT fallback, and extension DOM audit signals."""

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
from app.models import Report, ReviewLog, RiskFeature, User, WhoisData
from app.schemas.whois import WhoisResponse
from app.services.threat_intel import (
    check_threat_feeds,
    clear_threat_intel_caches,
    lookup_ct_certificate_age,
)
from app.services.url_intel import UrlIntelResult


@pytest.fixture(autouse=True)
def _reset_layer3_caches() -> Any:
    """Keep in-memory Layer 3 feed/CT caches isolated between tests."""
    clear_threat_intel_caches()
    yield
    clear_threat_intel_caches()


def _register_and_login(
    client: TestClient,
    email: str,
    password: str,
) -> tuple[int, dict[str, str]]:
    reg = client.post("/auth/register", json={"email": email, "password": password, "role": "User"})
    assert reg.status_code == 201, reg.text
    uid = reg.json()["id"]
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return uid, {"Authorization": f"Bearer {login.json()['access_token']}"}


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


def _mock_url_intel(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.services.url_intel.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    monkeypatch.setattr(
        "app.routers.reports.analyze_url_intel",
        lambda url: UrlIntelResult(
            original_url=url,
            final_url=url,
            redirect_count=0,
            hop_chain=[],
            is_shortener=False,
            trace_status="ok",
        ),
    )


def test_threat_feeds_exact_url_domain_shared_host_and_timeout_degradation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify OpenPhish/PhishUnt exact URL + domain matching, shared-host guard, caching, and fallback."""
    get_calls: list[str] = []

    def fake_get(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        target = str(url)
        get_calls.append(target)
        if "openphish.com" in target:
            return httpx.Response(
                status_code=200,
                text=(
                    "# OpenPhish sample\n"
                    "https://evil-phish-demo.xyz/bank/login\n"
                    "https://sites.google.com/view/fake-kyc-trap\n"
                ),
            )
        if "phishunt.io" in target:
            return httpx.Response(
                status_code=200,
                text="http://steal-upi-demo.tk/verify\n",
            )
        return httpx.Response(status_code=404)

    monkeypatch.setattr(httpx.Client, "get", fake_get)

    exact = check_threat_feeds("https://evil-phish-demo.xyz/bank/login")
    assert exact == {"matched": True, "sources": ["openphish"], "match_type": "exact_url"}

    dom = check_threat_feeds("https://evil-phish-demo.xyz/another-page")
    assert dom == {"matched": True, "sources": ["openphish"], "match_type": "domain"}

    phishunt_dom = check_threat_feeds("https://steal-upi-demo.tk/other")
    assert phishunt_dom == {"matched": True, "sources": ["phishunt"], "match_type": "domain"}

    # Shared hosting matches exact listed URL but never flags unrelated tenants by hostname alone.
    shared_exact = check_threat_feeds("https://sites.google.com/view/fake-kyc-trap")
    assert shared_exact["matched"] is True and shared_exact["match_type"] == "exact_url"
    shared_benign = check_threat_feeds("https://sites.google.com/view/my-clean-portfolio")
    assert shared_benign == {"matched": False, "sources": [], "match_type": None}

    # In-memory 6h cache ensures only 1 GET per feed across all lookups.
    assert len(get_calls) == 2

    # Timeout/network failure degrades silently without raising.
    clear_threat_intel_caches()
    monkeypatch.setattr(
        httpx.Client,
        "get",
        lambda self, url, **kwargs: (_ for _ in ()).throw(httpx.ConnectTimeout("Feed unreachable")),
    )
    degraded = check_threat_feeds("https://evil-phish-demo.xyz/bank/login")
    assert degraded == {"matched": False, "sources": [], "match_type": None}


def test_threat_feed_match_boosts_quick_scan_and_submit_score_ge_90(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Threat feed hit boosts POST /reports/quick-scan and /submit >= 90 and adds threat_feed_match."""
    suffix = uuid.uuid4().hex[:10]
    listed_domain = f"feedhit-{suffix}.xyz"
    listed_url = f"https://{listed_domain}/login"

    _mock_url_intel(monkeypatch)
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)
    monkeypatch.setattr("app.routers.reports.predict_url", lambda _u: {"risk_score": 12, "top_features": []})
    monkeypatch.setattr(
        "app.routers.reports.lookup_whois",
        lambda _db, target: WhoisResponse(
            domain=listed_domain,
            registrar="Test Registrar",
            creation_date=datetime.now(timezone.utc) - timedelta(days=500),
            domain_age_days=500,
            status="OK",
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        ),
    )
    monkeypatch.setattr(
        httpx.Client,
        "get",
        lambda self, url, **kwargs: (
            httpx.Response(status_code=200, text=f"{listed_url}\n")
            if "openphish.com" in str(url)
            else httpx.Response(status_code=200, text="")
        ),
    )

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(
                client, f"l3-feed-{suffix}@example.com", "StrongPassword123!"
            )
            user_ids.append(uid)

            qs_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": listed_url},
                headers=headers,
            )
            assert qs_res.status_code == 200, qs_res.text
            qs_body = qs_res.json()
            assert qs_body["risk_score"] >= 90
            assert qs_body["risk_level"] == "High"
            assert any(f["feature_name"] == "threat_feed_match" for f in qs_body["risk_features"])

            sub_res = client.post(
                "/reports/submit",
                json={"channel": "url", "content": f"https://{listed_domain}/other-path"},
                headers=headers,
            )
            assert sub_res.status_code == 201, sub_res.text
            sub_body = sub_res.json()
            report_ids.append(sub_body["id"])
            assert sub_body["risk_score"] >= 90
            assert any(f["feature_name"] == "threat_feed_match" for f in sub_body["risk_features"])
    finally:
        _cleanup(user_ids, report_ids, domains=[listed_domain])


def test_crtsh_fallback_unit_error_handling_and_gated_trigger(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify crt.sh parsing/error resilience and confidence-gated trigger vs valid WHOIS skip."""
    suffix = uuid.uuid4().hex[:10]
    new_cert_domain = f"freshcert-{suffix}.xyz"
    old_cert_domain = f"oldcert-{suffix}.xyz"
    valid_whois_domain = f"knownwhois-{suffix}.com"
    ct_calls: list[str] = []

    now = datetime.now(timezone.utc)
    three_days_ago = (now - timedelta(days=3, hours=1)).isoformat()
    one_day_ago = (now - timedelta(days=1)).isoformat()
    five_hundred_days_ago = (now - timedelta(days=500, hours=1)).isoformat()

    def fake_get(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        target = str(url)
        if "crt.sh" in target:
            ct_calls.append(target)
            if new_cert_domain in target:
                return httpx.Response(
                    status_code=200,
                    json=[
                        {"not_before": one_day_ago, "issuer_name": "C=US, O=New CA"},
                        {"not_before": three_days_ago, "issuer_name": "C=US, O=Let's Encrypt, CN=R11"},
                    ],
                )
            if old_cert_domain in target:
                return httpx.Response(
                    status_code=200,
                    json=[{"not_before": five_hundred_days_ago, "issuer_name": "O=DigiCert Inc"}],
                )
            return httpx.Response(status_code=503)
        return httpx.Response(status_code=200, text="")

    monkeypatch.setattr(httpx.Client, "get", fake_get)

    # 1. Unit parse + cache check
    ct_fresh = lookup_ct_certificate_age(f"https://www.{new_cert_domain}/verify")
    assert ct_fresh is not None
    assert ct_fresh["cert_age_days"] in (3, 4)
    assert "Let's Encrypt" in ct_fresh["issuer_name"]
    assert lookup_ct_certificate_age(new_cert_domain) is not None
    assert len(ct_calls) == 1  # 24h in-memory cache prevented duplicate crt.sh query

    # 2. 503 & timeout graceful None
    assert lookup_ct_certificate_age("nonexistent-503-domain.xyz") is None
    clear_threat_intel_caches()
    monkeypatch.setattr(
        httpx.Client,
        "get",
        lambda self, url, **kwargs: (_ for _ in ()).throw(httpx.ReadTimeout("crt.sh timeout")),
    )
    assert lookup_ct_certificate_age("timeout-domain.xyz") is None

    # Restore fake_get and run API gating checks
    clear_threat_intel_caches()
    ct_calls.clear()
    monkeypatch.setattr(httpx.Client, "get", fake_get)
    _mock_url_intel(monkeypatch)
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)
    monkeypatch.setattr("app.routers.reports.predict_url", lambda _u: {"risk_score": 45, "top_features": []})
    monkeypatch.setattr(
        "app.routers.reports.check_threat_feeds",
        lambda _url: {"matched": False, "sources": [], "match_type": None},
    )

    def gated_whois(_db: Any, target: str) -> WhoisResponse:
        if valid_whois_domain in target:
            return WhoisResponse(
                domain=valid_whois_domain,
                registrar="Established Registrar",
                creation_date=now - timedelta(days=800),
                domain_age_days=800,
                status="OK",
                fetched_at=now,
                cached=True,
            )
        dom = new_cert_domain if new_cert_domain in target else old_cert_domain
        return WhoisResponse(
            domain=dom,
            registrar=None,
            creation_date=None,
            domain_age_days=None,
            status="WHOIS Unavailable / Privacy Protected",
            fetched_at=now,
            cached=False,
        )

    monkeypatch.setattr("app.routers.reports.lookup_whois", gated_whois)

    user_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(
                client, f"l3-ct-{suffix}@example.com", "StrongPassword123!"
            )
            user_ids.append(uid)

            # Valid WHOIS domain age -> crt.sh MUST be skipped
            monkeypatch.setattr(
                "app.routers.reports.predict_url",
                lambda _u: {"risk_score": 12, "top_features": []},
            )
            res_skip = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": f"https://{valid_whois_domain}/"},
                headers=headers,
            )
            assert res_skip.status_code == 200
            assert len(ct_calls) == 0

            # WHOIS redacted + 3-day-old cert -> ct_new_certificate added & score boosted (+20)
            monkeypatch.setattr(
                "app.routers.reports.predict_url",
                lambda _u: {"risk_score": 45, "top_features": []},
            )
            res_fresh = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": f"https://{new_cert_domain}/login"},
                headers=headers,
            )
            assert res_fresh.status_code == 200
            fresh_body = res_fresh.json()
            assert len(ct_calls) == 1
            assert fresh_body["risk_score"] == 65.0
            assert any(f["feature_name"] == "ct_new_certificate" for f in fresh_body["risk_features"])

            # WHOIS redacted + 500-day-old cert -> ct_established_certificate informational cue
            res_old = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": f"https://{old_cert_domain}/portal"},
                headers=headers,
            )
            assert res_old.status_code == 200
            old_body = res_old.json()
            assert len(ct_calls) == 2
            assert old_body["risk_score"] == 45.0
            assert any(
                f["feature_name"] == "ct_established_certificate" for f in old_body["risk_features"]
            )
    finally:
        _cleanup(user_ids, [])


def test_dom_signals_quick_scan_submit_and_backwards_compat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify dom_signals boosts risk and emits DOM risk_features without breaking omitted callers."""
    suffix = uuid.uuid4().hex[:10]
    test_domain = f"domaudit-{suffix}.xyz"
    test_url = f"https://{test_domain}/auth"

    _mock_url_intel(monkeypatch)
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)
    monkeypatch.setattr("app.routers.reports.predict_url", lambda _u: {"risk_score": 15, "top_features": []})
    monkeypatch.setattr(
        "app.routers.reports.check_threat_feeds",
        lambda _url: {"matched": False, "sources": [], "match_type": None},
    )
    monkeypatch.setattr(
        "app.routers.reports.lookup_whois",
        lambda _db, _target: WhoisResponse(
            domain=test_domain,
            registrar="Test Registrar",
            creation_date=datetime.now(timezone.utc) - timedelta(days=200),
            domain_age_days=200,
            status="OK",
            fetched_at=datetime.now(timezone.utc),
            cached=True,
        ),
    )

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(
                client, f"l3-dom-{suffix}@example.com", "StrongPassword123!"
            )
            user_ids.append(uid)

            # Omitted dom_signals -> identical backwards-compatible behavior
            base_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": test_url},
                headers=headers,
            )
            assert base_res.status_code == 200
            assert base_res.json()["risk_score"] == 15.0

            # Full DOM threat payload -> +30 +25 +15 +10 = +80 -> 95.0 High Risk
            dom_res = client.post(
                "/reports/quick-scan",
                json={
                    "channel": "url",
                    "content": test_url,
                    "dom_signals": {
                        "cross_domain_password_form": True,
                        "cross_domain_form_target": "collector-evil.xyz",
                        "hidden_prompt_injection": True,
                        "suspicious_hidden_iframes": 2,
                        "context_menu_or_paste_blocked": True,
                    },
                },
                headers=headers,
            )
            assert dom_res.status_code == 200, dom_res.text
            dom_body = dom_res.json()
            assert dom_body["risk_score"] == 95.0
            assert dom_body["risk_level"] == "High"
            feat_names = {f["feature_name"] for f in dom_body["risk_features"]}
            assert {
                "cross_domain_password_form",
                "hidden_prompt_injection",
                "suspicious_hidden_iframes",
                "context_menu_or_paste_blocked",
            }.issubset(feat_names)

            # Submit with partial dom_signals persists features into Neon
            with SessionLocal() as db:
                before = int(db.scalar(select(func.count(Report.id))) or 0)

            sub_res = client.post(
                "/reports/submit",
                json={
                    "channel": "url",
                    "content": test_url,
                    "dom_signals": {
                        "cross_domain_password_form": True,
                        "cross_domain_form_target": "steal-cred.xyz",
                    },
                },
                headers=headers,
            )
            assert sub_res.status_code == 201, sub_res.text
            sub_body = sub_res.json()
            report_ids.append(sub_body["id"])
            assert sub_body["risk_score"] == 45.0
            assert any(
                f["feature_name"] == "cross_domain_password_form"
                for f in sub_body["risk_features"]
            )

            with SessionLocal() as db:
                after = int(db.scalar(select(func.count(Report.id))) or 0)
            assert after == before + 1
    finally:
        _cleanup(user_ids, report_ids, domains=[test_domain])
