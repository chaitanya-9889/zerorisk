"""Offline regression tests for PSL parsing, schemeless HTTPS probing, calibration, and escalation."""

from __future__ import annotations

import socket
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from app.database import SessionLocal
from app.main import app
from app.models import Report, ReviewLog, RiskFeature, User, WhoisData
from app.schemas.whois import WhoisResponse
from app.services.ai_verifier import AIVerificationResult
from app.services.url_intel import UrlIntelResult, analyze_url_intel, inspect_domain_spoofing
from ml.features import extract_registered_root, extract_url_signals

DISPOSABLE_TLDS = (
    "cc",
    "to",
    "sx",
    "bz",
    "lol",
    "lat",
    "icu",
    "vip",
    "buzz",
    "click",
    "cfd",
    "sbs",
    "top",
    "xyz",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "stream",
    "watch",
)


def _register_and_login(client: TestClient, email: str, password: str) -> tuple[int, dict[str, str]]:
    reg = client.post("/auth/register", json={"email": email, "password": password, "role": "User"})
    assert reg.status_code == 201, reg.text
    uid = reg.json()["id"]
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return uid, {"Authorization": f"Bearer {login.json()['access_token']}"}


def _cleanup(
    user_ids: list[int],
    report_ids: list[int] | None = None,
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


def _mock_clean_url_intel(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_intel(raw_url: str) -> UrlIntelResult:
        cleaned = (raw_url or "").strip()
        if cleaned.startswith("//"):
            norm = f"https:{cleaned}"
        elif "://" in cleaned:
            norm = cleaned
        else:
            norm = f"https://{cleaned}"
        spoof = inspect_domain_spoofing(norm)
        return UrlIntelResult(
            original_url=norm,
            final_url=norm,
            redirect_count=0,
            hop_chain=[],
            is_shortener=False,
            trace_status="ok",
            has_punycode=spoof.has_punycode,
            decoded_domain=spoof.decoded_domain,
            has_mixed_script=spoof.has_mixed_script,
            lookalike_brands=list(spoof.lookalike_brands),
            lookalike_targets=list(spoof.lookalike_targets),
        )

    monkeypatch.setattr("app.routers.reports.analyze_url_intel", _fake_intel)
    monkeypatch.setattr(
        "app.routers.reports.check_threat_feeds",
        lambda _u: {"matched": False, "sources": [], "match_type": None},
    )
    monkeypatch.setattr("app.routers.reports.lookup_ct_certificate_age", lambda _d: None)


def test_psl_subdomain_count_accuracy_fallback_and_tlds(monkeypatch: pytest.MonkeyPatch) -> None:
    """PSL computes accurate subdomain_count across multi-part TLDs and expanded disposable TLDs."""
    cases = [
        ("https://onlinecourses.nptel.ac.in/e-learning", "nptel.ac.in", 1.0, (), ()),
        ("https://nptel.ac.in/", "nptel.ac.in", 0.0, (), ()),
        ("https://www.gov.uk/", "gov.uk", 0.0, (), ()),
        ("https://vtop.vit.ac.in/vtop/login", "vit.ac.in", 1.0, (), ("login",)),
        ("https://ocw.mit.edu/courses/computer-science", "mit.edu", 1.0, (), ()),
        ("https://a.b.fake-portal.co.in/auth", "fake-portal.co.in", 2.0, (), ()),
    ]
    for url, exp_root, exp_sub, exp_host_kw, exp_path_kw in cases:
        sig = extract_url_signals(url)
        assert sig.registered_root == exp_root
        assert sig.features["subdomain_count"] == exp_sub
        assert sig.hostname_keywords == exp_host_kw
        assert sig.matched_keywords == exp_path_kw
        spoof = inspect_domain_spoofing(url)
        assert spoof.registered_root == exp_root
        assert spoof.lookalike_brands == []

    for tld in DISPOSABLE_TLDS:
        sig = extract_url_signals(f"https://example24.{tld}/watch")
        assert sig.features["is_suspicious_tld"] == 1.0, f"Expected suspicious TLD signal for .{tld}"

    # Verify fallback suffix table still works accurately when PSL is unavailable.
    monkeypatch.setattr("ml.features._get_psl", lambda: None)
    assert extract_registered_root("onlinecourses.nptel.ac.in") == "nptel.ac.in"
    assert extract_registered_root("vtop.vit.ac.in") == "vit.ac.in"
    assert extract_url_signals("https://a.b.fake-portal.co.in/auth").features["subdomain_count"] == 2.0


def test_mature_educational_portals_and_security_discount_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Clean 4760d educational domains score Low Risk unless threat feed, lookalike, or DOM triggers."""
    suffix = uuid.uuid4().hex[:10]
    _mock_clean_url_intel(monkeypatch)
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)
    monkeypatch.setattr("app.routers.reports.predict_url", lambda _u: {"risk_score": 48, "top_features": []})
    monkeypatch.setattr(
        "app.routers.reports.lookup_whois",
        lambda _db, target: WhoisResponse(
            domain=extract_registered_root(target),
            registrar="ERNET India",
            creation_date=datetime.now(timezone.utc) - timedelta(days=4760),
            domain_age_days=4760,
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
                client, f"cal-edu-{suffix}@example.com", "StrongPassword123!"
            )
            user_ids.append(uid)

            for portal_url in (
                "https://onlinecourses.nptel.ac.in/e-learning",
                "https://vtop.vit.ac.in/vtop/login",
            ):
                res = client.post(
                    "/reports/submit",
                    json={"channel": "url", "content": portal_url},
                    headers=headers,
                )
                assert res.status_code == 201, res.text
                body = res.json()
                report_ids.append(body["id"])
                assert body["risk_score"] < 30.0
                feat_by_name = {f["feature_name"]: f for f in body["risk_features"]}
                assert "domain_age_established" in feat_by_name
                assert feat_by_name["domain_age_established"]["impact_score"] == -0.85

            # Security rule 1: Threat feed match on mature domain stays >= 90 with NO established discount.
            monkeypatch.setattr(
                "app.routers.reports.check_threat_feeds",
                lambda _u: {"matched": True, "sources": ["openphish"], "match_type": "exact_url"},
            )
            feed_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": "https://compromised-uni.edu/phish"},
                headers=headers,
            )
            assert feed_res.status_code == 200
            feed_body = feed_res.json()
            assert feed_body["risk_score"] >= 90.0
            assert not any(f["feature_name"] == "domain_age_established" for f in feed_body["risk_features"])

            # Security rule 2: Lookalike domain even with 4760d age stays >= 80 with NO discount.
            monkeypatch.setattr(
                "app.routers.reports.check_threat_feeds",
                lambda _u: {"matched": False, "sources": [], "match_type": None},
            )
            lookalike_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": "https://paypa1-account-support.com/login"},
                headers=headers,
            )
            assert lookalike_res.status_code == 200
            lk_body = lookalike_res.json()
            assert lk_body["risk_score"] >= 80.0
            assert not any(f["feature_name"] == "domain_age_established" for f in lk_body["risk_features"])
    finally:
        _cleanup(user_ids, report_ids)


def test_newly_registered_domain_and_rotating_mirror_escalation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Young 5d domains add +20 (newly_registered_domain) and redacted mirrors escalate to >= 30."""
    suffix = uuid.uuid4().hex[:10]
    layer2_calls: list[str] = []

    _mock_clean_url_intel(monkeypatch)
    monkeypatch.setattr(
        "app.routers.reports.verify_with_gemini",
        lambda **kwargs: layer2_calls.append(kwargs["content"]) or None,
    )

    now = datetime.now(timezone.utc)

    def fake_whois(_db: Any, target: str) -> WhoisResponse:
        root = extract_registered_root(target)
        if root.startswith("young-portal"):
            return WhoisResponse(
                domain=root,
                registrar="Quick Registrar",
                creation_date=now - timedelta(days=5),
                domain_age_days=5,
                status="OK",
                fetched_at=now,
                cached=False,
            )
        if root in ("net11.cc", "stream24.to"):
            return WhoisResponse(
                domain=root,
                registrar=None,
                creation_date=None,
                domain_age_days=None,
                status="WHOIS Unavailable / Privacy Protected",
                fetched_at=now,
                cached=False,
            )
        return WhoisResponse(
            domain=root,
            registrar="Established Registrar",
            creation_date=now - timedelta(days=3500),
            domain_age_days=3500,
            status="OK",
            fetched_at=now,
            cached=True,
        )

    monkeypatch.setattr("app.routers.reports.lookup_whois", fake_whois)

    user_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(
                client, f"cal-yng-{suffix}@example.com", "StrongPassword123!"
            )
            user_ids.append(uid)

            # 1. Newly registered 5d domain -> +20 boost and newly_registered_domain feature
            monkeypatch.setattr(
                "app.routers.reports.predict_url", lambda _u: {"risk_score": 55, "top_features": []}
            )
            young_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": f"https://young-portal-{suffix}.com/home"},
                headers=headers,
            )
            assert young_res.status_code == 200
            young_body = young_res.json()
            assert young_body["risk_score"] == 75.0
            young_feats = {f["feature_name"]: f for f in young_body["risk_features"]}
            assert young_feats["newly_registered_domain"]["impact_score"] == 0.75

            # 2. Disposable rotating mirrors with redacted WHOIS + low Layer 1 (< 25) -> escalate & >= 30
            monkeypatch.setattr(
                "app.routers.reports.predict_url", lambda _u: {"risk_score": 12, "top_features": []}
            )
            for mirror_url in ("https://net11.cc/home", "https://stream24.to/watch/live"):
                m_res = client.post(
                    "/reports/quick-scan",
                    json={"channel": "url", "content": mirror_url},
                    headers=headers,
                )
                assert m_res.status_code == 200, m_res.text
                m_body = m_res.json()
                assert mirror_url in layer2_calls
                assert m_body["risk_score"] >= 30.0
                feat_names = {f["feature_name"] for f in m_body["risk_features"]}
                assert "rotating_mirror_pattern" in feat_names
                assert "whois_unavailable_suspicious_tld" in feat_names

            # 3. Established digit-containing .com (365scores.com, 3500d) does NOT escalate or flag mirror
            safe_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": "https://365scores.com/live"},
                headers=headers,
            )
            assert safe_res.status_code == 200
            assert "https://365scores.com/live" not in layer2_calls
            assert safe_res.json()["risk_score"] < 30.0
    finally:
        _cleanup(user_ids)


def test_schemeless_https_normalization_http_upgrade_and_explicit_http_phish(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Schemeless URLs probe HTTPS first (HTTP fallback only on error); clean upgrades trust HTTPS."""
    suffix = uuid.uuid4().hex[:10]
    monkeypatch.setattr(
        "app.services.url_intel.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    real_head = httpx.Client.head

    def fake_head(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        if "testserver" in str(url):
            return real_head(self, url, **kwargs)
        parsed = urlsplit(str(url))
        headers = kwargs.get("headers") or {}
        host = headers.get("Host") or headers.get("host") or parsed.netloc
        target = f"{parsed.scheme}://{host}{parsed.path or '/'}"
        if target.startswith("https://http-only.example"):
            raise httpx.ConnectError("TLS not supported")
        if target == "http://http-only.example/portal":
            return httpx.Response(status_code=200)
        if target == "http://nptel.ac.in/courses":
            return httpx.Response(status_code=301, headers={"Location": "https://nptel.ac.in/courses"})
        return httpx.Response(status_code=200)

    monkeypatch.setattr(httpx.Client, "head", fake_head)
    monkeypatch.setattr(
        "app.routers.reports.check_threat_feeds",
        lambda _u: {"matched": False, "sources": [], "match_type": None},
    )
    monkeypatch.setattr("app.routers.reports.lookup_ct_certificate_age", lambda _d: None)
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)

    # Unit check: schemeless probes HTTPS cleanly; TLS error falls back to HTTP.
    nptel_intel = analyze_url_intel("onlinecourses.nptel.ac.in/e-learning")
    assert nptel_intel.original_url == "https://onlinecourses.nptel.ac.in/e-learning"
    assert nptel_intel.final_url == "https://onlinecourses.nptel.ac.in/e-learning"

    http_only_intel = analyze_url_intel("http-only.example/portal")
    assert http_only_intel.original_url == "http://http-only.example/portal"

    now = datetime.now(timezone.utc)

    def fake_whois(_db: Any, target: str) -> WhoisResponse:
        root = extract_registered_root(target)
        if root == "net11.cc":
            return WhoisResponse(
                domain=root,
                registrar=None,
                creation_date=None,
                domain_age_days=None,
                status="WHOIS Unavailable / Privacy Protected",
                fetched_at=now,
                cached=False,
            )
        if root == "sbi-kyc-verify.tk":
            return WhoisResponse(
                domain=root,
                registrar="Freenom",
                creation_date=now - timedelta(days=4),
                domain_age_days=4,
                status="OK",
                fetched_at=now,
                cached=False,
            )
        return WhoisResponse(
            domain=root,
            registrar="ERNET India",
            creation_date=now - timedelta(days=4760),
            domain_age_days=4760,
            status="OK",
            fetched_at=now,
            cached=True,
        )

    monkeypatch.setattr("app.routers.reports.lookup_whois", fake_whois)

    user_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(
                client, f"cal-sch-{suffix}@example.com", "StrongPassword123!"
            )
            user_ids.append(uid)

            # 1. Schemeless mature academic path -> normalized to HTTPS -> Low Risk (NOT 100/100 HTTP!)
            nptel_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": "onlinecourses.nptel.ac.in/e-learning"},
                headers=headers,
            )
            assert nptel_res.status_code == 200, nptel_res.text
            assert nptel_res.json()["risk_score"] < 30.0
            assert nptel_res.json()["url_intel"]["original_url"] == "https://onlinecourses.nptel.ac.in/e-learning"

            # 2. Schemeless disposable mirror -> normalized to HTTPS -> Medium+ Risk (>= 30) without 100/100 HTTP spike
            net11_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": "net11.cc"},
                headers=headers,
            )
            assert net11_res.status_code == 200, net11_res.text
            assert 30.0 <= net11_res.json()["risk_score"] < 100.0
            assert net11_res.json()["url_intel"]["original_url"] == "https://net11.cc"

            # 3. Same-domain HTTP->HTTPS upgrade scores final https:// URL instead of locking http=100
            up_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": "http://nptel.ac.in/courses"},
                headers=headers,
            )
            assert up_res.status_code == 200, up_res.text
            assert up_res.json()["url_intel"]["final_url"] == "https://nptel.ac.in/courses"
            assert up_res.json()["risk_score"] < 30.0

            # 4. Explicit unencrypted http phishing URL keeps is_https=False and scores >= 90
            phish_res = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": "http://sbi-kyc-verify.tk/login"},
                headers=headers,
            )
            assert phish_res.status_code == 200, phish_res.text
            assert phish_res.json()["risk_score"] >= 90.0
    finally:
        _cleanup(user_ids)


def test_contradiction_escalation_trusts_layer2_and_handles_gemini_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Raw Layer 1 > 75 escalates clean >= 365d domains to Layer 2 and survives timeouts without 500."""
    suffix = uuid.uuid4().hex[:10]
    _mock_clean_url_intel(monkeypatch)
    monkeypatch.setattr("app.routers.reports.predict_url", lambda _u: {"risk_score": 84, "top_features": []})
    monkeypatch.setattr(
        "app.routers.reports.lookup_whois",
        lambda _db, target: WhoisResponse(
            domain=extract_registered_root(target),
            registrar="ERNET India",
            creation_date=datetime.now(timezone.utc) - timedelta(days=4760),
            domain_age_days=4760,
            status="OK",
            fetched_at=datetime.now(timezone.utc),
            cached=True,
        ),
    )

    escalated_urls: list[str] = []

    def benign_gemini(**kwargs: Any) -> AIVerificationResult:
        escalated_urls.append(kwargs["content"])
        return AIVerificationResult(
            risk_score=11,
            verdict_summary="Official university student login portal on mature domain.",
            signals=[
                {
                    "feature_name": "institutional_domain",
                    "feature_value": "vit.ac.in",
                    "impact_score": -0.7,
                    "description": "Established academic institution domain.",
                },
                {
                    "feature_name": "standard_login_path",
                    "feature_value": "/vtop/login",
                    "impact_score": -0.3,
                    "description": "Routine portal sign-in path.",
                },
            ],
        )

    monkeypatch.setattr("app.routers.reports.verify_with_gemini", benign_gemini)

    user_ids: list[int] = []
    try:
        with TestClient(app) as client:
            uid, headers = _register_and_login(
                client, f"cal-esc-{suffix}@example.com", "StrongPassword123!"
            )
            user_ids.append(uid)

            # 1. Contradiction (> 75 vs 4760d clean infra): strict monotonic rule prevents Gemini alone
            # from lowering 84 -> 11; deterministic WHOIS established discount (-35) applies cleanly -> 49.
            res_ok = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": "https://vtop.vit.ac.in/vtop/login"},
                headers=headers,
            )
            assert res_ok.status_code == 200, res_ok.text
            assert "https://vtop.vit.ac.in/vtop/login" in escalated_urls
            assert res_ok.json()["risk_score"] == 49.0
            assert any(
                f["feature_name"] == "domain_age_established" for f in res_ok.json()["risk_features"]
            )

            # 2. Gemini HTTP timeout on high-score contradiction degrades silently without 500
            monkeypatch.setenv("GEMINI_API_KEY", "mock-key-for-timeout")
            from app.services.ai_verifier import verify_with_gemini as real_verify

            monkeypatch.setattr("app.routers.reports.verify_with_gemini", real_verify)
            real_post = httpx.Client.post
            monkeypatch.setattr(
                httpx.Client,
                "post",
                lambda self, url, **kwargs: (
                    (_ for _ in ()).throw(httpx.ReadTimeout("Simulated Gemini timeout"))
                    if "generativelanguage.googleapis.com" in str(url)
                    else real_post(self, url, **kwargs)
                ),
            )
            res_timeout = client.post(
                "/reports/quick-scan",
                json={"channel": "url", "content": "https://vtop.vit.ac.in/vtop/login"},
                headers=headers,
            )
            assert res_timeout.status_code == 200
            assert res_timeout.json()["risk_score"] == 49.0  # 84 - 35 established discount
            assert any(
                f["feature_name"] == "domain_age_established"
                for f in res_timeout.json()["risk_features"]
            )
    finally:
        _cleanup(user_ids)
