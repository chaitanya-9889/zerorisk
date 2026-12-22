"""Offline mocked tests for safe redirect unwrapping, SSRF guard, Punycode, and brand lookalikes."""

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
from app.services.url_intel import analyze_url_intel, inspect_domain_spoofing


def _fake_addrinfo(ip: str) -> list[tuple[Any, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]


def _logical_url(url: str, kwargs: dict[str, Any]) -> str:
    """Reconstruct logical URL from IP-pinned request URL + Host header."""
    parsed = urlsplit(str(url))
    headers = kwargs.get("headers") or {}
    host = headers.get("Host") or headers.get("host") or parsed.netloc
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme}://{host}{path}{query}"


def test_multi_hop_redirect_chain_and_shortener(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shortener URL expands across multiple hops with IP-pinned HEAD requests and detects lookalike."""
    monkeypatch.setattr(
        "app.services.url_intel.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: _fake_addrinfo("93.184.216.34"),
    )

    real_head = httpx.Client.head

    def fake_head(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        if "testserver" in str(url):
            return real_head(self, url, **kwargs)
        target = _logical_url(url, kwargs)
        if target == "https://bit.ly/3fake":
            return httpx.Response(
                status_code=301,
                headers={"Location": "https://track.mid-link.example/go"},
            )
        if target == "https://track.mid-link.example/go":
            return httpx.Response(
                status_code=302,
                headers={"Location": "https://paypa1-secure-update.xyz/login"},
            )
        if target == "https://paypa1-secure-update.xyz/login":
            return httpx.Response(status_code=200)
        raise AssertionError(f"Unexpected URL requested: {target}")

    monkeypatch.setattr(httpx.Client, "head", fake_head)

    result = analyze_url_intel("https://bit.ly/3fake")
    assert result.original_url == "https://bit.ly/3fake"
    assert result.final_url == "https://paypa1-secure-update.xyz/login"
    assert result.redirect_count == 2
    assert result.is_shortener is True
    assert result.trace_status == "ok"
    assert result.hop_chain == [
        {"url": "https://bit.ly/3fake", "status_code": 301, "redirect_type": "http_3xx"},
        {"url": "https://track.mid-link.example/go", "status_code": 302, "redirect_type": "http_3xx"},
        {"url": "https://paypa1-secure-update.xyz/login", "status_code": 200, "redirect_type": None},
    ]
    assert "paypal" in result.lookalike_brands


def test_max_hops_reached_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    """Redirect tracer caps cleanly at 5 hops and returns max_hops_reached."""
    monkeypatch.setattr(
        "app.services.url_intel.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: _fake_addrinfo("93.184.216.34"),
    )

    real_head = httpx.Client.head
    counter = 0

    def infinite_redirects(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        nonlocal counter
        if "testserver" in str(url):
            return real_head(self, url, **kwargs)
        counter += 1
        return httpx.Response(
            status_code=302,
            headers={"Location": f"https://hop{counter}.example/next"},
        )

    monkeypatch.setattr(httpx.Client, "head", infinite_redirects)

    result = analyze_url_intel("https://hop0.example/start")
    assert result.trace_status == "max_hops_reached"
    assert len(result.hop_chain) == 5
    assert result.redirect_count == 5


def test_ssrf_blocks_private_ips_schemes_and_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    """SSRF guard blocks private/loopback/link-local targets, non-HTTP schemes, and unsafe hops."""
    head_calls: list[str] = []
    real_head = httpx.Client.head

    def tracking_head(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        if "testserver" in str(url):
            return real_head(self, url, **kwargs)
        target = _logical_url(url, kwargs)
        head_calls.append(target)
        if target == "https://bit.ly/ssrf-hop":
            return httpx.Response(
                status_code=302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        return httpx.Response(status_code=200)

    monkeypatch.setattr(httpx.Client, "head", tracking_head)
    monkeypatch.setattr(
        "app.services.url_intel.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: _fake_addrinfo(
            "10.0.0.15" if host == "internal-rebind.example" else "93.184.216.34"
        ),
    )

    direct_blocked = [
        "http://127.0.0.1/admin",
        "http://10.0.0.1/secret",
        "http://172.16.0.5/",
        "http://192.168.1.10/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8000/",
        "http://localhost:8000/health",
        "http://internal-rebind.example/config",
        "file:///etc/passwd",
        "ftp://example.com/file",
    ]
    for target in direct_blocked:
        res = analyze_url_intel(target)
        assert res.trace_status == "blocked_private_ip", f"Expected block for {target}"
        assert res.hop_chain == []

    assert head_calls == []

    # Hop 1 is allowed public URL, Hop 2 targets metadata IP -> blocked before second request.
    hop_blocked = analyze_url_intel("https://bit.ly/ssrf-hop")
    assert head_calls == ["https://bit.ly/ssrf-hop"]
    assert hop_blocked.trace_status == "blocked_private_ip"
    assert hop_blocked.final_url == "http://169.254.169.254/latest/meta-data/"
    assert hop_blocked.redirect_count == 1
    assert hop_blocked.is_shortener is True


def test_timeout_and_dns_unreachable_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Timeouts and DNS resolution failures degrade cleanly without throwing exceptions."""
    monkeypatch.setattr(
        "app.services.url_intel.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: _fake_addrinfo("93.184.216.34"),
    )

    def raise_timeout(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        raise httpx.ReadTimeout("Simulated slow server")

    monkeypatch.setattr(httpx.Client, "head", raise_timeout)
    timed_out = analyze_url_intel("https://slow-host.example/login")
    assert timed_out.trace_status == "timeout"
    assert timed_out.hop_chain == []

    def raise_dns(host: str, port: int, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        raise socket.gaierror("NXDOMAIN")

    monkeypatch.setattr("app.services.url_intel.socket.getaddrinfo", raise_dns)
    unreachable = analyze_url_intel("https://nonexistent-host.example/login")
    assert unreachable.trace_status == "unreachable"
    assert unreachable.hop_chain == []


def test_punycode_homograph_and_brand_lookalikes() -> None:
    """Detect Punycode/homographs, leetspeak, hyphen-stuffed domains, and typosquats."""
    puny = inspect_domain_spoofing("https://xn--pple-43d.com/verify-account")
    assert puny.has_punycode is True
    assert puny.has_mixed_script is True
    assert puny.decoded_domain is not None
    assert "pple.com" in puny.decoded_domain
    assert "apple" in puny.lookalike_brands

    sbi = inspect_domain_spoofing("https://sbi-kyc-verify.xyz/update")
    assert "sbi" in sbi.lookalike_brands

    leetspeak_pp = inspect_domain_spoofing("https://paypa1-secure-update.xyz/login")
    assert "paypal" in leetspeak_pp.lookalike_brands

    rn_amazon = inspect_domain_spoofing("https://arnazon-security.com/auth")
    assert "amazon" in rn_amazon.lookalike_brands

    ms_typo = inspect_domain_spoofing("https://micr0soft-support.xyz")
    assert "microsoft" in ms_typo.lookalike_brands

    google_typo = inspect_domain_spoofing("https://g00g1e-auth.online")
    assert "google" in google_typo.lookalike_brands

    github_typo = inspect_domain_spoofing("https://githbu.com/login")
    assert "github" in github_typo.lookalike_brands

    for domain, expected_brand in (
        ("https://appleid.xyz/auth", "apple"),
        ("https://applesupport.xyz/help", "apple"),
        ("https://appple.com/login", "apple"),
        ("https://apple2026.xyz/verify", "apple"),
        ("https://sbi_kyc_update.xyz/", "sbi"),
        ("https://sbikyc.xyz/", "sbi"),
        ("https://paypallogin.xyz/", "paypal"),
        ("https://hdfcnetbanking.xyz/", "hdfc"),
        ("https://amazonsupport.xyz/", "amazon"),
    ):
        affix_insp = inspect_domain_spoofing(domain)
        assert expected_brand in affix_insp.lookalike_brands, f"Missed {expected_brand} on {domain}"


def test_zero_false_positives_on_official_and_benign_domains() -> None:
    """Official allowlisted root domains and unrelated English domains must never be flagged."""
    safe_urls = [
        "https://www.google.com",
        "https://accounts.google.com/signin",
        "https://github.com/login",
        "https://docs.gitlab.com/ee/user/",
        "https://www.hdfcbank.com/personal/pay",
        "https://www.hdfc.bank.in/ways-to-bank/digital-banking/online-banking",
        "https://www.icici.bank.in/personal-banking/ways-to-bank/net-banking",
        "https://www.axis.bank.in/bank-smart/internet-banking?tab=overview&lang=en",
        "https://sbi.bank.in/missing.html",
        "https://yonoretail.sbi.bank.in/registration/welcome",
        "https://retail.onlinesbi.sbi/",
        "https://sbi.co.in/",
        "https://www.amazon.in/gp/cart",
        "https://uidai.gov.in/",
        "https://www.irctc.co.in/",
        "https://www.taxis.com/",
        "https://www.pineapple.com/",
        "https://www.snapple.com/",
        "https://www.grapple.com/",
    ]
    for url in safe_urls:
        insp = inspect_domain_spoofing(url)
        assert insp.has_punycode is False, f"Unexpected punycode on {url}"
        assert insp.has_mixed_script is False, f"Unexpected mixed script on {url}"
        assert insp.lookalike_brands == [], f"False positive on {url}: {insp.lookalike_brands}"

    # Non-official lookalike under .bank.in must still be caught.
    spoof_bank_in = inspect_domain_spoofing("https://sbi-kyc-fake.bank.in/login")
    assert spoof_bank_in.registered_root == "sbi-kyc-fake.bank.in"
    assert "sbi" in spoof_bank_in.lookalike_brands


def test_submit_url_persists_intel_and_reconstructs_on_get(monkeypatch: pytest.MonkeyPatch) -> None:
    """POST /reports/submit traces redirects, scores final URL + WHOIS, and GET reconstructs url_intel."""
    suffix = uuid.uuid4().hex[:10]
    short_url = f"https://bit.ly/zr-{suffix}"
    final_domain = f"paypa1-secure-{suffix}.xyz"
    final_url = f"https://{final_domain}/login"

    monkeypatch.setattr(
        "app.services.url_intel.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: _fake_addrinfo("93.184.216.34"),
    )

    real_head = httpx.Client.head

    def fake_head(self: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        if "testserver" in str(url):
            return real_head(self, url, **kwargs)
        target = _logical_url(url, kwargs)
        if target == short_url:
            return httpx.Response(status_code=301, headers={"Location": final_url})
        if target == final_url:
            return httpx.Response(status_code=200)
        return httpx.Response(status_code=200)

    monkeypatch.setattr(httpx.Client, "head", fake_head)
    monkeypatch.setattr(
        "app.services.whois_service.whois.whois",
        lambda domain: {
            "domain_name": domain,
            "registrar": "Test Registrar",
            "creation_date": datetime.now(timezone.utc) - timedelta(days=3),
        },
    )
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)
    monkeypatch.setattr(
        "app.routers.reports.check_threat_feeds",
        lambda _url: {"matched": False, "sources": [], "match_type": None},
    )
    monkeypatch.setattr("app.routers.reports.lookup_ct_certificate_age", lambda _domain: None)

    user_ids: list[int] = []
    report_ids: list[int] = []
    try:
        with TestClient(app) as client:
            email = f"urlintel-{suffix}@example.com"
            password = "StrongPassword123!"
            reg = client.post("/auth/register", json={"email": email, "password": password})
            assert reg.status_code == 201, reg.text
            user_ids.append(reg.json()["id"])

            login = client.post("/auth/login", json={"email": email, "password": password})
            assert login.status_code == 200, login.text
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

            submit_res = client.post(
                "/reports/submit",
                json={"channel": "url", "content": short_url},
                headers=headers,
            )
            assert submit_res.status_code == 201, submit_res.text
            body = submit_res.json()
            report_ids.append(body["id"])

            assert body["risk_score"] >= 80
            assert body["whois"]["domain"] == final_domain
            assert body["url_intel"] is not None
            assert body["url_intel"]["original_url"] == short_url
            assert body["url_intel"]["final_url"] == final_url
            assert body["url_intel"]["redirect_count"] == 1
            assert body["url_intel"]["is_shortener"] is True
            assert "paypal" in body["url_intel"]["lookalike_brands"]

            get_res = client.get(f"/reports/{body['id']}", headers=headers)
            assert get_res.status_code == 200, get_res.text
            reconstructed = get_res.json()["url_intel"]
            assert reconstructed is not None
            assert reconstructed["original_url"] == short_url
            assert reconstructed["final_url"] == final_url
            assert reconstructed["redirect_count"] == 1
            assert reconstructed["is_shortener"] is True
            assert len(reconstructed["hop_chain"]) == 2
            assert "paypal" in reconstructed["lookalike_brands"]
            assert get_res.json()["whois"]["domain"] == final_domain
    finally:
        with SessionLocal() as db:
            if report_ids:
                db.execute(delete(ReviewLog).where(ReviewLog.report_id.in_(report_ids)))
                db.execute(delete(RiskFeature).where(RiskFeature.report_id.in_(report_ids)))
                db.execute(delete(Report).where(Report.id.in_(report_ids)))
            db.execute(delete(WhoisData).where(WhoisData.domain == final_domain))
            if user_ids:
                db.execute(delete(User).where(User.id.in_(user_ids)))
            db.commit()
