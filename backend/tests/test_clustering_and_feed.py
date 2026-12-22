"""Offline unit and API integration tests for wave clustering, analyst queue, and public feed."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from app.database import SessionLocal
from app.main import app
from app.models import Report, ReportChannel, ReportStatus, ReviewLog, RiskFeature, User, UserRole
from app.services.clustering import attach_wave_clusters
from app.services.pii_masker import extract_pii_hashes, mask_pii


@dataclass
class _MockFeature:
    feature_name: str
    feature_value: str
    impact_score: float = 0.5
    description: str = ""


@dataclass
class _MockReport:
    id: int
    channel: ReportChannel
    content: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    risk_features: list[_MockFeature] = field(default_factory=list)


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


def _cleanup(user_ids: list[int], report_ids: list[int]) -> None:
    with SessionLocal() as db:
        if report_ids:
            db.execute(delete(ReviewLog).where(ReviewLog.report_id.in_(report_ids)))
            db.execute(delete(RiskFeature).where(RiskFeature.report_id.in_(report_ids)))
            db.execute(delete(Report).where(Report.id.in_(report_ids)))
        if user_ids:
            db.execute(delete(User).where(User.id.in_(user_ids)))
        db.commit()


def test_clustering_domain_upi_contact_text_and_unrelated() -> None:
    """Pure unit tests for normalized root domain, UPI/mobile, text similarity, and singletons."""
    now = datetime.now(timezone.utc)
    r1 = _MockReport(
        id=1,
        channel=ReportChannel.URL,
        content="https://sub.evil-kyc-portal.xyz/login",
        created_at=now - timedelta(minutes=10),
    )
    r2 = _MockReport(
        id=2,
        channel=ReportChannel.URL,
        content="https://bit.ly/short-lure",
        created_at=now - timedelta(minutes=5),
        risk_features=[
            _MockFeature(
                feature_name="url_redirect_chain",
                feature_value="1 hop(s) [ok]",
                description="Redirect trace [ok] final=http://www.evil-kyc-portal.xyz:8080/pay: https://bit.ly/short-lure (301) -> http://www.evil-kyc-portal.xyz:8080/pay (200)",
            )
        ],
    )
    r3 = _MockReport(
        id=3,
        channel=ReportChannel.SMS,
        content="Pay Rs 50 verification fee to verify@ybl immediately",
        created_at=now - timedelta(minutes=4),
    )
    r4 = _MockReport(
        id=4,
        channel=ReportChannel.IMAGE,
        content="[Image/QR Scan - qr_code] UPI QR (VPA: verify@ybl) | Links: upi://pay?pa=verify@ybl",
        created_at=now - timedelta(minutes=3),
    )
    r5 = _MockReport(
        id=5,
        channel=ReportChannel.SMS,
        content="Urgent electricity disconnection tonight, call +91 98765 43210 now",
    )
    r6 = _MockReport(
        id=6,
        channel=ReportChannel.SMS,
        content="Your power meter update pending please call 9876543210 immediately",
    )
    r7 = _MockReport(
        id=7,
        channel=ReportChannel.SMS,
        content="Dear customer your bank KYC verification expired today please share OTP immediately to prevent account suspension",
    )
    r8 = _MockReport(
        id=8,
        channel=ReportChannel.SMS,
        content="Dear customer your bank KYC verification expired now please share OTP urgently to prevent account suspension",
    )
    r9 = _MockReport(
        id=9,
        channel=ReportChannel.EMAIL,
        content="Weekly security digest newsletter from support@gmail.com about patching servers",
    )

    corpus = [r1, r2, r3, r4, r5, r6, r7, r8, r9]
    clusters = attach_wave_clusters(corpus, corpus)

    assert clusters[1].cluster_key == "domain:evil-kyc-portal.xyz"
    assert clusters[1].cluster_type == "domain"
    assert clusters[1].match_count == 2
    assert clusters[1].is_active_wave is True
    assert clusters[1].label == "Active Wave — Seen 2 Times"
    assert clusters[2].cluster_key == clusters[1].cluster_key

    assert clusters[3].cluster_key == "upi:verify@ybl"
    assert clusters[3].cluster_type == "upi"
    assert clusters[3].match_count == 2
    assert clusters[4].cluster_key == clusters[3].cluster_key

    assert clusters[5].cluster_key == "contact:+91-9876543210"
    assert clusters[5].cluster_type == "contact"
    assert clusters[5].match_count == 2
    assert clusters[6].cluster_key == clusters[5].cluster_key

    assert clusters[7].cluster_type == "text_similarity"
    assert clusters[7].is_active_wave is True
    assert clusters[7].match_count == 2
    assert clusters[8].cluster_key == clusters[7].cluster_key

    assert clusters[9].is_active_wave is False
    assert clusters[9].match_count == 1
    assert clusters[9].label is None


def test_analyst_queue_lifecycle_and_public_feed_wave_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify /analyst/queue RBAC + filters, strict lifecycle audit, and Confirmed-only /reports/feed waves."""
    suffix = uuid.uuid4().hex[:10]
    password = "StrongPassword123!"
    monkeypatch.setattr("app.routers.reports.verify_with_gemini", lambda **_: None)
    monkeypatch.setattr("app.routers.reports.predict_text", lambda _t: {
        "risk_score": 88,
        "top_features": [
            {
                "feature_name": "kyc_lure",
                "feature_value": "True",
                "impact_score": 0.85,
                "description": "Contains urgent KYC lure phrasing.",
            }
        ],
    })

    user_ids: list[int] = []
    report_ids: list[int] = []

    try:
        with TestClient(app) as client:
            u_id, user_hdr = _register_and_login(client, f"u-{suffix}@example.com", password, "User")
            u2_id, user2_hdr = _register_and_login(client, f"u2-{suffix}@example.com", password, "User")
            a_id, analyst_hdr = _register_and_login(
                client, f"a-{suffix}@example.com", password, "Analyst"
            )
            ad_id, admin_hdr = _register_and_login(
                client, f"ad-{suffix}@example.com", password, "Admin"
            )
            user_ids.extend([u_id, u2_id, a_id, ad_id])

            # RBAC: User gets 403, Analyst and Admin get 200.
            assert client.get("/analyst/queue", headers=user_hdr).status_code == 403
            assert client.get("/analyst/queue", headers=analyst_hdr).status_code == 200
            assert client.get("/analyst/queue", headers=admin_hdr).status_code == 200

            shared_vpa = f"scam{suffix}@ybl"
            # Two distinct reporters create SMS reports sharing the same hashed UPI VPA.
            r1 = client.post(
                "/reports/submit",
                json={"channel": "sms", "content": f"URGENT {suffix}: Pay KYC fee to {shared_vpa} now"},
                headers=user_hdr,
            )
            r2 = client.post(
                "/reports/submit",
                json={"channel": "sms", "content": f"FASTag notice {suffix}: Send Rs 10 to {shared_vpa}"},
                headers=user2_hdr,
            )
            assert r1.status_code == 201 and r2.status_code == 201
            r1_id, r2_id = r1.json()["id"], r2.json()["id"]
            report_ids.extend([r1_id, r2_id])

            # Insert a PII-masked image report from a third distinct user with hashed UPI feature.
            raw_img_summary = f"[Image/QR Scan - qr_code] UPI QR (VPA: {shared_vpa}) {suffix}"
            with SessionLocal() as db:
                img_report = Report(
                    user_id=a_id,
                    channel=ReportChannel.IMAGE,
                    content=mask_pii(raw_img_summary)[0],
                    risk_score=92.0,
                    status=ReportStatus.AUTO_SCORED,
                )
                db.add(img_report)
                db.flush()
                db.add(
                    RiskFeature(
                        report_id=img_report.id,
                        feature_name="upi_receive_money_trap",
                        feature_value="[UPI_ID]",
                        impact_score=0.9,
                        description="QR framed as refund lure.",
                    )
                )
                for feat_name, prefixed_hash in extract_pii_hashes(raw_img_summary):
                    db.add(
                        RiskFeature(
                            report_id=img_report.id,
                            feature_name=feat_name,
                            feature_value=prefixed_hash,
                            impact_score=0.0,
                            description="Hashed PII clustering signature.",
                        )
                    )
                db.commit()
                img_id = img_report.id
                report_ids.append(img_id)

            # Queue filters: channel="image", min_risk=90, search, active_waves_only.
            q_img = client.get(
                "/analyst/queue",
                params={"channel": "image", "min_risk": 90, "search": suffix, "active_waves_only": True},
                headers=analyst_hdr,
            )
            assert q_img.status_code == 200, q_img.text
            q_img_items = q_img.json()["items"]
            assert any(item["id"] == img_id for item in q_img_items)
            matched_img = next(item for item in q_img_items if item["id"] == img_id)
            assert matched_img["wave_cluster"]["is_active_wave"] is True
            assert matched_img["wave_cluster"]["match_count"] == 3
            assert matched_img["wave_cluster"]["label"] == "Active Wave — Seen 3 Times"

            # Lifecycle audit: cannot skip Under Review (400).
            skip_res = client.patch(
                f"/reports/{r1_id}/status",
                json={"new_status": "Confirmed", "notes": "Skipping review"},
                headers=analyst_hdr,
            )
            assert skip_res.status_code == 400

            # Transition r1: Auto-scored -> Under Review -> Confirmed.
            claim_r1 = client.patch(
                f"/reports/{r1_id}/status",
                json={"new_status": "Under Review", "notes": "Investigating UPI wave"},
                headers=analyst_hdr,
            )
            assert claim_r1.status_code == 200
            assert claim_r1.json()["status"] == "Under Review"

            confirm_r1 = client.patch(
                f"/reports/{r1_id}/status",
                json={"new_status": "Confirmed", "notes": "Verified UPI scam lure"},
                headers=analyst_hdr,
            )
            assert confirm_r1.status_code == 200
            assert confirm_r1.json()["status"] == "Confirmed"
            assert len(confirm_r1.json()["review_logs"]) == 2
            assert confirm_r1.json()["review_logs"][1]["notes"] == "Verified UPI scam lure"

            # Public feed without auth: ONLY r1 is Confirmed so wave count in public feed must be 1 (not 3).
            feed_single = client.get("/reports/feed", params={"search": suffix})
            assert feed_single.status_code == 200
            feed_items = feed_single.json()["items"]
            assert [it["id"] for it in feed_items] == [r1_id]
            assert feed_items[0]["wave_cluster"]["match_count"] == 1
            assert feed_items[0]["wave_cluster"]["is_active_wave"] is False

            # Confirm the image report too: public feed channel="image" works and wave count becomes 2.
            assert (
                client.patch(
                    f"/reports/{img_id}/status",
                    json={"new_status": "Under Review", "notes": "Claimed QR"},
                    headers=analyst_hdr,
                ).status_code
                == 200
            )
            assert (
                client.patch(
                    f"/reports/{img_id}/status",
                    json={"new_status": "Confirmed", "notes": "Confirmed QR trap"},
                    headers=analyst_hdr,
                ).status_code
                == 200
            )

            feed_img = client.get("/reports/feed", params={"channel": "image", "search": suffix})
            assert feed_img.status_code == 200
            img_feed_items = feed_img.json()["items"]
            assert [it["id"] for it in img_feed_items] == [img_id]
            assert img_feed_items[0]["wave_cluster"]["match_count"] == 2
            assert img_feed_items[0]["wave_cluster"]["is_active_wave"] is True
            assert img_feed_items[0]["wave_cluster"]["label"] == "Active Wave — Seen 2 Times"
            assert any(
                w["cluster_type"] == "upi"
                and w["indicator"] == "Redacted UPI Handle"
                and shared_vpa not in w["indicator"]
                for w in feed_img.json()["top_waves"]
            )

            # Transition r2 to False Positive; ensure it leaves queue and never enters public feed.
            assert (
                client.patch(
                    f"/reports/{r2_id}/status",
                    json={"new_status": "Under Review", "notes": "Reviewing"},
                    headers=analyst_hdr,
                ).status_code
                == 200
            )
            assert (
                client.patch(
                    f"/reports/{r2_id}/status",
                    json={"new_status": "False Positive", "notes": "Marked FP"},
                    headers=analyst_hdr,
                ).status_code
                == 200
            )
            feed_after_fp = client.get("/reports/feed", params={"search": suffix})
            assert {it["id"] for it in feed_after_fp.json()["items"]} == {img_id, r1_id}
    finally:
        _cleanup(user_ids, report_ids)
