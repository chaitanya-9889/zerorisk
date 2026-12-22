"""Admin analytics aggregation endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from ..core.security import require_roles
from ..database import get_db
from ..models import Report, ReportChannel, ReportStatus, RiskFeature, User, UserRole
from ..schemas.admin import (
    AdminAnalyticsResponse,
    DailyTrendPoint,
    TrendingVectorPoint,
    VerdictBreakdownPoint,
)
from ..schemas.auth import UserResponse, UserRoleUpdateRequest
from ..services.clustering import attach_wave_clusters, load_wave_corpus, summarize_top_waves

router = APIRouter(
    prefix="/admin",
    tags=["Admin"],
    dependencies=[Depends(require_roles(UserRole.ADMIN))],
)

VECTOR_LABELS: dict[str, str] = {
    "url_brand_lookalike": "Brand Lookalike",
    "lookalike_brand": "Brand Lookalike",
    "url_punycode_homograph": "Punycode Homograph",
    "punycode_domain": "Punycode Homograph",
    "is_suspicious_tld": "Suspicious TLD",
    "suspicious_tld": "Suspicious TLD",
    "url_redirect_chain": "Redirect Chain",
    "url_shortener": "URL Shortener",
    "url_ssrf_blocked": "SSRF / Private Target",
    "threat_feed_match": "Threat Feed Match",
    "ct_new_certificate": "Fresh TLS Certificate",
    "rotating_mirror_pattern": "Rotating Mirror Domain",
    "cross_domain_password_form": "Cross-Domain Password Form",
    "hidden_prompt_injection": "Hidden Prompt Injection",
    "suspicious_hidden_iframes": "Hidden Cross-Origin Iframes",
    "context_menu_or_paste_blocked": "Clipboard / Context Blocked",
    "whois_domain_age": "New Domain (<30 Days)",
    "newly_registered_domain": "Newly Registered Domain (<30d)",
    "whois_unavailable_suspicious_tld": "Unverified Suspicious TLD",
    "whois_status": "WHOIS Unavailable / Privacy",
    "phishing_keyword_count": "Phishing Keywords",
    "has_urgency_or_threat": "Urgency / Threat Lure",
    "upi_receive_money_trap": "UPI Receive-Money Trap",
    "is_ip_host": "Raw IP Host",
    "hyphen_count": "Hyphen-Stuffed Domain",
    "subdomain_count": "Deep Subdomain Nesting",
    "url_length": "Long / Obfuscated URL",
    "has_url": "Embedded Link",
    "has_phone_number": "Callback Phone Lure",
    "has_currency_or_amount": "Financial / Amount Lure",
}

VERDICT_STATUS_ORDER: tuple[ReportStatus, ...] = (
    ReportStatus.CONFIRMED,
    ReportStatus.FALSE_POSITIVE,
    ReportStatus.UNDER_REVIEW,
    ReportStatus.AUTO_SCORED,
    ReportStatus.SUBMITTED,
)


def _humanize_vector_name(name: str) -> str:
    if name in VECTOR_LABELS:
        return VECTOR_LABELS[name]
    if name.startswith("term:"):
        return f"Keyword: '{name[5:]}'"
    return name.replace("_", " ").strip().title() or name


@router.get("/analytics", response_model=AdminAnalyticsResponse)
def get_admin_analytics(db: Session = Depends(get_db)) -> AdminAnalyticsResponse:
    """Compute real-time SQL aggregations for the Admin analytics dashboard (<= 3 queries)."""
    day_col = func.date(Report.created_at)
    report_agg_rows = db.execute(
        select(
            Report.status.label("status"),
            Report.channel.label("channel"),
            day_col.label("day"),
            func.count(Report.id).label("cnt"),
            func.count(Report.risk_score).label("scored_cnt"),
            func.coalesce(func.sum(Report.risk_score), 0.0).label("risk_sum"),
            func.sum(case((Report.risk_score >= 70.0, 1), else_=0)).label("high_cnt"),
        ).group_by(Report.status, Report.channel, day_col)
    ).all()

    total_reports = 0
    total_scored_count = 0
    total_risk_sum = 0.0
    high_risk_count = 0
    counts_by_status: dict[str, int] = {st.value: 0 for st in ReportStatus}
    counts_by_channel: dict[str, int] = {ch.value: 0 for ch in ReportChannel}
    trend_map: dict[str, list[int]] = {}

    for row in report_agg_rows:
        cnt = int(row.cnt or 0)
        total_reports += cnt
        total_scored_count += int(row.scored_cnt or 0)
        total_risk_sum += float(row.risk_sum or 0.0)
        high_risk_count += int(row.high_cnt or 0)

        status_key = row.status.value if isinstance(row.status, ReportStatus) else str(row.status)
        channel_key = row.channel.value if isinstance(row.channel, ReportChannel) else str(row.channel)
        counts_by_status[status_key] = counts_by_status.get(status_key, 0) + cnt
        counts_by_channel[channel_key] = counts_by_channel.get(channel_key, 0) + cnt

        if row.day is not None:
            day_str = row.day.isoformat() if hasattr(row.day, "isoformat") else str(row.day)
            bucket = trend_map.get(day_str)
            if bucket is None:
                bucket = [0, 0, 0]
                trend_map[day_str] = bucket
            bucket[0] += cnt
            if status_key == ReportStatus.CONFIRMED.value:
                bucket[1] += cnt
            elif status_key == ReportStatus.FALSE_POSITIVE.value:
                bucket[2] += cnt

    average_risk_score = (
        round(total_risk_sum / total_scored_count, 2) if total_scored_count > 0 else 0.0
    )
    confirmed_count = counts_by_status.get(ReportStatus.CONFIRMED.value, 0)
    false_positive_count = counts_by_status.get(ReportStatus.FALSE_POSITIVE.value, 0)
    reviewed_count = confirmed_count + false_positive_count
    pending_review_count = counts_by_status.get(ReportStatus.AUTO_SCORED.value, 0) + counts_by_status.get(
        ReportStatus.UNDER_REVIEW.value, 0
    )
    false_positive_rate = (
        round(false_positive_count / reviewed_count, 4) if reviewed_count > 0 else 0.0
    )

    verdict_breakdown: list[VerdictBreakdownPoint] = []
    for st in VERDICT_STATUS_ORDER:
        cnt = counts_by_status.get(st.value, 0)
        pct = round((cnt / total_reports) * 100.0, 1) if total_reports > 0 else 0.0
        verdict_breakdown.append(VerdictBreakdownPoint(status=st.value, count=cnt, percentage=pct))

    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=13)
    daily_trend: list[DailyTrendPoint] = []
    for offset_days in range(14):
        day = (start_date + timedelta(days=offset_days)).isoformat()
        day_total, day_confirmed, day_fp = trend_map.get(day, (0, 0, 0))
        daily_trend.append(
            DailyTrendPoint(
                date=day,
                total=day_total,
                confirmed=day_confirmed,
                false_positive=day_fp,
            )
        )

    if total_reports == 0:
        return AdminAnalyticsResponse(
            total_reports=0,
            counts_by_status=counts_by_status,
            counts_by_channel=counts_by_channel,
            average_risk_score=0.0,
            confirmed_count=0,
            false_positive_count=0,
            false_positive_rate=0.0,
            daily_trend=daily_trend,
            reviewed_count=0,
            pending_review_count=0,
            high_risk_count=0,
            verdict_breakdown=verdict_breakdown,
            trending_vectors=[],
            top_waves=[],
        )

    vector_rows = db.execute(
        select(
            RiskFeature.feature_name,
            func.count(RiskFeature.id).label("cnt"),
            func.avg(RiskFeature.impact_score).label("avg_imp"),
        )
        .where(
            RiskFeature.impact_score > 0.0,
            RiskFeature.feature_name != "ai_semantic_verdict",
        )
        .group_by(RiskFeature.feature_name)
        .order_by(func.count(RiskFeature.id).desc(), func.avg(RiskFeature.impact_score).desc())
        .limit(8)
    ).all()

    trending_vectors = [
        TrendingVectorPoint(
            vector_name=str(row.feature_name),
            label=_humanize_vector_name(str(row.feature_name)),
            count=int(row.cnt or 0),
            avg_impact=round(float(row.avg_imp or 0.0), 4),
        )
        for row in vector_rows
    ]

    wave_corpus = load_wave_corpus(db, confirmed_only=False)
    wave_clusters = attach_wave_clusters(wave_corpus, wave_corpus)
    top_waves = summarize_top_waves(wave_clusters, limit=5)

    return AdminAnalyticsResponse(
        total_reports=total_reports,
        counts_by_status=counts_by_status,
        counts_by_channel=counts_by_channel,
        average_risk_score=average_risk_score,
        confirmed_count=confirmed_count,
        false_positive_count=false_positive_count,
        false_positive_rate=false_positive_rate,
        daily_trend=daily_trend,
        reviewed_count=reviewed_count,
        pending_review_count=pending_review_count,
        high_risk_count=high_risk_count,
        verdict_breakdown=verdict_breakdown,
        trending_vectors=trending_vectors,
        top_waves=top_waves,
    )


@router.patch("/users/{user_id}/role", response_model=UserResponse)
def update_user_role(
    user_id: int,
    payload: UserRoleUpdateRequest,
    db: Session = Depends(get_db),
) -> User:
    """Promote or reassign an existing user's RBAC role (Admin only)."""
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    user.role = payload.role
    db.commit()
    db.refresh(user)
    return user
