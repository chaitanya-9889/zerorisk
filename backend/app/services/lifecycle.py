"""Strict 5-state report lifecycle transition enforcement and audit logging."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from ..models import Report, ReportChannel, ReportStatus, ReviewLog, User
from ..schemas.reports import ReportDetailResponse, ReportSummaryResponse, UrlIntelResponse, WaveClusterResponse
from ..schemas.whois import WhoisResponse
from .url_intel import reconstruct_url_intel_from_features
from .whois_service import get_cached_whois

# Transitions analysts can trigger via PATCH /reports/{id}/status.
ANALYST_TRANSITIONS: dict[ReportStatus, frozenset[ReportStatus]] = {
    ReportStatus.AUTO_SCORED: frozenset({ReportStatus.UNDER_REVIEW}),
    ReportStatus.UNDER_REVIEW: frozenset({ReportStatus.CONFIRMED, ReportStatus.FALSE_POSITIVE}),
    ReportStatus.SUBMITTED: frozenset(),
    ReportStatus.CONFIRMED: frozenset(),
    ReportStatus.FALSE_POSITIVE: frozenset(),
}


def transition_report_status(
    db: Session,
    report: Report,
    analyst: User,
    new_status: ReportStatus,
    notes: str | None = None,
) -> Report:
    """Validate and apply an analyst state transition while persisting a ReviewLog entry."""
    previous_status = report.status
    allowed_targets = ANALYST_TRANSITIONS.get(previous_status, frozenset())

    if new_status not in allowed_targets:
        if not allowed_targets:
            detail = (
                f"Cannot transition report from terminal or non-reviewable state "
                f"'{previous_status.value}'."
            )
        else:
            allowed_str = ", ".join(sorted(s.value for s in allowed_targets))
            detail = (
                f"Invalid status transition '{previous_status.value}' -> '{new_status.value}'. "
                f"Allowed next state(s): {allowed_str}."
            )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)

    now = datetime.now(timezone.utc)
    report.status = new_status
    report.updated_at = now

    log_entry = ReviewLog(
        report_id=report.id,
        analyst_id=analyst.id,
        previous_status=previous_status,
        new_status=new_status,
        notes=notes,
        reviewed_at=now,
    )
    db.add(log_entry)
    db.commit()
    db.refresh(report)
    return report


def compute_verification_status(channel: ReportChannel, failed_checks: list[str]) -> str:
    """Classify check completeness as complete, partial, or degraded without failing safe."""
    unique_failed = list(dict.fromkeys(failed_checks))
    if not unique_failed:
        return "complete"
    if len(unique_failed) >= 2:
        return "degraded"
    if channel in (ReportChannel.SMS, ReportChannel.EMAIL) and "gemini" in unique_failed:
        return "degraded"
    return "partial"


def extract_verification_from_features(
    channel: ReportChannel,
    risk_features: list[object],
) -> tuple[str, list[str]]:
    """Reconstruct verification_status and failed_checks from persisted RiskFeature rows."""
    failed: list[str] = []
    for feat in risk_features:
        if getattr(feat, "feature_name", "") == "incomplete_verification":
            raw_val = str(getattr(feat, "feature_value", "") or "")
            for part in raw_val.split(","):
                cleaned = part.strip()
                if cleaned and cleaned not in failed:
                    failed.append(cleaned)
    return compute_verification_status(channel, failed), failed


def build_report_detail_response(
    db: Session,
    report: Report,
    whois_resp: WhoisResponse | None = None,
    url_intel: UrlIntelResponse | None = None,
    wave_cluster: WaveClusterResponse | None = None,
) -> ReportDetailResponse:
    """Serialize a Report with risk_features, review_logs, cached WHOIS, URL intel, and wave info."""
    resolved_url_intel = url_intel
    if resolved_url_intel is None and report.channel in (ReportChannel.URL, ReportChannel.IMAGE):
        resolved_url_intel = reconstruct_url_intel_from_features(
            report.content,
            report.risk_features,
            is_image_channel=(report.channel == ReportChannel.IMAGE),
        )

    resolved_whois = whois_resp
    if resolved_whois is None and report.channel == ReportChannel.URL:
        whois_target = (
            resolved_url_intel.final_url
            if (
                resolved_url_intel is not None
                and resolved_url_intel.final_url
                and resolved_url_intel.trace_status != "blocked_private_ip"
            )
            else report.content
        )
        resolved_whois = get_cached_whois(db, whois_target)

    verification_status, failed_checks = extract_verification_from_features(
        report.channel, report.risk_features
    )
    summary = ReportSummaryResponse.model_validate(report)
    summary_data = summary.model_dump()
    if summary_data.get("risk_features"):
        summary_data["risk_features"] = sorted(
            summary_data["risk_features"],
            key=lambda feat: 1 if feat["feature_name"] == "incomplete_verification" else 0,
        )
    if wave_cluster is not None:
        summary_data["wave_cluster"] = wave_cluster
    return ReportDetailResponse(
        **summary_data,
        whois=resolved_whois,
        url_intel=resolved_url_intel,
        review_logs=report.review_logs,
        verification_status=verification_status,
        failed_checks=failed_checks,
    )
