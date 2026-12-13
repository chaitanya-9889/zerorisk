"""Analyst review queue and report lifecycle state-transition endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from ..core.security import require_roles
from ..database import get_db
from ..models import Report, ReportChannel, ReportStatus, User, UserRole
from ..schemas.reports import (
    ReportDetailResponse,
    ReportListResponse,
    ReportStatusUpdateRequest,
    ReportSummaryResponse,
)
from ..services.clustering import (
    attach_wave_clusters,
    load_wave_corpus,
    summarize_top_waves,
    to_wave_cluster_response,
)
from ..services.lifecycle import build_report_detail_response, transition_report_status

router = APIRouter(
    tags=["Analyst"],
    dependencies=[Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN))],
)

QUEUE_STATUSES = (ReportStatus.AUTO_SCORED, ReportStatus.UNDER_REVIEW)


@router.get("/analyst/queue", response_model=ReportListResponse)
def get_analyst_queue(
    status_filter: ReportStatus | None = Query(default=None, alias="status"),
    channel: ReportChannel | None = None,
    min_risk: float | None = Query(default=None, ge=0, le=100),
    search: str | None = None,
    active_waves_only: bool = False,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> ReportListResponse:
    """List Auto-scored and Under Review reports for analyst triage with active wave clustering."""
    if status_filter is not None and status_filter not in QUEUE_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Queue status filter must be 'Auto-scored' or 'Under Review'.",
        )

    conditions = [Report.status.in_(QUEUE_STATUSES)]
    if status_filter is not None:
        conditions.append(Report.status == status_filter)
    if channel is not None:
        conditions.append(Report.channel == channel)
    if min_risk is not None:
        conditions.append(Report.risk_score >= min_risk)
    if search and search.strip():
        conditions.append(Report.content.ilike(f"%{search.strip()}%"))

    base_stmt = (
        select(Report)
        .options(selectinload(Report.risk_features))
        .where(*conditions)
        .order_by(Report.risk_score.desc().nullslast(), Report.created_at.desc(), Report.id.desc())
    )
    corpus = load_wave_corpus(db, confirmed_only=False)

    if active_waves_only:
        all_rows = list(db.scalars(base_stmt.limit(500)).all())
        all_clusters = attach_wave_clusters(all_rows, corpus)
        wave_rows = [r for r in all_rows if all_clusters[r.id].is_active_wave]
        total = len(wave_rows)
        rows = wave_rows[offset : offset + limit]
        clusters = {r.id: all_clusters[r.id] for r in rows}
        top_waves = summarize_top_waves(all_clusters)
    else:
        total = int(db.scalar(select(func.count(Report.id)).where(*conditions)) or 0)
        rows = list(db.scalars(base_stmt.offset(offset).limit(limit)).all())
        clusters = attach_wave_clusters(rows, corpus)
        top_waves = summarize_top_waves(clusters)

    items = [
        ReportSummaryResponse.model_validate(r).model_copy(
            update={"wave_cluster": to_wave_cluster_response(clusters[r.id])}
        )
        for r in rows
    ]
    return ReportListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        top_waves=top_waves,
    )


@router.patch("/reports/{report_id}/status", response_model=ReportDetailResponse)
def update_report_status(
    report_id: int,
    payload: ReportStatusUpdateRequest,
    db: Session = Depends(get_db),
    current_analyst: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> ReportDetailResponse:
    """Transition a report through the strict analyst lifecycle and record a review_log."""
    report = db.scalar(
        select(Report)
        .options(selectinload(Report.risk_features), selectinload(Report.review_logs))
        .where(Report.id == report_id)
    )
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    updated = transition_report_status(
        db=db,
        report=report,
        analyst=current_analyst,
        new_status=payload.new_status,
        notes=payload.notes,
    )
    loaded = db.scalar(
        select(Report)
        .options(selectinload(Report.risk_features), selectinload(Report.review_logs))
        .where(Report.id == updated.id)
    )
    assert loaded is not None
    corpus = load_wave_corpus(db, confirmed_only=(loaded.status == ReportStatus.CONFIRMED))
    wave_info = attach_wave_clusters([loaded], corpus).get(loaded.id)
    wave_resp = to_wave_cluster_response(wave_info) if wave_info is not None else None
    return build_report_detail_response(db, loaded, wave_cluster=wave_resp)
