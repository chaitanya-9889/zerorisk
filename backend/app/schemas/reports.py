"""Schemas for report submission, explainable risk cards, feed, and analyst review."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..models import ReportChannel, ReportStatus
from .whois import WhoisResponse


class WaveClusterResponse(BaseModel):
    """Deterministic active scam wave metadata shared across related reports."""

    model_config = ConfigDict(from_attributes=True)

    cluster_key: str
    cluster_type: str
    indicator: str
    match_count: int
    is_active_wave: bool
    label: str | None = None
    latest_seen_at: datetime | None = None


class UrlHopResponse(BaseModel):
    """Single HTTP redirect hop recorded during safe redirect unwrapping."""

    url: str
    status_code: int
    redirect_type: str | None = None


class UrlIntelResponse(BaseModel):
    """Redirect trace and Punycode/brand-lookalike intelligence for URL/image reports."""

    original_url: str
    final_url: str
    redirect_count: int = 0
    hop_chain: list[UrlHopResponse] = []
    is_shortener: bool = False
    trace_status: str = "ok"
    has_punycode: bool = False
    decoded_domain: str | None = None
    has_mixed_script: bool = False
    lookalike_brands: list[str] = []
    lookalike_targets: list[str] = []
    spoofing_signals: list[str] = []


class ReportSubmitRequest(BaseModel):
    """Payload for multi-channel scam/phishing analysis."""

    channel: ReportChannel
    content: str = Field(min_length=1, max_length=20000)
    dom_signals: dict[str, Any] | None = None

    @field_validator("channel")
    @classmethod
    def reject_image_channel_on_json_submit(cls, value: ReportChannel) -> ReportChannel:
        if value == ReportChannel.IMAGE:
            raise ValueError("Image and QR scans must be submitted via POST /reports/submit-image.")
        return value

    @field_validator("content")
    @classmethod
    def reject_blank_content(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Content must not be empty or whitespace.")
        return cleaned

    @field_validator("dom_signals")
    @classmethod
    def validate_dom_signals(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        if len(value) > 32:
            raise ValueError("dom_signals contains too many keys.")
        return value


class RiskFeatureResponse(BaseModel):
    """Single human-readable risk feature contribution."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    feature_name: str
    feature_value: str
    impact_score: float
    description: str


class ReviewLogResponse(BaseModel):
    """Analyst status transition audit entry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    report_id: int
    analyst_id: int
    previous_status: ReportStatus
    new_status: ReportStatus
    notes: str | None = None
    reviewed_at: datetime


class ReportSummaryResponse(BaseModel):
    """Compact report representation for lists, queues, and community feed."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int | None = None
    channel: ReportChannel
    content: str
    risk_score: float | None = None
    status: ReportStatus
    created_at: datetime
    updated_at: datetime
    risk_features: list[RiskFeatureResponse] = []
    wave_cluster: WaveClusterResponse | None = None


class ReportDetailResponse(ReportSummaryResponse):
    """Full Explainable Risk Card including WHOIS enrichment, URL intel, and audit logs."""

    whois: WhoisResponse | None = None
    url_intel: UrlIntelResponse | None = None
    review_logs: list[ReviewLogResponse] = []
    verification_status: Literal["complete", "partial", "degraded"] = "complete"
    failed_checks: list[str] = Field(default_factory=list)


class QuickScanResponse(BaseModel):
    """Stateless quick-scan risk card returned to the Chrome Extension without Neon report insertion."""

    channel: ReportChannel
    content: str
    risk_score: float
    risk_level: str
    risk_features: list[RiskFeatureResponse] = []
    whois: WhoisResponse | None = None
    url_intel: UrlIntelResponse | None = None
    verification_status: Literal["complete", "partial", "degraded"] = "complete"
    failed_checks: list[str] = Field(default_factory=list)


class ReportListResponse(BaseModel):
    """Paginated list of reports with optional active scam wave highlights."""

    items: list[ReportSummaryResponse]
    total: int
    limit: int
    offset: int
    top_waves: list[WaveClusterResponse] = []


class ReportStatusUpdateRequest(BaseModel):
    """Analyst state-transition payload."""

    new_status: ReportStatus
    notes: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="before")
    @classmethod
    def accept_status_alias(cls, data: Any) -> Any:
        if isinstance(data, dict) and "new_status" not in data and "status" in data:
            return {**data, "new_status": data["status"]}
        return data

    @field_validator("notes")
    @classmethod
    def clean_notes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None
