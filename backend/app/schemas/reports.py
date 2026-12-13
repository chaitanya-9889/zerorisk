"""Schemas for report submission, explainable risk cards, feed, and analyst review."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..models import ReportChannel, ReportStatus
from .whois import WhoisResponse


class UrlHopResponse(BaseModel):
    """Single HTTP redirect hop recorded during safe HEAD-only unwrapping."""

    url: str
    status_code: int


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


class ReportDetailResponse(ReportSummaryResponse):
    """Full Explainable Risk Card including WHOIS enrichment, URL intel, and audit logs."""

    whois: WhoisResponse | None = None
    url_intel: UrlIntelResponse | None = None
    review_logs: list[ReviewLogResponse] = []


class ReportListResponse(BaseModel):
    """Paginated list of reports."""

    items: list[ReportSummaryResponse]
    total: int
    limit: int
    offset: int


class ReportStatusUpdateRequest(BaseModel):
    """Analyst state-transition payload."""

    new_status: ReportStatus
    notes: str | None = Field(default=None, max_length=2000)

    @field_validator("notes")
    @classmethod
    def clean_notes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None
