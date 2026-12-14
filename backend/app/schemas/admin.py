"""Schemas for the Admin analytics dashboard endpoint."""

from __future__ import annotations

from pydantic import BaseModel

from .reports import WaveClusterResponse


class DailyTrendPoint(BaseModel):
    """Single day bucket in the 14-day submission trend."""

    date: str
    total: int
    confirmed: int
    false_positive: int


class VerdictBreakdownPoint(BaseModel):
    """Lifecycle status count and percentage share."""

    status: str
    count: int
    percentage: float


class TrendingVectorPoint(BaseModel):
    """Aggregated high-impact risk signal frequency and average contribution."""

    vector_name: str
    label: str
    count: int
    avg_impact: float


class AdminAnalyticsResponse(BaseModel):
    """Aggregated submission, accuracy, and vector analytics from Neon."""

    total_reports: int
    counts_by_status: dict[str, int]
    counts_by_channel: dict[str, int]
    average_risk_score: float
    confirmed_count: int
    false_positive_count: int
    false_positive_rate: float
    daily_trend: list[DailyTrendPoint]
    reviewed_count: int = 0
    pending_review_count: int = 0
    high_risk_count: int = 0
    verdict_breakdown: list[VerdictBreakdownPoint] = []
    trending_vectors: list[TrendingVectorPoint] = []
    top_waves: list[WaveClusterResponse] = []
