"""Multi-channel report submission, user history, community feed, and report detail endpoints."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

REPO_ROOT = str(Path(__file__).resolve().parents[3])
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ml.predictor import predict_text, predict_url  # noqa: E402

from ..core.security import get_current_user  # noqa: E402
from ..database import get_db  # noqa: E402
from ..models import Report, ReportChannel, ReportStatus, RiskFeature, User, UserRole  # noqa: E402
from ..schemas.reports import (  # noqa: E402
    QuickScanResponse,
    ReportDetailResponse,
    ReportListResponse,
    ReportSubmitRequest,
    ReportSummaryResponse,
    RiskFeatureResponse,
    UrlIntelResponse,
)
from ..schemas.whois import WhoisResponse  # noqa: E402
from ..services.ai_verifier import (  # noqa: E402
    AIVerificationResult,
    GeminiServiceUnavailableError,
    ImageVerificationResult,
    verify_image_with_gemini,
    verify_with_gemini,
)
from ..services.clustering import (  # noqa: E402
    attach_wave_clusters,
    load_wave_corpus,
    summarize_top_waves,
    to_wave_cluster_response,
)
from ..services.lifecycle import build_report_detail_response  # noqa: E402
from ..services.qr_decoder import decode_qr_payloads  # noqa: E402
from ..services.url_intel import (  # noqa: E402
    UrlIntelResult,
    analyze_url_intel,
    build_url_intel_feature_dicts,
    compute_url_intel_floor_score,
    to_url_intel_response,
)
from ..services.whois_service import FALLBACK_STATUS, lookup_whois  # noqa: E402

router = APIRouter(prefix="/reports", tags=["Reports"])

URL_AMBIGUOUS_LOW = 25
URL_AMBIGUOUS_HIGH = 75
ALLOWED_IMAGE_MIME_TYPES: frozenset[str] = frozenset({"image/png", "image/jpeg", "image/webp"})
MAX_IMAGE_UPLOAD_BYTES = 5 * 1024 * 1024
IMAGE_READ_CHUNK_BYTES = 64 * 1024


def _should_invoke_layer2(channel: ReportChannel, layer1_score: int) -> bool:
    """Run Layer 2 semantic verification on all SMS/email reports and ambiguous URLs."""
    if channel in (ReportChannel.SMS, ReportChannel.EMAIL):
        return True
    return URL_AMBIGUOUS_LOW <= layer1_score <= URL_AMBIGUOUS_HIGH


def _compute_hybrid_score(layer1_score: int, ai_result: AIVerificationResult | None) -> float:
    """Use Gemini's clear intent verdict when decisive; blend when Gemini is mid-band."""
    if ai_result is None:
        return float(layer1_score)
    if ai_result.risk_score < 30 or ai_result.risk_score >= 70:
        return float(ai_result.risk_score)
    return float(round(0.7 * ai_result.risk_score + 0.3 * layer1_score))


def _analyze_url_with_redirects(raw_url: str) -> tuple[int, list[dict], UrlIntelResult]:
    """Run safe redirect unwrapping, Punycode/lookalike inspection, and Layer 1 URL ML scoring."""
    intel = analyze_url_intel(raw_url)
    orig_pred = predict_url(raw_url)
    best_score = int(orig_pred["risk_score"])
    best_features = list(orig_pred["top_features"])

    if (
        intel.final_url
        and intel.final_url != intel.original_url
        and intel.trace_status != "blocked_private_ip"
    ):
        try:
            final_pred = predict_url(intel.final_url)
            final_score = int(final_pred["risk_score"])
            if final_score > best_score:
                best_score = final_score
                best_features = list(final_pred["top_features"])
        except ValueError:
            pass

    return best_score, best_features, intel


def _build_report_features(
    report_id: int | None,
    layer1_features: list[dict],
    ai_result: AIVerificationResult | ImageVerificationResult | None,
    whois_feature: RiskFeature | None,
    url_intel_features: list[dict] | None = None,
) -> list[RiskFeature]:
    """Assemble persisted RiskFeature rows combining Layer 2 semantics, URL intel, Layer 1 ML, and WHOIS."""
    rows: list[RiskFeature] = []

    if ai_result is not None:
        raw_verdict_impact = round((ai_result.risk_score - 50) / 50.0, 4)
        if ai_result.risk_score >= 50:
            verdict_impact = max(0.1, min(1.0, raw_verdict_impact))
        else:
            verdict_impact = min(-0.1, max(-1.0, raw_verdict_impact))
        rows.append(
            RiskFeature(
                feature_name="ai_semantic_verdict",
                feature_value=f"Layer 2 ({ai_result.risk_score}/100)",
                impact_score=verdict_impact,
                description=ai_result.verdict_summary,
            )
        )
        for sig in ai_result.signals:
            clamped_sig_impact = max(-1.0, min(1.0, round(float(sig["impact_score"]), 4)))
            rows.append(
                RiskFeature(
                    feature_name=sig["feature_name"][:120],
                    feature_value=sig["feature_value"][:255],
                    impact_score=clamped_sig_impact,
                    description=sig["description"],
                )
            )
        layer1_cap = 2
    else:
        layer1_cap = len(layer1_features)

    for item in (url_intel_features or []):
        rows.append(
            RiskFeature(
                feature_name=str(item["feature_name"])[:120],
                feature_value=str(item["feature_value"])[:255],
                impact_score=float(item["impact_score"]),
                description=str(item["description"]),
            )
        )

    for item in layer1_features[:layer1_cap]:
        rows.append(
            RiskFeature(
                feature_name=str(item["feature_name"])[:120],
                feature_value=str(item["feature_value"])[:255],
                impact_score=float(item["impact_score"]),
                description=str(item["description"]),
            )
        )

    if whois_feature is not None:
        rows.append(whois_feature)

    if report_id is not None:
        for row in rows:
            row.report_id = report_id

    return rows


def _build_whois_feature(whois_resp: WhoisResponse | None) -> RiskFeature | None:
    """Create an explainable RiskFeature when a URL domain is newly registered or WHOIS fails."""
    if whois_resp is None:
        return RiskFeature(
            feature_name="whois_status",
            feature_value=FALLBACK_STATUS,
            impact_score=0.35,
            description="WHOIS lookup could not verify domain registration details.",
        )

    if whois_resp.domain_age_days is not None and whois_resp.domain_age_days < 30:
        return RiskFeature(
            feature_name="whois_domain_age",
            feature_value=f"{whois_resp.domain_age_days} days",
            impact_score=0.85,
            description=(
                f"Domain '{whois_resp.domain}' was registered {whois_resp.domain_age_days} "
                f"day(s) ago (under 30 days)."
            ),
        )

    if whois_resp.status == FALLBACK_STATUS or whois_resp.domain_age_days is None:
        return RiskFeature(
            feature_name="whois_status",
            feature_value=FALLBACK_STATUS,
            impact_score=0.35,
            description=f"WHOIS data for '{whois_resp.domain}' is unavailable or privacy-protected.",
        )

    return None


def _run_text_or_url_pipeline(
    db: Session,
    channel: ReportChannel,
    content: str,
) -> tuple[float, list[RiskFeature], WhoisResponse | None, UrlIntelResult | None]:
    """Run Layer 1 ML, URL redirect/spoofing intel, cached WHOIS, and optional Layer 2 Gemini."""
    url_intel_result: UrlIntelResult | None = None
    url_intel_features: list[dict] = []

    if channel == ReportChannel.URL:
        layer1_score, layer1_features, url_intel_result = _analyze_url_with_redirects(content)
        url_intel_features = build_url_intel_feature_dicts(url_intel_result)
        whois_target = (
            url_intel_result.final_url
            if (
                url_intel_result.final_url
                and url_intel_result.final_url != url_intel_result.original_url
                and url_intel_result.trace_status != "blocked_private_ip"
            )
            else content
        )
        if (
            url_intel_result.trace_status == "blocked_private_ip"
            and url_intel_result.final_url == url_intel_result.original_url
        ):
            whois_resp = None
        else:
            try:
                whois_resp = lookup_whois(db, whois_target)
            except ValueError:
                whois_resp = None
    else:
        prediction = predict_text(content)
        layer1_score = int(prediction["risk_score"])
        layer1_features = list(prediction["top_features"])
        whois_resp = None

    ai_result: AIVerificationResult | None = None
    if _should_invoke_layer2(channel, layer1_score):
        if channel == ReportChannel.URL:
            ai_result = verify_with_gemini(
                channel=channel.value,
                content=content,
                layer1_score=layer1_score,
                layer1_features=layer1_features,
                whois_resp=whois_resp,
                url_intel=url_intel_result,
            )
        else:
            ai_result = verify_with_gemini(
                channel=channel.value,
                content=content,
            )

    whois_feature = _build_whois_feature(whois_resp) if channel == ReportChannel.URL else None
    features = _build_report_features(
        report_id=None,
        layer1_features=layer1_features,
        ai_result=ai_result,
        whois_feature=whois_feature,
        url_intel_features=url_intel_features,
    )

    final_score = _compute_hybrid_score(layer1_score, ai_result)
    if url_intel_result is not None:
        final_score = max(final_score, float(compute_url_intel_floor_score(url_intel_result)))

    return final_score, features, whois_resp, url_intel_result


def _compute_risk_level(risk_score: float) -> str:
    if risk_score >= 70.0:
        return "High"
    if risk_score >= 30.0:
        return "Medium"
    return "Low"


@router.post("/quick-scan", response_model=QuickScanResponse)
def quick_scan_report(
    payload: ReportSubmitRequest,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> QuickScanResponse:
    """Stateless URL/SMS/email risk evaluation for the Chrome Extension (no Neon report insert)."""
    final_score, features, whois_resp, url_intel_result = _run_text_or_url_pipeline(
        db=db,
        channel=payload.channel,
        content=payload.content,
    )
    ordered_features = sorted(features, key=lambda item: float(item.impact_score), reverse=True)
    serialized_features = [
        RiskFeatureResponse(
            id=idx,
            feature_name=feat.feature_name,
            feature_value=feat.feature_value,
            impact_score=float(feat.impact_score),
            description=feat.description,
        )
        for idx, feat in enumerate(ordered_features, start=1)
    ]
    url_intel_resp: UrlIntelResponse | None = (
        to_url_intel_response(url_intel_result) if url_intel_result is not None else None
    )
    return QuickScanResponse(
        channel=payload.channel,
        content=payload.content,
        risk_score=final_score,
        risk_level=_compute_risk_level(final_score),
        risk_features=serialized_features,
        whois=whois_resp,
        url_intel=url_intel_resp,
    )


def _persist_scored_report(
    db: Session,
    *,
    user_id: int,
    channel: ReportChannel,
    content: str,
    risk_score: float,
    features: list[RiskFeature],
    whois_resp: WhoisResponse | None = None,
    url_intel_result: UrlIntelResult | None = None,
) -> ReportDetailResponse:
    """Persist an Auto-scored report and features in one commit without post-commit reloads."""
    now = datetime.now(timezone.utc)
    report = Report(
        user_id=user_id,
        channel=channel,
        content=content,
        risk_score=risk_score,
        status=ReportStatus.AUTO_SCORED,
        created_at=now,
        updated_at=now,
    )
    report.risk_features = features
    db.add(report)
    # Flush assigns report.id and RiskFeature.id values inside the open transaction.
    db.flush()

    url_intel_resp: UrlIntelResponse | None = (
        to_url_intel_response(url_intel_result) if url_intel_result is not None else None
    )
    # Serialize before commit so expire_on_commit=True does not trigger post-commit SELECTs.
    response = ReportDetailResponse(
        id=report.id,
        user_id=report.user_id,
        channel=report.channel,
        content=report.content,
        risk_score=report.risk_score,
        status=report.status,
        created_at=report.created_at,
        updated_at=report.updated_at,
        risk_features=[RiskFeatureResponse.model_validate(feat) for feat in features],
        wave_cluster=None,
        whois=whois_resp,
        url_intel=url_intel_resp,
        review_logs=[],
    )
    db.commit()
    return response


@router.post("/submit", response_model=ReportDetailResponse, status_code=status.HTTP_201_CREATED)
def submit_report(
    payload: ReportSubmitRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportDetailResponse:
    """Submit a URL, SMS, or email for explainable ML scoring and optional WHOIS/URL-intel enrichment."""
    submitter_id = current_user.id
    final_score, features, whois_resp, url_intel_result = _run_text_or_url_pipeline(
        db=db,
        channel=payload.channel,
        content=payload.content,
    )
    return _persist_scored_report(
        db=db,
        user_id=submitter_id,
        channel=payload.channel,
        content=payload.content,
        risk_score=final_score,
        features=features,
        whois_resp=whois_resp,
        url_intel_result=url_intel_result,
    )


def _read_validated_image_upload(file: UploadFile) -> tuple[bytes, str]:
    """Validate allowed image MIME type and read upload safely in chunks capped at 5 MB."""
    mime_type = (file.content_type or "").split(";", 1)[0].strip().lower()
    if mime_type not in ALLOWED_IMAGE_MIME_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported image format. Please upload a PNG, JPEG, or WEBP file.",
        )

    chunks: list[bytes] = []
    total_bytes = 0
    file.file.seek(0)
    while True:
        chunk = file.file.read(IMAGE_READ_CHUNK_BYTES)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > MAX_IMAGE_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Image file exceeds the 5 MB upload limit.",
            )
        chunks.append(chunk)

    image_bytes = b"".join(chunks)
    if not image_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded image file is empty.",
        )
    return image_bytes, mime_type


def _format_decoded_qr_summary(decoded_qrs: list[dict]) -> str:
    """Render concise ground-truth text from locally decoded QR payloads."""
    parts: list[str] = []
    for qr in decoded_qrs[:3]:
        qr_type = qr.get("type")
        if qr_type == "upi":
            upi_bits: list[str] = []
            if qr.get("payee_name"):
                upi_bits.append(f"Payee: {qr['payee_name']}")
            if qr.get("vpa"):
                upi_bits.append(f"VPA: {qr['vpa']}")
            if qr.get("amount"):
                upi_bits.append(f"Amount: Rs.{qr['amount']}")
            if qr.get("note"):
                upi_bits.append(f"Note: {qr['note']}")
            parts.append(
                f"UPI QR ({', '.join(upi_bits)})" if upi_bits else f"UPI QR: {qr.get('text', '')}"
            )
        elif qr_type == "url":
            parts.append(f"QR URL: {qr.get('text', '')}")
        else:
            parts.append(f"QR Text: {qr.get('text', '')}")
    return "; ".join(parts)


def _merge_extracted_image_urls(
    decoded_qrs: list[dict],
    gemini_urls: list[str],
) -> list[str]:
    """Combine locally decoded QR URLs/UPI links with Gemini extracted_urls, deduplicated."""
    merged: list[str] = []
    for qr in decoded_qrs:
        text = str(qr.get("text") or "").strip()
        if text and (
            qr.get("type") in ("url", "upi")
            or text.lower().startswith(("http://", "https://", "upi://"))
        ):
            if text not in merged:
                merged.append(text)
    for url in gemini_urls:
        cleaned = str(url or "").strip()
        if cleaned and cleaned not in merged:
            merged.append(cleaned)
    return merged


def _build_concise_image_summary(
    ai_result: ImageVerificationResult,
    decoded_qrs: list[dict] | None = None,
    merged_urls: list[str] | None = None,
) -> str:
    """Format a compact <=1000 char text summary grounded in decoded QR data."""
    image_type = "qr_code" if decoded_qrs and ai_result.image_type == "screenshot" else ai_result.image_type
    prefix = f"[Image/QR Scan - {image_type}] "

    qr_summary = _format_decoded_qr_summary(decoded_qrs or [])
    ocr_text = ai_result.extracted_text.strip()
    if qr_summary and ocr_text:
        body = f"{qr_summary} | {ocr_text}"
    elif qr_summary:
        body = qr_summary
    else:
        body = ocr_text or ai_result.verdict_summary.strip()

    all_links = merged_urls if merged_urls is not None else list(ai_result.extracted_urls)
    if all_links:
        links_suffix = f" | Links: {', '.join(all_links[:3])}"
        available_body = 1000 - len(prefix) - len(links_suffix)
        if available_body > 40:
            return f"{prefix}{body[:available_body]}{links_suffix}"
        if len(prefix) + len(links_suffix) <= 1000:
            return f"{prefix}{body[:max(0, available_body)]}{links_suffix}"[:1000]
    return f"{prefix}{body}"[:1000]


@router.post("/submit-image", response_model=ReportDetailResponse, status_code=status.HTTP_201_CREATED)
def submit_image_report(
    file: UploadFile = File(...),
    context_note: str | None = Form(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportDetailResponse:
    """Analyze an uploaded screenshot or QR code using local QR decoding, Gemini Vision, and URL intel."""
    image_bytes, mime_type = _read_validated_image_upload(file)
    cleaned_note = context_note.strip()[:500] if context_note and context_note.strip() else None
    decoded_qrs = decode_qr_payloads(image_bytes)

    try:
        ai_result = verify_image_with_gemini(
            image_bytes=image_bytes,
            mime_type=mime_type,
            context_note=cleaned_note,
            decoded_qrs=decoded_qrs,
        )
    except GeminiServiceUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    merged_urls = _merge_extracted_image_urls(decoded_qrs, ai_result.extracted_urls)
    http_urls = [u for u in merged_urls if u.lower().startswith(("http://", "https://"))]
    url_intel_result: UrlIntelResult | None = None
    url_intel_features: list[dict] = []
    high_impact_url_ml_features: list[dict] = []
    final_risk_score = float(ai_result.risk_score)

    if http_urls:
        first_url = http_urls[0]
        url_ml_score, url_ml_features, url_intel_result = _analyze_url_with_redirects(first_url)
        url_intel_features = build_url_intel_feature_dicts(url_intel_result)
        url_effective_score = max(url_ml_score, compute_url_intel_floor_score(url_intel_result))
        final_risk_score = max(final_risk_score, float(url_effective_score))
        high_impact_url_ml_features = [
            f for f in url_ml_features if abs(float(f.get("impact_score", 0.0))) >= 0.25
        ][:2]

    summary_text = _build_concise_image_summary(
        ai_result=ai_result,
        decoded_qrs=decoded_qrs,
        merged_urls=merged_urls,
    )
    submitter_id = current_user.id
    features = _build_report_features(
        report_id=None,
        layer1_features=high_impact_url_ml_features,
        ai_result=ai_result,
        whois_feature=None,
        url_intel_features=url_intel_features,
    )
    return _persist_scored_report(
        db=db,
        user_id=submitter_id,
        channel=ReportChannel.IMAGE,
        content=summary_text,
        risk_score=final_risk_score,
        features=features,
        whois_resp=None,
        url_intel_result=url_intel_result,
    )


@router.get("/my", response_model=ReportListResponse)
def get_my_reports(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportListResponse:
    """Return reports submitted by the logged-in user, newest first."""
    base_filter = Report.user_id == current_user.id
    total = db.scalar(select(func.count(Report.id)).where(base_filter)) or 0
    rows = db.scalars(
        select(Report)
        .options(selectinload(Report.risk_features))
        .where(base_filter)
        .order_by(Report.created_at.desc(), Report.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return ReportListResponse(
        items=[ReportSummaryResponse.model_validate(r) for r in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.get("/feed", response_model=ReportListResponse)
def get_community_feed(
    channel: ReportChannel | None = None,
    search: str | None = None,
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> ReportListResponse:
    """Public searchable feed displaying only Confirmed scam reports and verified scam waves."""
    conditions = [Report.status == ReportStatus.CONFIRMED]
    if channel is not None:
        conditions.append(Report.channel == channel)
    if search and search.strip():
        conditions.append(Report.content.ilike(f"%{search.strip()}%"))

    total = db.scalar(select(func.count(Report.id)).where(*conditions)) or 0
    rows = list(
        db.scalars(
            select(Report)
            .options(selectinload(Report.risk_features))
            .where(*conditions)
            .order_by(Report.updated_at.desc(), Report.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    )

    confirmed_corpus = load_wave_corpus(db, confirmed_only=True)
    clusters = attach_wave_clusters(rows, confirmed_corpus)
    corpus_clusters = attach_wave_clusters(confirmed_corpus, confirmed_corpus)
    top_waves = summarize_top_waves(corpus_clusters)

    items: list[ReportSummaryResponse] = []
    for row in rows:
        top_feats = [
            RiskFeatureResponse.model_validate(feat)
            for feat in sorted(row.risk_features, key=lambda f: abs(f.impact_score), reverse=True)[:4]
        ]
        summary = ReportSummaryResponse.model_validate(row).model_copy(
            update={
                "risk_features": top_feats,
                "wave_cluster": to_wave_cluster_response(clusters[row.id]),
            }
        )
        items.append(summary)

    return ReportListResponse(
        items=items,
        total=int(total),
        limit=limit,
        offset=offset,
        top_waves=top_waves,
    )


@router.get("/{report_id}", response_model=ReportDetailResponse)
def get_report_detail(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportDetailResponse:
    """Return full report details including risk features, WHOIS cache, wave cluster, and audit logs."""
    report = db.scalar(
        select(Report)
        .options(selectinload(Report.risk_features), selectinload(Report.review_logs))
        .where(Report.id == report_id)
    )
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    is_privileged = current_user.role in (UserRole.ANALYST, UserRole.ADMIN)
    is_owner = report.user_id == current_user.id
    is_confirmed = report.status == ReportStatus.CONFIRMED
    if not (is_privileged or is_owner or is_confirmed):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to view this report",
        )

    wave_resp = None
    if is_confirmed or is_privileged:
        corpus = load_wave_corpus(db, confirmed_only=is_confirmed)
        wave_info = attach_wave_clusters([report], corpus).get(report.id)
        if wave_info is not None:
            wave_resp = to_wave_cluster_response(wave_info)

    return build_report_detail_response(db, report, wave_cluster=wave_resp)
