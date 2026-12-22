"""Multi-channel report submission, user history, community feed, and report detail endpoints."""

from __future__ import annotations

import io
import re
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from PIL import Image, ImageOps, UnidentifiedImageError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

REPO_ROOT = str(Path(__file__).resolve().parents[3])
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ml.features import ParsedUrlSignals, extract_registered_root, extract_url_signals  # noqa: E402
from ml.predictor import predict_text, predict_url  # noqa: E402

from ..core.rate_limit import limit_reports_by_user  # noqa: E402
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
    detect_prompt_injection,
    verify_image_with_gemini,
    verify_with_gemini,
)
from ..services.clustering import (  # noqa: E402
    attach_wave_clusters,
    load_wave_corpus,
    summarize_top_waves,
    to_wave_cluster_response,
)
from ..services.lifecycle import (  # noqa: E402
    build_report_detail_response,
    compute_verification_status,
)
from ..services.pii_masker import defang_text, extract_pii_hashes, mask_pii  # noqa: E402
from ..services.qr_decoder import decode_qr_payloads  # noqa: E402
from ..services.threat_intel import (  # noqa: E402
    build_ct_feature,
    build_layer3_threat_feature,
    check_threat_feeds,
    consume_last_ct_failed,
    consume_last_feed_failed,
    evaluate_dom_signals,
    lookup_ct_certificate_age,
    reset_threat_intel_failures,
)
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
MATURE_DOMAIN_AGE_DAYS = 365
YOUNG_MIRROR_AGE_DAYS = 90
_ROTATING_MIRROR_SLD_RE = re.compile(r"^[a-z0-9]{3,14}$")
ALLOWED_IMAGE_MIME_TYPES: frozenset[str] = frozenset({"image/png", "image/jpeg", "image/webp"})
MAX_IMAGE_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 16_000_000
IMAGE_READ_CHUNK_BYTES = 64 * 1024
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


def _is_clean_same_domain_upgrade(intel: UrlIntelResult | None) -> bool:
    """Return True when HTTP upgraded cleanly to HTTPS on the exact same registered root domain."""
    if intel is None or intel.redirect_count <= 0 or not intel.final_url:
        return False
    if intel.trace_status not in ("ok", "max_hops_reached") or intel.is_shortener:
        return False
    if intel.lookalike_brands or intel.has_punycode or intel.has_mixed_script:
        return False
    orig_lower = (intel.original_url or "").strip().lower()
    final_lower = (intel.final_url or "").strip().lower()
    if not (orig_lower.startswith("http://") and final_lower.startswith("https://")):
        return False

    orig_root = extract_registered_root(intel.original_url)
    if not orig_root:
        return False
    urls_to_check = [*(h.get("url", "") for h in intel.hop_chain), intel.final_url]
    return all(extract_registered_root(u) == orig_root for u in urls_to_check if u)


def _has_cross_domain_redirect(intel: UrlIntelResult | None) -> bool:
    """Return True when a traced redirect crossed into a different registered root domain."""
    if intel is None or intel.redirect_count <= 0 or not intel.final_url:
        return False
    orig_root = extract_registered_root(intel.original_url)
    final_root = extract_registered_root(intel.final_url)
    if not orig_root or not final_root:
        return intel.final_url != intel.original_url
    return orig_root != final_root


def _is_clean_infrastructure(
    orig_signals: ParsedUrlSignals,
    final_signals: ParsedUrlSignals,
    url_intel: UrlIntelResult | None,
    *,
    threat_feed_matched: bool,
    dom_feats: list[dict],
) -> bool:
    """Return True when URL uses HTTPS without hostname keyword stuffing, bad TLDs, spoofing, or feeds."""
    if threat_feed_matched:
        return False
    if any(f.get("feature_name") in ("cross_domain_password_form", "hidden_prompt_injection") for f in dom_feats):
        return False
    if _has_cross_domain_redirect(url_intel):
        return False

    same_domain_upgrade = _is_clean_same_domain_upgrade(url_intel)
    if final_signals.features.get("is_https", 0.0) != 1.0:
        return False
    if orig_signals.features.get("is_https", 0.0) != 1.0 and not same_domain_upgrade:
        return False

    for sig in (orig_signals, final_signals):
        if sig.features.get("is_suspicious_tld", 0.0) != 0.0:
            return False
        if sig.features.get("is_ip_host", 0.0) != 0.0:
            return False
        if sig.features.get("has_at_symbol", 0.0) != 0.0:
            return False
        # Path terms like /login, /portal, or /courses are benign; inspect hostname keywords only.
        if sig.hostname_keywords:
            return False

    if url_intel is not None and (
        url_intel.trace_status == "blocked_private_ip"
        or url_intel.is_shortener
        or url_intel.has_punycode
        or url_intel.has_mixed_script
        or bool(url_intel.lookalike_brands)
    ):
        return False

    return True


def _detect_rotating_mirror_root(
    orig_signals: ParsedUrlSignals,
    final_signals: ParsedUrlSignals,
    whois_resp: WhoisResponse | None,
    ct_info: dict[str, object] | None,
) -> str | None:
    """Detect short digit-bearing disposable mirror domains paired with young/unverified registration."""
    candidate_root = final_signals.registered_root or orig_signals.registered_root
    if not candidate_root or "." not in candidate_root:
        return None
    sld = candidate_root.split(".", 1)[0].lower()
    if not _ROTATING_MIRROR_SLD_RE.fullmatch(sld):
        return None
    digit_count = sum(ch.isdigit() for ch in sld)
    alpha_count = sum(ch.isalpha() for ch in sld)
    if alpha_count < 2 or not (1 <= digit_count <= 4):
        return None
    if not re.search(r"[a-z]\d|\d[a-z]", sld):
        return None

    whois_age = whois_resp.domain_age_days if whois_resp is not None else None
    raw_ct_age = ct_info.get("cert_age_days") if ct_info is not None else None
    ct_age = int(raw_ct_age) if raw_ct_age is not None else None
    whois_unavailable = (
        whois_resp is None
        or whois_resp.status == FALLBACK_STATUS
        or whois_age is None
    )
    has_young_whois = whois_age is not None and whois_age < YOUNG_MIRROR_AGE_DAYS
    has_fresh_ct = ct_age is not None and ct_age < YOUNG_MIRROR_AGE_DAYS
    unverified_age = whois_unavailable and (ct_age is None or ct_age < YOUNG_MIRROR_AGE_DAYS)

    if has_young_whois or has_fresh_ct or unverified_age:
        return candidate_root
    return None


def _should_invoke_layer2(
    channel: ReportChannel,
    layer1_score: int,
    *,
    clean_infra: bool = False,
    domain_age_days: int | None = None,
    has_suspicious_tld: bool = False,
    has_cross_domain_redirect: bool = False,
    rotating_mirror_hit: bool = False,
) -> bool:
    """Run Layer 2 on SMS/email, ambiguous URLs, high-score clean contradictions, or low-score suspicion."""
    if channel in (ReportChannel.SMS, ReportChannel.EMAIL):
        return True
    if URL_AMBIGUOUS_LOW <= layer1_score <= URL_AMBIGUOUS_HIGH:
        return True
    # High-score contradiction: lexical ML >= 76 on a mature >= 365d clean HTTPS domain.
    if layer1_score > URL_AMBIGUOUS_HIGH and clean_infra and domain_age_days is not None and domain_age_days >= MATURE_DOMAIN_AGE_DAYS:
        return True
    # Low-score suspicion: lexical ML < 25 alongside suspicious TLD, young domain, cross redirect, or mirror.
    if layer1_score < URL_AMBIGUOUS_LOW and (
        has_suspicious_tld
        or (domain_age_days is not None and domain_age_days < YOUNG_MIRROR_AGE_DAYS)
        or has_cross_domain_redirect
        or rotating_mirror_hit
    ):
        return True
    return False


def _compute_hybrid_score(layer1_score: int, ai_result: AIVerificationResult | None) -> float:
    """Enforce strict monotonic Layer 2 scoring: Gemini may raise risk, never lower below Layer 1."""
    if ai_result is None:
        return float(layer1_score)
    return float(max(layer1_score, ai_result.risk_score))


def _analyze_url_with_redirects(raw_url: str) -> tuple[int, list[dict], UrlIntelResult]:
    """Run safe redirect unwrapping, schemeless HTTPS probing, and Layer 1 URL ML scoring."""
    intel = analyze_url_intel(raw_url)
    entry_url = intel.original_url or raw_url
    orig_pred = predict_url(entry_url)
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
            if _is_clean_same_domain_upgrade(intel):
                # Same-domain http->https upgrade trusts the upgraded https:// target directly.
                best_score = final_score
                best_features = list(final_pred["top_features"])
            elif final_score > best_score:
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
    layer3_features: list[dict] | None = None,
) -> list[RiskFeature]:
    """Assemble RiskFeature rows from Layer 2 semantics, Layer 3 intel, URL intel, Layer 1 ML, and WHOIS."""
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

    for item in (layer3_features or []):
        rows.append(
            RiskFeature(
                feature_name=str(item["feature_name"])[:120],
                feature_value=str(item["feature_value"])[:255],
                impact_score=float(item["impact_score"]),
                description=str(item["description"]),
            )
        )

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
    dom_signals: dict[str, object] | None = None,
) -> tuple[float, list[RiskFeature], WhoisResponse | None, UrlIntelResult | None, str, str, list[str]]:
    """Run Layer 1 ML, PII masking, prompt-injection defense, WHOIS, Layer 3, and Layer 2 Gemini."""
    url_intel_result: UrlIntelResult | None = None
    url_intel_features: list[dict] = []
    layer3_features: list[dict] = []
    failed_checks: list[str] = []
    whois_target = content
    ssrf_only_blocked = False
    threat_feed_matched = False
    clean_infra = False
    whois_age: int | None = None
    ct_info: dict[str, object] | None = None
    has_suspicious_tld = False
    cross_domain_redirect = False
    rotating_mirror_root: str | None = None
    ct_boost = 0.0
    dom_feats: list[dict] = []
    dom_boost = 0.0
    injection_hits: list[str] = []
    orig_signals: ParsedUrlSignals | None = None
    final_signals: ParsedUrlSignals | None = None

    reset_threat_intel_failures()

    # Extract non-reversible PII hashes before masking so wave clustering works with zero raw PII.
    pii_hash_features: list[dict] = []
    if channel in (ReportChannel.SMS, ReportChannel.EMAIL):
        masked_content, _ = mask_pii(content)
        for feat_name, prefixed_hash in extract_pii_hashes(content):
            pii_hash_features.append(
                {
                    "feature_name": feat_name,
                    "feature_value": prefixed_hash,
                    "impact_score": 0.0,
                    "description": "Non-reversible SHA-256 hash used solely for privacy-preserving wave clustering.",
                }
            )
    else:
        masked_content = content

    if channel in (ReportChannel.SMS, ReportChannel.EMAIL):
        injection_hits.extend(detect_prompt_injection(content))
    if dom_signals:
        for val in dom_signals.values():
            if isinstance(val, str):
                injection_hits.extend(detect_prompt_injection(val))

    if channel == ReportChannel.URL:
        layer1_score, layer1_features, url_intel_result = _analyze_url_with_redirects(content)
        url_intel_features = build_url_intel_feature_dicts(url_intel_result)
        if url_intel_result.trace_status in ("timeout", "unreachable"):
            failed_checks.append("url_intel")
        entry_url = url_intel_result.original_url or content
        whois_target = (
            url_intel_result.final_url
            if (
                url_intel_result.final_url
                and url_intel_result.final_url != url_intel_result.original_url
                and url_intel_result.trace_status != "blocked_private_ip"
            )
            else entry_url
        )
        orig_signals = extract_url_signals(entry_url)
        final_signals = extract_url_signals(whois_target) if whois_target != entry_url else orig_signals
        has_suspicious_tld = bool(
            orig_signals.features.get("is_suspicious_tld", 0.0) == 1.0
            or final_signals.features.get("is_suspicious_tld", 0.0) == 1.0
        )
        cross_domain_redirect = _has_cross_domain_redirect(url_intel_result)
        ssrf_only_blocked = (
            url_intel_result.trace_status == "blocked_private_ip"
            and url_intel_result.final_url == url_intel_result.original_url
        )
        if ssrf_only_blocked:
            whois_resp = None
        else:
            try:
                whois_resp = lookup_whois(db, whois_target)
            except ValueError:
                whois_resp = None
            if whois_resp is None or whois_resp.status == FALLBACK_STATUS:
                failed_checks.append("whois")

            reset_threat_intel_failures()
            feed_result = check_threat_feeds(whois_target)
            feed_failed = consume_last_feed_failed()
            if not feed_result.get("matched") and whois_target != entry_url:
                reset_threat_intel_failures()
                feed_result = check_threat_feeds(entry_url)
                feed_failed = feed_failed or consume_last_feed_failed()
            if feed_failed:
                failed_checks.append("threat_feeds")
            feed_feat = build_layer3_threat_feature(feed_result)
            if feed_feat is not None:
                layer3_features.append(feed_feat)
                threat_feed_matched = True

        whois_age = (
            whois_resp.domain_age_days
            if whois_resp is not None and whois_resp.status != FALLBACK_STATUS
            else None
        )

        if dom_signals:
            dom_feats, dom_boost = evaluate_dom_signals(dom_signals)
            if dom_feats:
                layer3_features.extend(dom_feats)

        # Confidence-gated CT log fallback when WHOIS is unavailable or borderline score lacks age.
        if not ssrf_only_blocked:
            whois_unavailable = whois_resp is None or whois_resp.status == FALLBACK_STATUS
            domain_age_missing = whois_resp is None or whois_resp.domain_age_days is None
            pre_ct_floor = max(
                float(layer1_score),
                float(compute_url_intel_floor_score(url_intel_result)),
            )
            is_borderline_missing_age = 25.0 <= pre_ct_floor <= 75.0 and domain_age_missing
            if whois_unavailable or is_borderline_missing_age:
                reset_threat_intel_failures()
                ct_info = lookup_ct_certificate_age(whois_target)
                if consume_last_ct_failed():
                    failed_checks.append("crt_sh")
                ct_feat, ct_boost = build_ct_feature(ct_info)
                if ct_feat is not None:
                    layer3_features.append(ct_feat)

            clean_infra = _is_clean_infrastructure(
                orig_signals,
                final_signals,
                url_intel_result,
                threat_feed_matched=threat_feed_matched,
                dom_feats=dom_feats,
            )
            rotating_mirror_root = _detect_rotating_mirror_root(
                orig_signals,
                final_signals,
                whois_resp,
                ct_info,
            )
            if rotating_mirror_root is not None:
                layer3_features.append(
                    {
                        "feature_name": "rotating_mirror_pattern",
                        "feature_value": rotating_mirror_root[:255],
                        "impact_score": 0.6,
                        "description": (
                            f"Short digit-patterned root domain '{rotating_mirror_root}' paired with "
                            "young or unverified registration matches disposable rotating mirror patterns."
                        ),
                    }
                )
    else:
        prediction = predict_text(content)
        layer1_score = int(prediction["risk_score"])
        layer1_features = list(prediction["top_features"])
        whois_resp = None

    raw_layer1_score = layer1_score
    ai_result: AIVerificationResult | None = None
    layer2_invoked = _should_invoke_layer2(
        channel,
        raw_layer1_score,
        clean_infra=clean_infra,
        domain_age_days=whois_age,
        has_suspicious_tld=has_suspicious_tld,
        has_cross_domain_redirect=cross_domain_redirect,
        rotating_mirror_hit=bool(rotating_mirror_root),
    )
    if layer2_invoked:
        if channel == ReportChannel.URL:
            extra_ai_signals: list[str] = []
            if clean_infra and whois_age is not None and whois_age >= MATURE_DOMAIN_AGE_DAYS:
                extra_ai_signals.append("clean_mature_https_domain_contradiction")
            if rotating_mirror_root:
                extra_ai_signals.append(f"rotating_mirror_pattern={rotating_mirror_root}")
            if ct_info and ct_info.get("cert_age_days") is not None:
                extra_ai_signals.append(f"ct_cert_age_days={ct_info['cert_age_days']}")
            gemini_kwargs: dict[str, object] = {
                "channel": channel.value,
                "content": whois_target,
                "layer1_score": raw_layer1_score,
                "layer1_features": layer1_features,
                "whois_resp": whois_resp,
                "url_intel": url_intel_result,
            }
            if extra_ai_signals:
                gemini_kwargs["extra_signals"] = extra_ai_signals
            ai_result = verify_with_gemini(**gemini_kwargs)
        else:
            # Always send PII-masked text to Gemini so OTPs, accounts, phones, and VPAs never leave server.
            ai_result = verify_with_gemini(
                channel=channel.value,
                content=masked_content,
            )
        if ai_result is None:
            failed_checks.append("gemini")

    # Strict monotonic scoring: Gemini may raise risk, never lower below Layer 1 or deterministic floors.
    final_score = _compute_hybrid_score(raw_layer1_score, ai_result)

    if url_intel_result is not None:
        final_score = max(final_score, float(compute_url_intel_floor_score(url_intel_result)))
    if threat_feed_matched:
        final_score = max(final_score, 90.0)
    if ct_boost > 0:
        final_score = min(100.0, final_score + ct_boost)

    # Deterministic WHOIS domain-age & suspicious-TLD calibration.
    if channel == ReportChannel.URL and not ssrf_only_blocked:
        ai_high_alarm = ai_result is not None and ai_result.risk_score >= 70
        if (
            clean_infra
            and whois_age is not None
            and whois_age >= MATURE_DOMAIN_AGE_DAYS
            and not ai_high_alarm
        ):
            discount = 35.0 if whois_age >= 1095 else 15.0
            final_score = max(0.0, final_score - discount)
            domain_label = whois_resp.domain if whois_resp is not None else "domain"
            years_approx = round(whois_age / 365.0, 1)
            layer3_features.append(
                {
                    "feature_name": "domain_age_established",
                    "feature_value": f"{whois_age} days ({years_approx} yrs)",
                    "impact_score": -0.85,
                    "description": (
                        f"Domain '{domain_label}' has established registration history "
                        f"({whois_age} days / {years_approx} years) with clean HTTPS infrastructure."
                    ),
                }
            )
        elif whois_age is not None and whois_age < 30:
            final_score = min(100.0, final_score + 20.0)
            domain_label = whois_resp.domain if whois_resp is not None else "domain"
            layer3_features.append(
                {
                    "feature_name": "newly_registered_domain",
                    "feature_value": f"{whois_age} days",
                    "impact_score": 0.75,
                    "description": (
                        f"WHOIS calibration: domain '{domain_label}' was registered {whois_age} "
                        "day(s) ago (under 30 days)."
                    ),
                }
            )
        elif whois_age is None and ct_info is None and has_suspicious_tld:
            final_score = min(100.0, final_score + 15.0)
            tld_label = (
                (final_signals.tld if final_signals else "")
                or (orig_signals.tld if orig_signals else "")
                or "unknown"
            )
            layer3_features.append(
                {
                    "feature_name": "whois_unavailable_suspicious_tld",
                    "feature_value": f".{tld_label}",
                    "impact_score": 0.55,
                    "description": (
                        f"WHOIS and Certificate Transparency age could not be confirmed for "
                        f"high-abuse TLD '.{tld_label}'."
                    ),
                }
            )

    if rotating_mirror_root is not None:
        mirror_floor = 45.0 if has_suspicious_tld else 35.0
        final_score = max(final_score, mirror_floor)
    if dom_boost > 0:
        final_score = min(100.0, max(0.0, final_score + dom_boost))

    # Deterministic prompt-injection penalty applies regardless of Gemini's returned score.
    if injection_hits:
        unique_hits = list(dict.fromkeys(injection_hits))
        already_flagged = any(f.get("feature_name") == "hidden_prompt_injection" for f in layer3_features)
        if not already_flagged:
            layer3_features.append(
                {
                    "feature_name": "hidden_prompt_injection",
                    "feature_value": ", ".join(unique_hits)[:255],
                    "impact_score": 0.95,
                    "description": (
                        "Detected prompt-injection override instructions attempting to force a "
                        "safe verdict during automated analysis."
                    ),
                }
            )
        final_score = min(100.0, final_score + 25.0)

    final_score = max(0.0, min(100.0, final_score))

    unique_failed = list(dict.fromkeys(failed_checks))
    verification_status = compute_verification_status(channel, unique_failed)

    if pii_hash_features:
        layer3_features.extend(pii_hash_features)

    whois_feature = _build_whois_feature(whois_resp) if channel == ReportChannel.URL else None
    features = _build_report_features(
        report_id=None,
        layer1_features=layer1_features,
        ai_result=ai_result,
        whois_feature=whois_feature,
        url_intel_features=url_intel_features,
        layer3_features=layer3_features,
    )
    if unique_failed:
        features.append(
            RiskFeature(
                feature_name="incomplete_verification",
                feature_value=", ".join(unique_failed)[:255],
                impact_score=0.0,
                description=(
                    f"One or more verification checks did not complete ({', '.join(unique_failed)}). "
                    "Treat low scores cautiously until all checks succeed."
                ),
            )
        )

    return (
        final_score,
        features,
        whois_resp,
        url_intel_result,
        masked_content,
        verification_status,
        unique_failed,
    )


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
    _: User = Depends(limit_reports_by_user),
) -> QuickScanResponse:
    """Stateless URL/SMS/email risk evaluation for the Chrome Extension (no Neon report insert)."""
    (
        final_score,
        features,
        whois_resp,
        url_intel_result,
        masked_content,
        verification_status,
        failed_checks,
    ) = _run_text_or_url_pipeline(
        db=db,
        channel=payload.channel,
        content=payload.content,
        dom_signals=payload.dom_signals,
    )
    ordered_features = sorted(
        features,
        key=lambda item: (
            1 if item.feature_name == "incomplete_verification" else 0,
            -float(item.impact_score),
        ),
    )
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
        content=masked_content,
        risk_score=final_score,
        risk_level=_compute_risk_level(final_score),
        risk_features=serialized_features,
        whois=whois_resp,
        url_intel=url_intel_resp,
        verification_status=verification_status,
        failed_checks=failed_checks,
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
    verification_status: str = "complete",
    failed_checks: list[str] | None = None,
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
        verification_status=verification_status,
        failed_checks=list(failed_checks or []),
    )
    db.commit()
    return response


@router.post("/submit", response_model=ReportDetailResponse, status_code=status.HTTP_201_CREATED)
def submit_report(
    payload: ReportSubmitRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(limit_reports_by_user),
) -> ReportDetailResponse:
    """Submit a URL, SMS, or email for explainable ML scoring and optional WHOIS/URL-intel enrichment."""
    submitter_id = current_user.id
    (
        final_score,
        features,
        whois_resp,
        url_intel_result,
        masked_content,
        verification_status,
        failed_checks,
    ) = _run_text_or_url_pipeline(
        db=db,
        channel=payload.channel,
        content=payload.content,
        dom_signals=payload.dom_signals,
    )
    return _persist_scored_report(
        db=db,
        user_id=submitter_id,
        channel=payload.channel,
        content=masked_content,
        risk_score=final_score,
        features=features,
        whois_resp=whois_resp,
        url_intel_result=url_intel_result,
        verification_status=verification_status,
        failed_checks=failed_checks,
    )


def _matches_image_magic_bytes(image_bytes: bytes, mime_type: str) -> bool:
    """Verify uploaded file header signature matches PNG, JPEG, or WEBP magic bytes."""
    if mime_type == "image/png":
        return image_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    if mime_type == "image/jpeg":
        return image_bytes.startswith(b"\xff\xd8\xff")
    if mime_type == "image/webp":
        return len(image_bytes) >= 12 and image_bytes[:4] == b"RIFF" and image_bytes[8:12] == b"WEBP"
    return False


def _sanitize_and_strip_image_metadata(image_bytes: bytes, mime_type: str) -> tuple[bytes, str]:
    """Verify pixel dimensions against decompression bombs and re-encode with all EXIF/GPS stripped."""
    fmt_map = {
        "image/png": ("PNG", "image/png"),
        "image/jpeg": ("JPEG", "image/jpeg"),
        "image/webp": ("WEBP", "image/webp"),
    }
    target_format, out_mime = fmt_map[mime_type]

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(image_bytes)) as img:
                width, height = img.size
                if width <= 0 or height <= 0 or (width * height) > MAX_IMAGE_PIXELS:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Image dimensions exceed the maximum allowed pixel limit (16 MP).",
                    )
                transposed = ImageOps.exif_transpose(img)
                if target_format == "JPEG" and transposed.mode not in ("RGB", "L"):
                    working = transposed.convert("RGB")
                elif transposed.mode in ("RGBA", "RGB", "L", "LA"):
                    working = transposed.copy()
                else:
                    working = transposed.convert("RGBA" if target_format == "PNG" else "RGB")

                # Rebuilding from raw pixels ensures zero EXIF, GPS, IPTC, XMP, or PNG text chunks survive.
                clean_img = Image.frombytes(working.mode, working.size, working.tobytes())
                out_buf = io.BytesIO()
                save_kwargs: dict[str, object] = {}
                if target_format == "JPEG":
                    save_kwargs["quality"] = 90
                elif target_format == "PNG":
                    save_kwargs["optimize"] = False
                clean_img.save(out_buf, format=target_format, **save_kwargs)
                return out_buf.getvalue(), out_mime
    except HTTPException:
        raise
    except (
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
        UnidentifiedImageError,
        OSError,
        ValueError,
    ) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is corrupted, oversized in dimensions, or not a valid image.",
        ) from exc


def _read_validated_image_upload(file: UploadFile) -> tuple[bytes, str]:
    """Validate MIME type, 5 MB chunked cap, magic bytes, pixel cap, and strip EXIF/GPS metadata."""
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
    if not _matches_image_magic_bytes(image_bytes, mime_type):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file signature does not match a valid PNG, JPEG, or WEBP image.",
        )
    return _sanitize_and_strip_image_metadata(image_bytes, mime_type)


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
    current_user: User = Depends(limit_reports_by_user),
) -> ReportDetailResponse:
    """Analyze an uploaded screenshot or QR code using local QR decoding, Gemini Vision, and URL intel."""
    image_bytes, mime_type = _read_validated_image_upload(file)
    cleaned_note = context_note.strip()[:500] if context_note and context_note.strip() else None
    masked_note = mask_pii(cleaned_note)[0] if cleaned_note else None
    decoded_qrs = decode_qr_payloads(image_bytes)

    injection_hits: list[str] = detect_prompt_injection(cleaned_note)
    for qr in decoded_qrs:
        injection_hits.extend(detect_prompt_injection(str(qr.get("text") or "")))

    try:
        ai_result = verify_image_with_gemini(
            image_bytes=image_bytes,
            mime_type=mime_type,
            context_note=masked_note,
            decoded_qrs=decoded_qrs,
        )
    except GeminiServiceUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    injection_hits.extend(detect_prompt_injection(ai_result.extracted_text))
    injection_hits.extend(detect_prompt_injection(ai_result.verdict_summary))

    merged_urls = _merge_extracted_image_urls(decoded_qrs, ai_result.extracted_urls)
    http_urls = [u for u in merged_urls if u.lower().startswith(("http://", "https://"))]
    url_intel_result: UrlIntelResult | None = None
    url_intel_features: list[dict] = []
    high_impact_url_ml_features: list[dict] = []
    layer3_features: list[dict] = []
    failed_checks: list[str] = []
    final_risk_score = float(ai_result.risk_score)

    if http_urls:
        first_url = http_urls[0]
        url_ml_score, url_ml_features, url_intel_result = _analyze_url_with_redirects(first_url)
        url_intel_features = build_url_intel_feature_dicts(url_intel_result)
        if url_intel_result.trace_status in ("timeout", "unreachable"):
            failed_checks.append("url_intel")
        url_effective_score = max(url_ml_score, compute_url_intel_floor_score(url_intel_result))
        final_risk_score = max(final_risk_score, float(url_effective_score))
        high_impact_url_ml_features = [
            f for f in url_ml_features if abs(float(f.get("impact_score", 0.0))) >= 0.25
        ][:2]

    if injection_hits:
        unique_hits = list(dict.fromkeys(injection_hits))
        layer3_features.append(
            {
                "feature_name": "hidden_prompt_injection",
                "feature_value": ", ".join(unique_hits)[:255],
                "impact_score": 0.95,
                "description": (
                    "Detected prompt-injection override instructions inside uploaded image text, "
                    "QR payload, or context note."
                ),
            }
        )
        final_risk_score = min(100.0, final_risk_score + 25.0)

    raw_summary_text = _build_concise_image_summary(
        ai_result=ai_result,
        decoded_qrs=decoded_qrs,
        merged_urls=merged_urls,
    )
    for feat_name, prefixed_hash in extract_pii_hashes(raw_summary_text):
        layer3_features.append(
            {
                "feature_name": feat_name,
                "feature_value": prefixed_hash,
                "impact_score": 0.0,
                "description": "Non-reversible SHA-256 hash used solely for privacy-preserving wave clustering.",
            }
        )
    summary_text = mask_pii(raw_summary_text)[0][:1000]

    unique_failed = list(dict.fromkeys(failed_checks))
    verification_status = compute_verification_status(ReportChannel.IMAGE, unique_failed)

    submitter_id = current_user.id
    features = _build_report_features(
        report_id=None,
        layer1_features=high_impact_url_ml_features,
        ai_result=ai_result,
        whois_feature=None,
        url_intel_features=url_intel_features,
        layer3_features=layer3_features,
    )
    if unique_failed:
        features.append(
            RiskFeature(
                feature_name="incomplete_verification",
                feature_value=", ".join(unique_failed)[:255],
                impact_score=0.0,
                description=(
                    f"One or more verification checks did not complete ({', '.join(unique_failed)}). "
                    "Treat low scores cautiously until all checks succeed."
                ),
            )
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
        verification_status=verification_status,
        failed_checks=unique_failed,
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
            for feat in sorted(
                (f for f in row.risk_features if f.feature_name not in ("pii_upi_hash", "pii_contact_hash")),
                key=lambda f: abs(f.impact_score),
                reverse=True,
            )[:4]
        ]
        safe_content = defang_text(mask_pii(row.content)[0])
        summary = ReportSummaryResponse.model_validate(row).model_copy(
            update={
                "content": safe_content,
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
