"""Deterministic $0 pure-Python scam wave clustering across URLs, UPI/contacts, and text templates."""

from __future__ import annotations

import difflib
import hashlib
import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Report, ReportChannel, ReportStatus, RiskFeature
from ..schemas.reports import WaveClusterResponse
from .url_intel import MULTI_PART_PUBLIC_SUFFIXES, URL_SHORTENERS

MIN_SIMILARITY_TEXT_LEN = 20
JACCARD_SIMILARITY_THRESHOLD = 0.65
SEQUENCE_SIMILARITY_THRESHOLD = 0.78

GENERIC_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "yahoo.com",
        "yahoo.co.in",
        "yahoo.in",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "icloud.com",
        "proton.me",
        "protonmail.com",
        "aol.com",
        "rediffmail.com",
        "example.com",
    }
)

KNOWN_UPI_HANDLES: frozenset[str] = frozenset(
    {
        "okaxis",
        "okicici",
        "oksbi",
        "okhdfcbank",
        "ybl",
        "ibl",
        "axl",
        "paytm",
        "upi",
        "apl",
        "axisbank",
        "icici",
        "sbi",
        "kotak",
        "hdfcbank",
        "airtel",
        "jio",
        "freecharge",
        "ikwik",
        "slice",
        "jupiteraxis",
        "naviaxis",
        "ptyes",
        "ptaxis",
        "pthdfc",
        "ptsbi",
        "waaxis",
        "waicici",
        "wahdfcbank",
        "wasbi",
        "barodampay",
        "fbl",
        "indus",
        "yesbank",
        "federal",
        "rbl",
    }
)

TEXT_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "is",
        "are",
        "a",
        "an",
        "to",
        "of",
        "for",
        "and",
        "or",
        "in",
        "on",
        "at",
        "by",
        "with",
        "this",
        "that",
        "be",
        "has",
        "have",
        "had",
        "was",
        "were",
        "will",
        "from",
        "as",
        "it",
        "its",
        "we",
        "our",
        "been",
    }
)

_URL_RE = re.compile(r"(?<!@)\b(?:https?://|www\.)[^\s,|;<>'\"()\[\]]+", re.IGNORECASE)
_UPI_URI_RE = re.compile(r"\bupi://[^\s,|;<>'\"]+", re.IGNORECASE)
_VPA_LABEL_RE = re.compile(r"\bVPA:\s*([a-z0-9][a-z0-9._-]{1,64}@[a-z0-9]{2,32})\b", re.IGNORECASE)
_HANDLE_RE = re.compile(r"\b([a-z0-9][a-z0-9._-]{1,64}@[a-z0-9.-]{2,64})\b", re.IGNORECASE)
_IN_PHONE_RE = re.compile(r"(?<!\d)(?:(?:\+|00)?91[\s.-]?)?([6-9]\d{4}[\s.-]?\d{5})(?!\d)")
_REDIRECT_FINAL_RE = re.compile(r"final=(\S+?)(?::\s|$)")


@dataclass(frozen=True)
class WaveClusterInfo:
    """Computed wave cluster summary for a single report."""

    cluster_key: str
    cluster_type: str
    indicator: str
    match_count: int
    is_active_wave: bool
    label: str | None
    latest_seen_at: datetime | None


@dataclass(frozen=True)
class _ReportSignature:
    kind: str  # "domain" | "upi" | "contact" | "text_candidate" | "none"
    key: str
    indicator: str
    norm_text: str = ""
    tokens: frozenset[str] = frozenset()


def _normalize_url_root(raw_url: str) -> str | None:
    """Extract normalized registrable root domain from a URL or hostname string."""
    cleaned = (raw_url or "").strip().rstrip(".,;:")
    if not cleaned:
        return None
    parseable = cleaned if "://" in cleaned else f"http://{cleaned}"
    try:
        host = (urlsplit(parseable).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return None

    if not host:
        return None
    if host.startswith("www."):
        host = host[4:]

    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) < 2:
        return None

    tail_two = ".".join(labels[-2:])
    if tail_two in MULTI_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail_two


def _extract_domain_signature(report: Any) -> str | None:
    """Extract the strongest canonical root domain for a report from risk_features and content."""
    channel = getattr(report, "channel", None)
    channel_val = channel.value if isinstance(channel, ReportChannel) else str(channel or "")
    content = str(getattr(report, "content", "") or "")
    risk_features = getattr(report, "risk_features", None) or []

    resolved_candidates: list[str] = []
    for feat in risk_features:
        fname = str(getattr(feat, "feature_name", "") or "")
        fval = str(getattr(feat, "feature_value", "") or "")
        fdesc = str(getattr(feat, "description", "") or "")
        if fname == "url_redirect_chain":
            match = _REDIRECT_FINAL_RE.search(fdesc)
            if match:
                root = _normalize_url_root(match.group(1))
                if root:
                    resolved_candidates.append(root)
        elif fname == "url_ssrf_blocked" and fval:
            root = _normalize_url_root(fval)
            if root:
                resolved_candidates.append(root)

    content_candidates: list[str] = []
    if channel_val == ReportChannel.URL.value:
        root = _normalize_url_root(content)
        if root:
            content_candidates.append(root)

    for match in _URL_RE.finditer(content):
        root = _normalize_url_root(match.group(0))
        if root:
            content_candidates.append(root)

    # Prefer non-shortener resolved domain when available; ignore generic shorteners alone.
    for cand in [*resolved_candidates, *content_candidates]:
        if cand not in URL_SHORTENERS:
            return cand

    return None


def _extract_upi_vpa(content: str) -> str | None:
    """Extract a normalized Indian UPI VPA handle while ignoring standard email domains."""
    for uri_match in _UPI_URI_RE.finditer(content):
        try:
            params = parse_qs(urlsplit(uri_match.group(0)).query, keep_blank_values=False)
            pa_vals = params.get("pa")
            if pa_vals and "@" in pa_vals[0]:
                vpa = pa_vals[0].strip().lower()
                if vpa:
                    return vpa
        except ValueError:
            continue

    label_match = _VPA_LABEL_RE.search(content)
    if label_match:
        return label_match.group(1).strip().lower()

    for match in _HANDLE_RE.finditer(content):
        candidate = match.group(1).strip().lower()
        domain_part = candidate.split("@", 1)[1]
        if domain_part in GENERIC_EMAIL_DOMAINS:
            continue
        if "." not in domain_part or domain_part in KNOWN_UPI_HANDLES:
            return candidate

    return None


def _extract_indian_mobile(content: str) -> str | None:
    """Extract a normalized +91-XXXXXXXXXX mobile number from SMS/email/image text."""
    match = _IN_PHONE_RE.search(content)
    if not match:
        return None
    digits = re.sub(r"\D", "", match.group(1))
    if len(digits) != 10:
        return None
    return f"+91-{digits}"


def _normalize_text_for_similarity(content: str, channel_val: str) -> tuple[str, frozenset[str]]:
    """Normalize SMS/email/image body text by stripping URLs, digits, punctuation, and stopwords."""
    cleaned = content
    if channel_val == ReportChannel.IMAGE.value:
        cleaned = re.sub(r"^\[Image/QR Scan - [^\]]+\]\s*", "", cleaned)
        cleaned = re.sub(r"\s*\|\s*Links:\s*.*$", "", cleaned)

    cleaned = cleaned.lower()
    cleaned = _URL_RE.sub(" ", cleaned)
    cleaned = _UPI_URI_RE.sub(" ", cleaned)
    cleaned = re.sub(r"\d+", " ", cleaned)
    cleaned = re.sub(r"[^a-z\s]", " ", cleaned)
    tokens = [tok for tok in cleaned.split() if len(tok) > 1 and tok not in TEXT_STOPWORDS]
    norm_text = " ".join(tokens)
    return norm_text, frozenset(tokens)


def _extract_signature(report: Any) -> _ReportSignature:
    content = str(getattr(report, "content", "") or "")
    channel = getattr(report, "channel", None)
    channel_val = channel.value if isinstance(channel, ReportChannel) else str(channel or "")
    risk_features = getattr(report, "risk_features", None) or []

    domain = _extract_domain_signature(report)
    if domain:
        return _ReportSignature(
            kind="domain",
            key=f"domain:{domain}",
            indicator=domain,
        )

    # Prefer non-reversible keyed HMAC-SHA256 PII hash features so raw UPI/phone PII never enters Neon or feeds.
    hashed_contact: str | None = None
    for feat in risk_features:
        fname = str(getattr(feat, "feature_name", "") or "")
        fval = str(getattr(feat, "feature_value", "") or "").strip()
        if fname == "pii_upi_hash" and fval:
            return _ReportSignature(
                kind="upi",
                key=fval,
                indicator="Redacted UPI Handle",
            )
        if fname == "pii_contact_hash" and fval and hashed_contact is None:
            hashed_contact = fval
    if hashed_contact is not None:
        return _ReportSignature(
            kind="contact",
            key=hashed_contact,
            indicator="Redacted Contact",
        )

    vpa = _extract_upi_vpa(content)
    if vpa:
        return _ReportSignature(
            kind="upi",
            key=f"upi:{vpa}",
            indicator=vpa,
        )

    mobile = _extract_indian_mobile(content)
    if mobile:
        return _ReportSignature(
            kind="contact",
            key=f"contact:{mobile}",
            indicator=mobile,
        )

    if channel_val in (ReportChannel.SMS.value, ReportChannel.EMAIL.value, ReportChannel.IMAGE.value):
        norm_text, tokens = _normalize_text_for_similarity(content, channel_val)
        if len(norm_text) >= MIN_SIMILARITY_TEXT_LEN and len(tokens) >= 3:
            return _ReportSignature(
                kind="text_candidate",
                key="",
                indicator="Similar Scam Template",
                norm_text=norm_text,
                tokens=tokens,
            )

    digest = hashlib.sha1(content.strip().lower().encode("utf-8")).hexdigest()[:8]
    return _ReportSignature(
        kind="none",
        key=f"unique:{digest}",
        indicator="Unique Indicator",
    )


def _texts_similar(sig_a: _ReportSignature, sig_b: _ReportSignature) -> bool:
    if sig_a.norm_text == sig_b.norm_text:
        return True
    len_a, len_b = len(sig_a.norm_text), len(sig_b.norm_text)
    if max(len_a, len_b) == 0:
        return False

    union = len(sig_a.tokens | sig_b.tokens)
    if union > 0:
        jaccard = len(sig_a.tokens & sig_b.tokens) / union
        if jaccard >= JACCARD_SIMILARITY_THRESHOLD:
            return True

    if abs(len_a - len_b) / max(len_a, len_b) > 0.35:
        return False
    return difflib.SequenceMatcher(None, sig_a.norm_text, sig_b.norm_text).ratio() >= SEQUENCE_SIMILARITY_THRESHOLD


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _report_timestamp(report: Any) -> datetime | None:
    return _ensure_utc(getattr(report, "created_at", None) or getattr(report, "updated_at", None))


def attach_wave_clusters(
    target_reports: list[Any],
    corpus_reports: list[Any],
) -> dict[int, WaveClusterInfo]:
    """Group target reports against corpus_reports into domain, UPI/contact, or text waves."""
    if not target_reports:
        return {}

    dedup_corpus: dict[int, Any] = {}
    for item in [*corpus_reports, *target_reports]:
        rid = getattr(item, "id", None)
        if rid is not None and rid not in dedup_corpus:
            dedup_corpus[rid] = item

    signatures: dict[int, _ReportSignature] = {
        rid: _extract_signature(rep) for rid, rep in dedup_corpus.items()
    }

    exact_groups: dict[str, list[int]] = defaultdict(list)
    text_candidates: list[int] = []

    for rid in dedup_corpus:
        sig = signatures[rid]
        if sig.kind in ("domain", "upi", "contact", "none"):
            exact_groups[sig.key].append(rid)
        else:
            text_candidates.append(rid)

    # Coalesce identical normalized text strings first, then cluster distinct templates via Union-Find.
    by_norm_text: dict[str, list[int]] = defaultdict(list)
    for rid in text_candidates:
        by_norm_text[signatures[rid].norm_text].append(rid)

    unique_norms = list(by_norm_text.keys())
    parent = list(range(len(unique_norms)))

    def _find(idx: int) -> int:
        while parent[idx] != idx:
            parent[idx] = parent[parent[idx]]
            idx = parent[idx]
        return idx

    def _union(i: int, j: int) -> None:
        ri, rj = _find(i), _find(j)
        if ri != rj:
            parent[rj] = ri

    norm_sigs = [signatures[by_norm_text[n][0]] for n in unique_norms]
    for i in range(len(unique_norms)):
        for j in range(i + 1, len(unique_norms)):
            if _find(i) != _find(j) and _texts_similar(norm_sigs[i], norm_sigs[j]):
                _union(i, j)

    text_components: dict[int, list[str]] = defaultdict(list)
    for i, norm in enumerate(unique_norms):
        text_components[_find(i)].append(norm)

    cluster_by_rid: dict[int, WaveClusterInfo] = {}

    def _build_cluster_info(
        cluster_key: str,
        cluster_type: str,
        indicator: str,
        member_ids: list[int],
    ) -> WaveClusterInfo:
        # Anti-wave poisoning: deduplicate counts by unique reporter account (user_id).
        unique_reporters: set[str] = set()
        for rid in member_ids:
            uid = getattr(dedup_corpus[rid], "user_id", None)
            unique_reporters.add(f"user:{uid}" if uid is not None else f"report:{rid}")
        count = len(unique_reporters)
        is_wave = count >= 2
        timestamps = [
            ts for rid in member_ids if (ts := _report_timestamp(dedup_corpus[rid])) is not None
        ]
        latest_ts = max(timestamps) if timestamps else None
        return WaveClusterInfo(
            cluster_key=cluster_key,
            cluster_type=cluster_type,
            indicator=indicator,
            match_count=count,
            is_active_wave=is_wave,
            label=f"Active Wave — Seen {count} Times" if is_wave else None,
            latest_seen_at=latest_ts,
        )

    for key, member_ids in exact_groups.items():
        first_sig = signatures[member_ids[0]]
        ctype = "text_similarity" if first_sig.kind == "none" else first_sig.kind
        info = _build_cluster_info(
            cluster_key=key,
            cluster_type=ctype,
            indicator=first_sig.indicator,
            member_ids=member_ids,
        )
        for rid in member_ids:
            cluster_by_rid[rid] = info

    for comp_norms in text_components.values():
        canonical = min(comp_norms)
        short_hash = hashlib.sha1(canonical.encode("utf-8")).hexdigest()[:8]
        member_ids = [rid for norm in comp_norms for rid in by_norm_text[norm]]
        unique_reporters = {
            (
                f"user:{getattr(dedup_corpus[rid], 'user_id', None)}"
                if getattr(dedup_corpus[rid], "user_id", None) is not None
                else f"report:{rid}"
            )
            for rid in member_ids
        }
        indicator = "Similar Scam Template" if len(unique_reporters) >= 2 else "Unique Text Pattern"
        info = _build_cluster_info(
            cluster_key=f"wave:text-{short_hash}",
            cluster_type="text_similarity",
            indicator=indicator,
            member_ids=member_ids,
        )
        for rid in member_ids:
            cluster_by_rid[rid] = info

    return {
        rep.id: cluster_by_rid[rep.id]
        for rep in target_reports
        if getattr(rep, "id", None) in cluster_by_rid
    }


def to_wave_cluster_response(info: WaveClusterInfo) -> WaveClusterResponse:
    """Convert internal WaveClusterInfo dataclass to API response schema."""
    return WaveClusterResponse(
        cluster_key=info.cluster_key,
        cluster_type=info.cluster_type,
        indicator=info.indicator,
        match_count=info.match_count,
        is_active_wave=info.is_active_wave,
        label=info.label,
        latest_seen_at=info.latest_seen_at,
    )


def summarize_top_waves(
    clusters: dict[int, WaveClusterInfo],
    limit: int = 6,
) -> list[WaveClusterResponse]:
    """Return deduplicated active scam waves sorted by occurrence count and recency."""
    by_key: dict[str, WaveClusterInfo] = {}
    for info in clusters.values():
        if not info.is_active_wave:
            continue
        existing = by_key.get(info.cluster_key)
        if existing is None or info.match_count > existing.match_count:
            by_key[info.cluster_key] = info

    epoch = datetime.min.replace(tzinfo=timezone.utc)
    ordered = sorted(
        by_key.values(),
        key=lambda item: (item.match_count, item.latest_seen_at or epoch),
        reverse=True,
    )
    return [to_wave_cluster_response(item) for item in ordered[:limit]]


@dataclass(slots=True)
class _CorpusFeature:
    feature_name: str
    feature_value: str
    description: str


@dataclass(slots=True)
class _CorpusReport:
    id: int
    user_id: int | None
    channel: Any
    content: str
    created_at: datetime | None
    updated_at: datetime | None
    risk_features: list[_CorpusFeature]


def load_wave_corpus(
    db: Session,
    *,
    confirmed_only: bool,
    limit: int = 500,
) -> list[_CorpusReport]:
    """Fetch minimal report columns and wave features in one SQL query for wave clustering."""
    status_filter = (
        Report.status == ReportStatus.CONFIRMED
        if confirmed_only
        else Report.status != ReportStatus.FALSE_POSITIVE
    )
    wave_base = (
        select(
            Report.id.label("id"),
            Report.user_id.label("user_id"),
            Report.channel.label("channel"),
            Report.content.label("content"),
            Report.created_at.label("created_at"),
            Report.updated_at.label("updated_at"),
        )
        .where(status_filter)
        .order_by(Report.created_at.desc(), Report.id.desc())
        .limit(limit)
        .subquery("wave_base")
    )
    stmt = (
        select(
            wave_base.c.id,
            wave_base.c.user_id,
            wave_base.c.channel,
            wave_base.c.content,
            wave_base.c.created_at,
            wave_base.c.updated_at,
            RiskFeature.feature_name,
            RiskFeature.feature_value,
            RiskFeature.description,
        )
        .select_from(wave_base)
        .outerjoin(
            RiskFeature,
            (RiskFeature.report_id == wave_base.c.id)
            & RiskFeature.feature_name.in_(
                ("url_redirect_chain", "url_ssrf_blocked", "pii_upi_hash", "pii_contact_hash")
            ),
        )
        .order_by(wave_base.c.created_at.desc(), wave_base.c.id.desc())
    )

    corpus_by_id: dict[int, _CorpusReport] = {}
    for row in db.execute(stmt).all():
        entry = corpus_by_id.get(row.id)
        if entry is None:
            entry = _CorpusReport(
                id=row.id,
                user_id=row.user_id,
                channel=row.channel,
                content=row.content,
                created_at=row.created_at,
                updated_at=row.updated_at,
                risk_features=[],
            )
            corpus_by_id[row.id] = entry
        if row.feature_name is not None:
            entry.risk_features.append(
                _CorpusFeature(
                    feature_name=str(row.feature_name),
                    feature_value=str(row.feature_value or ""),
                    description=str(row.description or ""),
                )
            )
    return list(corpus_by_id.values())
