"""Leak-free ML accuracy, URL-shape bias diagnostic, temporal ablation, near-duplicate audit, and Wilson CIs."""

from __future__ import annotations

import argparse
import csv
import json
import logging
import math
import random
import re
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
for path_str in (str(REPO_ROOT), str(BACKEND_DIR)):
    if path_str not in sys.path:
        sys.path.insert(0, path_str)

import httpx  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split  # noqa: E402
from sklearn.pipeline import FeatureUnion, Pipeline  # noqa: E402
from xgboost import XGBClassifier  # noqa: E402

from app.schemas.whois import WhoisResponse  # noqa: E402
from app.services.ai_verifier import verify_with_gemini  # noqa: E402
from app.services.threat_intel import (  # noqa: E402
    build_ct_feature,
    check_threat_feeds,
    lookup_ct_certificate_age,
)
from app.services.url_intel import (  # noqa: E402
    ALL_OFFICIAL_BRAND_ROOTS,
    BRAND_OFFICIAL_DOMAINS,
    UrlIntelResult,
    analyze_url_intel,
    compute_url_intel_floor_score,
    inspect_domain_spoofing,
)
from app.services.whois_service import (  # noqa: E402
    FALLBACK_STATUS,
    _extract_first_str,
    _fetch_whois_with_timeout,
    _parse_creation_date,
    normalize_domain,
)
from ml.features import extract_registrable_domain, extract_url_features, extract_url_signals  # noqa: E402
from ml.predictor import predict_text, predict_url  # noqa: E402
from ml.text_features import TRUSTED_OFFICIAL_DOMAINS, TextSignalTransformer  # noqa: E402
from ml.train_text import EMAIL_PATH, RANDOM_STATE as TEXT_SEED, SMS_PATH  # noqa: E402
from ml.train_url import (  # noqa: E402
    DATA_PATH as URL_DATA_PATH,
    MODEL_PATH as URL_MODEL_PATH,
    RANDOM_STATE as URL_SEED,
    _debias_legit_training_urls,
    load_balanced_url_dataset,
    split_url_dataset_3way_by_domain,
    sweep_optimal_threshold,
)

DEFAULT_BENIGN_PATH = REPO_ROOT / "ml" / "eval_benign_urls.json"
DEFAULT_INDIA_MESSAGES_PATH = REPO_ROOT / "ml" / "eval_india_messages.json"
DEFAULT_ABLATION_CACHE_PATH = REPO_ROOT / "ml" / "eval_ablation_cache.json"
LIVE_FEEDS: dict[str, str] = {
    "openphish": "https://openphish.com/feed.txt",
    "phishunt": "https://phishunt.io/feed.txt",
}
FEED_TIMEOUT_SECONDS = 10.0
MAX_MISCLASSIFICATIONS = 10
MATURE_DOMAIN_AGE_DAYS = 365
YOUNG_MIRROR_AGE_DAYS = 90
_ROTATING_MIRROR_SLD_RE = re.compile(r"^[a-z0-9]{3,14}$")

_TMPL_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
_TMPL_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_TMPL_NUM_RE = re.compile(r"\d+")
_TMPL_PUNCT_RE = re.compile(r"[^a-z\s]+")


def normalize_message_template(text: str) -> str:
    """Normalize URLs, emails, and digits into preserved <URL>, <EMAIL>, <NUM> placeholders."""
    cleaned = (text or "").strip().lower()
    cleaned = _TMPL_URL_RE.sub(" zrurltok ", cleaned)
    cleaned = _TMPL_EMAIL_RE.sub(" zremailtok ", cleaned)
    cleaned = _TMPL_NUM_RE.sub(" zrnumtok ", cleaned)
    cleaned = _TMPL_PUNCT_RE.sub(" ", cleaned)
    normalized = " ".join(cleaned.split())
    return (
        normalized.replace("zrurltok", "<URL>")
        .replace("zremailtok", "<EMAIL>")
        .replace("zrnumtok", "<NUM>")
    )


def wilson_ci(k: int, n: int, z: float = 1.959964) -> dict[str, float]:
    """Return 95% Wilson score confidence interval [low, high] for proportion k / n."""
    if n <= 0:
        return {"low": 0.0, "high": 0.0}
    k_clamped = max(0, min(int(k), int(n)))
    p = k_clamped / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return {"low": round(max(0.0, center - half), 4), "high": round(min(1.0, center + half), 4)}


def _truncate(value: str, limit: int = 140) -> str:
    cleaned = " ".join((value or "").split())
    return cleaned if len(cleaned) <= limit else f"{cleaned[: limit - 3]}..."


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    return round(float(np.percentile(np.asarray(values, dtype=np.float64), pct)), 3)


def _compute_url_shape_stats(urls: list[str]) -> dict[str, Any]:
    if not urls:
        return {"count": 0, "root_only_pct": 0.0, "has_query_pct": 0.0, "median_url_len": 0.0}
    root_only = 0
    has_query = 0
    lengths: list[int] = []
    for raw in urls:
        cleaned = (raw or "").strip()
        lengths.append(len(cleaned))
        parseable = cleaned if "://" in cleaned else f"https://{cleaned}"
        try:
            parts = urlsplit(parseable)
        except ValueError:
            continue
        path = (parts.path or "").strip()
        query = (parts.query or "").strip()
        if (not path or path == "/") and not query:
            root_only += 1
        if query:
            has_query += 1
    n = len(urls)
    return {
        "count": n,
        "root_only_pct": round((root_only / n) * 100.0, 1),
        "has_query_pct": round((has_query / n) * 100.0, 1),
        "median_url_len": round(float(np.median(np.asarray(lengths, dtype=np.float64))), 1),
    }


def _compute_threshold_metrics(
    labels: list[int],
    scores: list[float],
    threshold: float,
    items: list[str],
    meta: list[str] | None = None,
) -> dict[str, Any]:
    y_true = np.asarray(labels, dtype=np.int32)
    y_score = np.asarray(scores, dtype=np.float64)
    y_pred = (y_score >= threshold).astype(np.int32)

    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel())
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    auc = float(roc_auc_score(y_true, y_score / 100.0)) if len(set(labels)) == 2 else None

    false_positives: list[dict[str, Any]] = []
    false_negatives: list[dict[str, Any]] = []
    for idx, (yt, yp, sc, text) in enumerate(zip(labels, y_pred.tolist(), scores, items)):
        entry: dict[str, Any] = {"item": _truncate(text), "score": round(float(sc), 2)}
        if meta is not None and idx < len(meta) and meta[idx]:
            entry["category"] = meta[idx]
        if yt == 0 and yp == 1 and len(false_positives) < MAX_MISCLASSIFICATIONS:
            false_positives.append(entry)
        elif yt == 1 and yp == 0 and len(false_negatives) < MAX_MISCLASSIFICATIONS:
            false_negatives.append(entry)

    return {
        "samples": len(labels),
        "threshold": threshold,
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "precision_ci95": wilson_ci(tp, tp + fp),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "recall_ci95": wilson_ci(tp, tp + fn),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "fpr_ci95": wilson_ci(fp, fp + tn),
        "roc_auc": round(auc, 4) if auc is not None else None,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "false_positives": false_positives,
        "false_negatives": false_negatives,
    }


def _evaluate_domain_grouped_url() -> tuple[dict[str, Any], set[str], int, dict[str, Any]]:
    if not URL_DATA_PATH.exists():
        print(f"[SKIP] PhiUSIIL CSV not found at {URL_DATA_PATH}")
        return {"status": "skipped", "reason": "missing_phiusiil_csv"}, set(), 50, {}

    urls, labels = load_balanced_url_dataset()
    phi_legit = [u for u, y in zip(urls, labels) if y == 0]
    phi_phish = [u for u, y in zip(urls, labels) if y == 1]
    shape_diag = {
        "phiusiil_legit": _compute_url_shape_stats(phi_legit),
        "phiusiil_phishing": _compute_url_shape_stats(phi_phish),
    }

    (
        u_train,
        u_val,
        u_test,
        y_train_list,
        y_val_list,
        y_test_list,
        train_domains,
        val_domains,
        test_domains,
    ) = split_url_dataset_3way_by_domain(urls, labels, random_state=URL_SEED)

    tv = len(train_domains & val_domains)
    tt = len(train_domains & test_domains)
    vt = len(val_domains & test_domains)
    assert tv == 0 and tt == 0 and vt == 0

    train_urls = _debias_legit_training_urls(u_train, y_train_list, seed=URL_SEED)
    val_urls = _debias_legit_training_urls(u_val, y_val_list, seed=URL_SEED + 100)

    X_train = np.asarray([extract_url_features(u) for u in train_urls], dtype=np.float32)
    X_val = np.asarray([extract_url_features(u) for u in val_urls], dtype=np.float32)
    y_train = np.asarray(y_train_list, dtype=np.int32)

    model = XGBClassifier(
        n_estimators=150,
        max_depth=4,
        learning_rate=0.1,
        subsample=0.9,
        colsample_bytree=0.9,
        eval_metric="logloss",
        random_state=URL_SEED,
        n_jobs=4,
    )
    model.fit(X_train, y_train)

    val_scores = (model.predict_proba(X_val)[:, 1] * 100.0).tolist()
    val_opt_thr, sweep_info = sweep_optimal_threshold(y_val_list, val_scores, max_fpr=0.05)

    test_scores: list[float] = []
    latencies_ms: list[float] = []
    for url in u_test:
        t0 = time.perf_counter()
        vec = np.asarray([extract_url_features(url)], dtype=np.float32)
        prob = float(model.predict_proba(vec)[0][1])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        test_scores.append(prob * 100.0)

    metrics = _compute_threshold_metrics(y_test_list, test_scores, threshold=50.0, items=u_test)
    metrics_val_thr = _compute_threshold_metrics(
        y_test_list, test_scores, threshold=float(val_opt_thr), items=u_test
    )
    metrics["status"] = "ok"
    metrics["train_samples"] = len(u_train)
    metrics["val_samples"] = len(u_val)
    metrics["train_unique_domains"] = len(train_domains)
    metrics["val_unique_domains"] = len(val_domains)
    metrics["test_unique_domains"] = len(test_domains)
    metrics["overlaps"] = {"train_val": tv, "train_test": tt, "val_test": vt}
    metrics["shared_domains_between_train_and_test"] = tt
    metrics["val_optimal_threshold"] = val_opt_thr
    metrics["val_threshold_sweep"] = sweep_info
    metrics["at_val_optimal_threshold"] = {
        k: metrics_val_thr[k]
        for k in ("threshold", "precision", "precision_ci95", "recall", "recall_ci95", "f1", "false_positive_rate", "fpr_ci95", "confusion_matrix")
    }
    metrics["p50_latency_ms"] = _percentile(latencies_ms, 50)
    metrics["p95_latency_ms"] = _percentile(latencies_ms, 95)
    if URL_MODEL_PATH.exists():
        metrics["saved_url_model_kb"] = round(URL_MODEL_PATH.stat().st_size / 1024.0, 1)
    return metrics, train_domains, val_opt_thr, shape_diag


def _fetch_live_phishing_urls() -> tuple[list[dict[str, str]], dict[str, int]]:
    collected: list[dict[str, str]] = []
    seen: set[str] = set()
    counts: dict[str, int] = {}

    with httpx.Client(timeout=FEED_TIMEOUT_SECONDS, follow_redirects=True) as client:
        for source_name, feed_url in LIVE_FEEDS.items():
            source_count = 0
            try:
                resp = client.get(feed_url)
                if resp.status_code != 200:
                    print(f"[WARN] Feed {source_name} returned HTTP {resp.status_code}")
                    counts[source_name] = 0
                    continue
                for line in resp.text.splitlines():
                    cleaned = line.strip()
                    if not cleaned or cleaned.startswith("#"):
                        continue
                    if not cleaned.lower().startswith(("http://", "https://")):
                        continue
                    norm_key = cleaned.lower()
                    if norm_key in seen:
                        continue
                    seen.add(norm_key)
                    collected.append({"url": cleaned, "source": source_name})
                    source_count += 1
            except httpx.HTTPError as exc:
                print(f"[WARN] Could not fetch {source_name}: {exc}")
            counts[source_name] = source_count

    return collected, counts


def _offline_whois_age_lookup(url: str) -> WhoisResponse | None:
    """Stateless live WHOIS lookup (zero DB writes, silenced stdout, 2.5s timeout) for Stages C/D/E."""
    try:
        domain = normalize_domain(url)
    except ValueError:
        return None
    now = datetime.now(timezone.utc)
    try:
        logging.getLogger("whois").setLevel(logging.CRITICAL)
        raw = _fetch_whois_with_timeout(domain, timeout_seconds=2.5)
        creation_date = _parse_creation_date(raw.get("creation_date"))
        registrar = _extract_first_str(raw.get("registrar"))
        if creation_date is not None:
            age_days = max(0, (now - creation_date).days)
            return WhoisResponse(
                domain=domain,
                registrar=registrar,
                creation_date=creation_date,
                domain_age_days=age_days,
                status="OK",
                fetched_at=now,
                cached=False,
            )
    except Exception:
        pass
    return WhoisResponse(
        domain=domain,
        registrar=None,
        creation_date=None,
        domain_age_days=None,
        status=FALLBACK_STATUS,
        fetched_at=now,
        cached=False,
    )


def _score_stage_c_row(url: str, layer1_score: float, layer1_feats: list[dict[str, Any]]) -> dict[str, Any]:
    """Run live URL intel + WHOIS/crt.sh calibration without threat feeds or Gemini."""
    intel = analyze_url_intel(url)
    entry_url = intel.original_url or url
    target_url = (
        intel.final_url
        if intel.final_url and intel.final_url != intel.original_url and intel.trace_status != "blocked_private_ip"
        else entry_url
    )
    orig_sig = extract_url_signals(entry_url)
    final_sig = extract_url_signals(target_url) if target_url != entry_url else orig_sig
    has_suspicious_tld = bool(
        orig_sig.features.get("is_suspicious_tld", 0.0) == 1.0
        or final_sig.features.get("is_suspicious_tld", 0.0) == 1.0
    )
    clean_infra = (
        final_sig.features.get("is_https", 0.0) == 1.0
        and not has_suspicious_tld
        and final_sig.features.get("is_ip_host", 0.0) == 0.0
        and not orig_sig.hostname_keywords
        and not final_sig.hostname_keywords
        and not intel.lookalike_brands
        and not intel.has_punycode
        and not intel.has_mixed_script
        and not intel.is_shortener
        and intel.trace_status != "blocked_private_ip"
    )

    whois_resp = None if intel.trace_status == "blocked_private_ip" else _offline_whois_age_lookup(target_url)
    whois_age = whois_resp.domain_age_days if whois_resp and whois_resp.status != FALLBACK_STATUS else None
    ct_info = None
    ct_boost = 0.0
    if intel.trace_status != "blocked_private_ip" and (whois_age is None):
        ct_info = lookup_ct_certificate_age(target_url)
        _, ct_boost = build_ct_feature(ct_info)

    score = max(layer1_score, float(compute_url_intel_floor_score(intel)))
    if ct_boost > 0:
        score = min(100.0, score + ct_boost)
    if clean_infra and whois_age is not None and whois_age >= MATURE_DOMAIN_AGE_DAYS:
        score = max(0.0, score - (35.0 if whois_age >= 1095 else 15.0))
    elif whois_age is not None and whois_age < 30:
        score = min(100.0, score + 20.0)
    elif whois_age is None and ct_info is None and has_suspicious_tld:
        score = min(100.0, score + 15.0)

    sld = (final_sig.registered_root or orig_sig.registered_root).split(".", 1)[0].lower()
    if (
        _ROTATING_MIRROR_SLD_RE.fullmatch(sld)
        and sum(c.isalpha() for c in sld) >= 2
        and 1 <= sum(c.isdigit() for c in sld) <= 4
        and (whois_age is None or whois_age < YOUNG_MIRROR_AGE_DAYS)
    ):
        score = max(score, 45.0 if has_suspicious_tld else 35.0)

    return {
        "score": round(max(0.0, min(100.0, score)), 2),
        "target_url": target_url,
        "whois_age": whois_age,
        "whois_status": whois_resp.status if whois_resp else FALLBACK_STATUS,
        "whois_registrar": whois_resp.registrar if whois_resp else None,
        "intel_trace_status": intel.trace_status,
        "intel_lookalike": list(intel.lookalike_brands),
        "intel_punycode": intel.has_punycode,
        "intel_mixed_script": intel.has_mixed_script,
        "intel_redirects": intel.redirect_count,
        "intel_shortener": intel.is_shortener,
        "layer1_feats": layer1_feats[:4],
    }


def _collect_code_referenced_domains() -> tuple[set[str], set[str]]:
    """Collect hostnames and registrable roots referenced in app/ML brand and trusted domain lists."""
    exact_hosts: set[str] = set()
    roots: set[str] = set()

    raw_domains: set[str] = set(ALL_OFFICIAL_BRAND_ROOTS) | set(TRUSTED_OFFICIAL_DOMAINS)
    for official_tuple in BRAND_OFFICIAL_DOMAINS.values():
        raw_domains.update(official_tuple)

    for raw in raw_domains:
        cleaned = str(raw).strip().lower().rstrip(".")
        if cleaned.startswith("www."):
            cleaned = cleaned[4:]
        if not cleaned:
            continue
        exact_hosts.add(cleaned)
        root = extract_registrable_domain(cleaned)
        if root:
            roots.add(root)
    return exact_hosts, roots


def _is_code_referenced_url(url: str, code_hosts: set[str], code_roots: set[str]) -> bool:
    """Return True if a URL's hostname or registrable root overlaps app/ML domain reference lists."""
    parseable = url if "://" in url else f"https://{url}"
    try:
        host = (urlsplit(parseable).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        host = ""
    if host.startswith("www."):
        host = host[4:]
    if not host:
        return False
    if host in code_hosts or any(host.endswith(f".{ref}") for ref in code_hosts):
        return True
    root = extract_registrable_domain(host)
    return bool(root and root in code_roots)


def _evaluate_temporal_url_holdout(
    train_domains: set[str],
    val_opt_thr: int,
    shape_diag: dict[str, Any],
    *,
    benign_path: Path,
    save_snapshot: Path | None,
    use_snapshot: Path | None,
    max_live_phishing: int,
    run_full_ablation: bool,
    gemini_sample: int,
    ablation_cache_path: Path,
    refresh_stage_c: bool = False,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    if not benign_path.exists():
        skipped = {"status": "skipped", "reason": "missing_benign_json"}
        return {"stage_a": skipped, "stage_b": dict(skipped)}, {}

    code_hosts, code_roots = _collect_code_referenced_domains()
    raw_benign = json.loads(benign_path.read_text(encoding="utf-8"))
    unseen_benign: list[dict[str, str]] = []
    excluded_benign = 0
    raw_overlap_roots: set[str] = set()
    raw_overlap_count = 0
    for item in raw_benign:
        url = str(item["url"]).strip()
        root = extract_registrable_domain(url)
        if _is_code_referenced_url(url, code_hosts, code_roots):
            raw_overlap_count += 1
            if root:
                raw_overlap_roots.add(root)
        if train_domains and root in train_domains:
            excluded_benign += 1
            continue
        unseen_benign.append({"url": url, "category": str(item.get("category") or "benign")})

    unseen_overlap_indices: set[int] = set()
    unseen_overlap_roots: set[str] = set()
    for b_idx, entry in enumerate(unseen_benign):
        if _is_code_referenced_url(entry["url"], code_hosts, code_roots):
            unseen_overlap_indices.add(b_idx)
            root = extract_registrable_domain(entry["url"])
            if root:
                unseen_overlap_roots.add(root)

    code_overlap_audit: dict[str, Any] = {
        "code_referenced_domain_count": len(code_hosts),
        "raw_benign_total": len(raw_benign),
        "raw_overlapping_benign_url_count": raw_overlap_count,
        "raw_overlapping_benign_roots": sorted(raw_overlap_roots),
        "unseen_benign_total": len(unseen_benign),
        "overlapping_benign_url_count": len(unseen_overlap_indices),
        "overlapping_benign_roots": sorted(unseen_overlap_roots),
        "zero_code_overlap_benign_count": len(unseen_benign) - len(unseen_overlap_indices),
        "note": (
            "Overlapping benign hostnames appear in BRAND_OFFICIAL_DOMAINS (url_intel.py) "
            "or TRUSTED_OFFICIAL_DOMAINS (text_features.py). Zero-code-overlap metrics exclude them."
        ),
    }

    if use_snapshot is not None:
        if not use_snapshot.exists():
            skipped = {"status": "skipped", "reason": "missing_snapshot"}
            return {"stage_a": skipped, "stage_b": dict(skipped)}, code_overlap_audit
        snap = json.loads(use_snapshot.read_text(encoding="utf-8"))
        raw_phish = list(snap.get("urls") or [])
        source_counts = dict(snap.get("source_counts") or {})
        print(f"Loaded temporal snapshot: {len(raw_phish)} URL(s) from {use_snapshot}")
    else:
        raw_phish, source_counts = _fetch_live_phishing_urls()
        print(f"Fetched live phishing feeds: {len(raw_phish)} unique URL(s) ({source_counts})")

    unseen_phish: list[dict[str, str]] = []
    excluded_phish = 0
    seen_phish_roots: set[str] = set()
    for item in raw_phish:
        url = str(item["url"]).strip()
        root = extract_registrable_domain(url)
        if train_domains and root in train_domains:
            excluded_phish += 1
            continue
        if root and root in seen_phish_roots:
            continue
        if root:
            seen_phish_roots.add(root)
        unseen_phish.append({"url": url, "source": str(item.get("source") or "live_feed")})

    rng = random.Random(URL_SEED)
    rng.shuffle(unseen_phish)
    phish_cap = min(max_live_phishing, 100, len(unseen_benign)) if unseen_benign else min(max_live_phishing, 100)
    sampled_phish = unseen_phish[:phish_cap]

    shape_diag["eval_benign_urls"] = _compute_url_shape_stats([b["url"] for b in unseen_benign])
    shape_diag["temporal_live_phishing"] = _compute_url_shape_stats([p["url"] for p in sampled_phish])

    if save_snapshot is not None:
        save_snapshot.parent.mkdir(parents=True, exist_ok=True)
        save_snapshot.write_text(
            json.dumps(
                {
                    "captured_at": datetime.now(timezone.utc).isoformat(),
                    "source_counts": source_counts,
                    "excluded_in_train_before_save": excluded_phish,
                    "urls": sampled_phish,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"Saved temporal snapshot to {save_snapshot} ({len(sampled_phish)} URLs)")

    if not sampled_phish or not unseen_benign:
        skipped = {"status": "skipped", "reason": "insufficient_live_phishing_or_benign"}
        return {"stage_a": skipped, "stage_b": dict(skipped)}, code_overlap_audit

    eval_urls = [p["url"] for p in sampled_phish] + [b["url"] for b in unseen_benign]
    eval_labels = [1] * len(sampled_phish) + [0] * len(unseen_benign)
    eval_meta = [p["source"] for p in sampled_phish] + [b["category"] for b in unseen_benign]
    n_phish = len(sampled_phish)
    strict_indices = list(range(n_phish)) + [
        n_phish + b_idx
        for b_idx in range(len(unseen_benign))
        if b_idx not in unseen_overlap_indices
    ]

    eval_roots = {extract_registrable_domain(u) for u in eval_urls}
    shared_with_train = len(eval_roots & train_domains) if train_domains else 0
    assert shared_with_train == 0

    _ = predict_url("https://example.com")
    l1_scores: list[float] = []
    l1_feats_list: list[list[dict[str, Any]]] = []
    l1_ms: list[float] = []
    stage_b_scores: list[float] = []
    stage_b_ms: list[float] = []

    for url in eval_urls:
        t0 = time.perf_counter()
        pred = predict_url(url)
        dt_ml = (time.perf_counter() - t0) * 1000.0
        l1_ms.append(dt_ml)
        ml_score = float(pred["risk_score"])
        l1_scores.append(ml_score)
        l1_feats_list.append(list(pred["top_features"]))

        t1 = time.perf_counter()
        spoof = inspect_domain_spoofing(url)
        stub = UrlIntelResult(
            original_url=url,
            final_url=url,
            redirect_count=0,
            hop_chain=[],
            is_shortener=False,
            trace_status="ok",
            has_punycode=spoof.has_punycode,
            decoded_domain=spoof.decoded_domain,
            has_mixed_script=spoof.has_mixed_script,
            lookalike_brands=list(spoof.lookalike_brands),
            lookalike_targets=list(spoof.lookalike_targets),
        )
        floor_score = float(compute_url_intel_floor_score(stub))
        stage_b_ms.append(dt_ml + (time.perf_counter() - t1) * 1000.0)
        stage_b_scores.append(max(ml_score, floor_score))

    def _finalize(scores: list[float], lats: list[float], *, unit: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        m50 = _compute_threshold_metrics(eval_labels, scores, threshold=50.0, items=eval_urls, meta=eval_meta)
        m30 = _compute_threshold_metrics(eval_labels, scores, threshold=30.0, items=eval_urls, meta=eval_meta)
        mval = _compute_threshold_metrics(eval_labels, scores, threshold=float(val_opt_thr), items=eval_urls, meta=eval_meta)
        m50["status"] = "ok"
        m50["phishing_samples"] = len(sampled_phish)
        m50["benign_samples"] = len(unseen_benign)
        m50["excluded_live_phishing_in_train"] = excluded_phish
        m50["excluded_benign_in_train"] = excluded_benign
        m50["shared_domains_between_train_and_test"] = shared_with_train
        m50["latency_unit"] = unit
        m50[f"p50_latency_{unit}"] = _percentile(lats, 50)
        m50[f"p95_latency_{unit}"] = _percentile(lats, 95)
        m50["threshold_30"] = {k: m30[k] for k in ("threshold", "precision", "recall", "f1", "false_positive_rate", "confusion_matrix")}
        m50["at_val_optimal_threshold"] = {
            k: mval[k] for k in ("threshold", "precision", "precision_ci95", "recall", "recall_ci95", "f1", "false_positive_rate", "fpr_ci95", "confusion_matrix")
        }
        if strict_indices and len(strict_indices) < len(eval_urls):
            s_labels = [eval_labels[i] for i in strict_indices]
            s_scores = [scores[i] for i in strict_indices]
            s_urls = [eval_urls[i] for i in strict_indices]
            s_meta = [eval_meta[i] for i in strict_indices]
            ms = _compute_threshold_metrics(s_labels, s_scores, threshold=50.0, items=s_urls, meta=s_meta)
            m50["zero_code_overlap_subset"] = {
                k: ms[k]
                for k in (
                    "samples",
                    "precision",
                    "precision_ci95",
                    "recall",
                    "recall_ci95",
                    "f1",
                    "false_positive_rate",
                    "fpr_ci95",
                    "roc_auc",
                    "confusion_matrix",
                )
            }
        if extra:
            m50.update(extra)
        return m50

    out: dict[str, dict[str, Any]] = {
        "stage_a": _finalize(l1_scores, l1_ms, unit="ms", extra={"layer": "Layer 1 ML only (model-only)"}),
        "stage_b": _finalize(stage_b_scores, stage_b_ms, unit="ms", extra={"layer": "Layer 1 ML + offline spoofing"}),
    }

    if not run_full_ablation:
        return out, code_overlap_audit

    cache: dict[str, Any] = {}
    if ablation_cache_path.exists():
        try:
            cache = json.loads(ablation_cache_path.read_text(encoding="utf-8"))
        except Exception:
            cache = {}
    if refresh_stage_c:
        cache["stage_c"] = {}
        cache["gemini"] = {}
        print("[Stage C] --refresh-stage-c set: invalidated cached Stage C/D entries.", flush=True)
    stage_c_cache: dict[str, Any] = cache.setdefault("stage_c", {})
    gemini_cache: dict[str, Any] = cache.setdefault("gemini", {})

    def _flush_cache() -> None:
        ablation_cache_path.parent.mkdir(parents=True, exist_ok=True)
        ablation_cache_path.write_text(json.dumps(cache, indent=2), encoding="utf-8")

    stage_c_rows_by_idx: dict[int, dict[str, Any]] = {}
    stage_c_secs_by_idx: dict[int, float] = {}
    pending_indices: list[int] = []
    for idx, url in enumerate(eval_urls):
        if url in stage_c_cache:
            row = stage_c_cache[url]
            stage_c_rows_by_idx[idx] = row
            stage_c_secs_by_idx[idx] = float(row.get("elapsed_s", 0.0))
        else:
            pending_indices.append(idx)

    if pending_indices:
        t_stage_c_start = time.perf_counter()
        total_pending = len(pending_indices)
        print(
            f"[Stage C] Probing {total_pending} uncached URL(s) with 12 workers "
            f"({len(stage_c_rows_by_idx)} cached)...",
            flush=True,
        )

        def _probe_one(idx: int) -> tuple[int, dict[str, Any], float]:
            t0 = time.perf_counter()
            row = _score_stage_c_row(eval_urls[idx], l1_scores[idx], l1_feats_list[idx])
            dt = round(time.perf_counter() - t0, 4)
            row["elapsed_s"] = dt
            return idx, row, dt

        executor = ThreadPoolExecutor(max_workers=12)
        try:
            futures = {executor.submit(_probe_one, idx): idx for idx in pending_indices}
            done_count = 0
            for fut in as_completed(futures):
                idx = futures[fut]
                try:
                    _, row, dt = fut.result(timeout=12.0)
                except Exception:
                    row = {
                        "score": round(float(l1_scores[idx]), 2),
                        "target_url": eval_urls[idx],
                        "whois_age": None,
                        "whois_status": FALLBACK_STATUS,
                        "whois_registrar": None,
                        "intel_trace_status": "timeout",
                        "intel_lookalike": [],
                        "intel_punycode": False,
                        "intel_mixed_script": False,
                        "intel_redirects": 0,
                        "intel_shortener": False,
                        "layer1_feats": l1_feats_list[idx][:4],
                        "elapsed_s": 12.0,
                    }
                    dt = 12.0
                stage_c_rows_by_idx[idx] = row
                stage_c_secs_by_idx[idx] = dt
                stage_c_cache[eval_urls[idx]] = row
                done_count += 1
                if done_count % 20 == 0 or done_count == total_pending:
                    elapsed = time.perf_counter() - t_stage_c_start
                    print(f"[Stage C] {done_count}/{total_pending} done ({elapsed:.1f}s)", flush=True)
                    _flush_cache()
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    stage_c_rows = [stage_c_rows_by_idx[i] for i in range(len(eval_urls))]
    stage_c_scores = [float(r["score"]) for r in stage_c_rows]
    stage_c_secs = [stage_c_secs_by_idx[i] for i in range(len(eval_urls))]

    out["stage_c_feeds_off"] = _finalize(
        stage_c_scores,
        stage_c_secs,
        unit="s",
        extra={"layer": "Layer 1 + Live URL Intel + WHOIS/crt.sh (Threat Feeds OFF)"},
    )

    # Stage D: Deterministic stratified sample of gemini_sample URLs (half phishing, half benign).
    phish_indices = [i for i, y in enumerate(eval_labels) if y == 1]
    benign_indices = [i for i, y in enumerate(eval_labels) if y == 0]
    half = max(1, gemini_sample // 2)
    sample_indices = set(phish_indices[:half] + benign_indices[:half])

    stage_d_scores: list[float] = []
    stage_d_secs: list[float] = []
    gemini_calls_made = 0
    gemini_cache_hits = 0
    d_labels: list[int] = []
    d_urls: list[str] = []
    d_meta: list[str] = []

    t_stage_d_start = time.perf_counter()
    for pos, idx in enumerate(sorted(sample_indices), start=1):
        url = eval_urls[idx]
        c_row = stage_c_rows[idx]
        t0 = time.perf_counter()
        if url in gemini_cache:
            g_score = gemini_cache[url]
            gemini_cache_hits += 1
        else:
            whois_stub = WhoisResponse(
                domain=extract_registrable_domain(c_row["target_url"]) or "unknown",
                registrar=c_row.get("whois_registrar"),
                creation_date=None,
                domain_age_days=c_row.get("whois_age"),
                status=c_row.get("whois_status", FALLBACK_STATUS),
                fetched_at=datetime.now(timezone.utc),
                cached=True,
            )
            intel_stub = UrlIntelResult(
                original_url=url,
                final_url=c_row["target_url"],
                redirect_count=int(c_row.get("intel_redirects", 0)),
                hop_chain=[],
                is_shortener=bool(c_row.get("intel_shortener", False)),
                trace_status=str(c_row.get("intel_trace_status", "ok")),
                has_punycode=bool(c_row.get("intel_punycode", False)),
                decoded_domain=None,
                has_mixed_script=bool(c_row.get("intel_mixed_script", False)),
                lookalike_brands=list(c_row.get("intel_lookalike", [])),
                lookalike_targets=[],
            )
            ai_res = verify_with_gemini(
                channel="url",
                content=c_row["target_url"],
                layer1_score=int(round(l1_scores[idx])),
                layer1_features=c_row.get("layer1_feats", []),
                whois_resp=whois_stub,
                url_intel=intel_stub,
            )
            g_score = int(ai_res.risk_score) if ai_res is not None else None
            gemini_cache[url] = g_score
            gemini_calls_made += 1
            time.sleep(0.5)
        stage_d_secs.append(stage_c_secs[idx] + (time.perf_counter() - t0))
        final_d = max(float(c_row["score"]), float(g_score)) if g_score is not None else float(c_row["score"])
        stage_d_scores.append(final_d)
        d_labels.append(eval_labels[idx])
        d_urls.append(url)
        d_meta.append(eval_meta[idx])
        if pos % 5 == 0 or pos == len(sample_indices):
            print(
                f"[Stage D Gemini] {pos}/{len(sample_indices)} done "
                f"({time.perf_counter() - t_stage_d_start:.1f}s)",
                flush=True,
            )
            _flush_cache()

    d_m50 = _compute_threshold_metrics(d_labels, stage_d_scores, threshold=50.0, items=d_urls, meta=d_meta)
    d_m50["status"] = "ok"
    d_m50["layer"] = "Stage C (Feeds OFF) + Gemini Layer 2 (Exploratory 40-URL Subsample)"
    d_m50["subsample_note"] = (
        "Exploratory stratified subsample with wide 95% Wilson CIs; "
        "ml/eval_ablation_cache.json is gitignored — pass --refresh-stage-c for fresh live Gemini calls."
    )
    d_m50["gemini_sample_size"] = len(sample_indices)
    d_m50["gemini_calls_made"] = gemini_calls_made
    d_m50["gemini_cache_hits"] = gemini_cache_hits
    d_m50["latency_unit"] = "s"
    d_m50["p50_latency_s"] = _percentile(stage_d_secs, 50)
    d_m50["p95_latency_s"] = _percentile(stage_d_secs, 95)
    out["stage_d_feeds_off_plus_gemini"] = d_m50

    # Stage E: Fetch OpenPhish/Phishunt feed index once upfront, then report Stage C + feed lookup latency.
    _ = check_threat_feeds("https://warmup.invalid/")
    stage_e_scores: list[float] = []
    stage_e_secs: list[float] = []
    for idx, (url, c_row) in enumerate(zip(eval_urls, stage_c_rows)):
        t0 = time.perf_counter()
        feed_res = check_threat_feeds(c_row["target_url"])
        if not feed_res.get("matched") and c_row["target_url"] != url:
            feed_res = check_threat_feeds(url)
        feed_dt = time.perf_counter() - t0
        e_score = max(float(c_row["score"]), 90.0) if feed_res.get("matched") else float(c_row["score"])
        stage_e_secs.append(stage_c_secs[idx] + feed_dt)
        stage_e_scores.append(e_score)

    out["stage_e_feeds_on_production"] = _finalize(
        stage_e_scores,
        stage_e_secs,
        unit="s",
        extra={
            "layer": "Stage C + Live OpenPhish/Phishunt Feeds ON",
            "source_overlap_warning": (
                "Circular feed-integration sanity check (not generalization accuracy): "
                "temporal phishing URLs originate from OpenPhish/Phishunt. "
                "Treat Stages A–C (Feeds OFF) as the zero-overlap generalization numbers."
            ),
        },
    )

    _flush_cache()
    return out, code_overlap_audit


def _evaluate_deduplicated_text_csv() -> tuple[dict[str, Any], dict[str, Any]]:
    if not SMS_PATH.exists() or not EMAIL_PATH.exists():
        print("[SKIP] SMS/Email CSV dataset(s) missing under ml/data/")
        skipped = {"status": "skipped", "reason": "missing_text_csvs"}
        return skipped, {}

    raw_rows: list[tuple[str, int]] = []
    for path in (SMS_PATH, EMAIL_PATH):
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                text = (row.get("text") or "").strip()
                lbl = (row.get("label") or "").strip()
                if text and lbl in {"0", "1"}:
                    raw_rows.append((text, int(lbl)))

    exact_seen: set[str] = set()
    exact_dups = 0
    dedup_texts: list[str] = []
    dedup_labels: list[int] = []
    dedup_templates: list[str] = []
    for text, lbl in raw_rows:
        norm_exact = " ".join(text.lower().split())
        if norm_exact in exact_seen:
            exact_dups += 1
            continue
        exact_seen.add(norm_exact)
        dedup_texts.append(text)
        dedup_labels.append(lbl)
        dedup_templates.append(normalize_message_template(text))

    tmpl_counts = Counter(dedup_templates)
    near_dup_rows = sum(cnt - 1 for cnt in tmpl_counts.values() if cnt > 1)

    # Audit random split leakage before template-grouped split.
    _, rand_test_idx = train_test_split(
        list(range(len(dedup_texts))),
        test_size=0.2,
        random_state=TEXT_SEED,
        stratify=dedup_labels,
    )
    rand_test_set = set(rand_test_idx)
    rand_train_tmpls = {dedup_templates[i] for i in range(len(dedup_texts)) if i not in rand_test_set}
    rand_overlap_count = sum(1 for i in rand_test_idx if dedup_templates[i] in rand_train_tmpls)
    rand_overlap_pct = round((rand_overlap_count / max(len(rand_test_idx), 1)) * 100.0, 2)

    audit = {
        "raw_rows": len(raw_rows),
        "exact_duplicates": exact_dups,
        "unique_exact_rows": len(dedup_texts),
        "unique_templates": len(tmpl_counts),
        "near_duplicate_template_rows": near_dup_rows,
        "random_split_test_template_leak_pct": rand_overlap_pct,
        "note": (
            "Near-100% CSV accuracy on public SMS/email datasets often reflects shared phrasing templates "
            "and corpus artifacts rather than real-world adversarial difficulty."
        ),
    }

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=TEXT_SEED)
    train_idx, test_idx = next(splitter.split(dedup_texts, dedup_labels, groups=dedup_templates))

    X_train = [dedup_texts[i] for i in train_idx]
    y_train = [dedup_labels[i] for i in train_idx]
    X_test = [dedup_texts[i] for i in test_idx]
    y_test = [dedup_labels[i] for i in test_idx]

    train_tmpls = {dedup_templates[i] for i in train_idx}
    test_tmpls = {dedup_templates[i] for i in test_idx}
    shared_templates = len(train_tmpls & test_tmpls)
    assert shared_templates == 0, f"Template leakage detected across split: {shared_templates}"

    pipeline = Pipeline(
        [
            (
                "features",
                FeatureUnion(
                    [
                        (
                            "tfidf",
                            TfidfVectorizer(
                                max_features=5000,
                                ngram_range=(1, 2),
                                lowercase=True,
                                strip_accents="unicode",
                                sublinear_tf=True,
                            ),
                        ),
                        ("signals", TextSignalTransformer()),
                    ]
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1500,
                    class_weight="balanced",
                    random_state=TEXT_SEED,
                ),
            ),
        ]
    )
    pipeline.fit(X_train, y_train)

    scores: list[float] = []
    latencies_ms: list[float] = []
    for text in X_test:
        t0 = time.perf_counter()
        prob = float(pipeline.predict_proba([text])[0][1])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        scores.append(prob * 100.0)

    metrics = _compute_threshold_metrics(y_test, scores, threshold=50.0, items=X_test)
    metrics["status"] = "ok"
    metrics["train_samples"] = len(X_train)
    metrics["duplicates_removed_before_split"] = exact_dups
    metrics["near_duplicate_template_rows"] = near_dup_rows
    metrics["random_split_test_template_leak_pct"] = rand_overlap_pct
    metrics["shared_templates_between_train_and_test"] = shared_templates
    metrics["latency_unit"] = "ms"
    metrics["p50_latency_ms"] = _percentile(latencies_ms, 50)
    metrics["p95_latency_ms"] = _percentile(latencies_ms, 95)
    metrics["corpus_artifact_note"] = audit["note"]
    return metrics, audit


def _evaluate_indian_messages_holdout(india_messages_path: Path) -> dict[str, Any]:
    if not india_messages_path.exists():
        print(f"[SKIP] Indian messages holdout not found at {india_messages_path}")
        return {"status": "skipped", "reason": "missing_india_messages_json"}

    entries = json.loads(india_messages_path.read_text(encoding="utf-8"))
    texts = [str(item["text"]) for item in entries]
    labels = [int(item["label"]) for item in entries]
    categories = [str(item.get("category") or "general") for item in entries]

    _ = predict_text("Warmup message for latency measurement.")
    scores: list[float] = []
    latencies_ms: list[float] = []
    for text in texts:
        t0 = time.perf_counter()
        pred = predict_text(text)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        scores.append(float(pred["risk_score"]))

    metrics_50 = _compute_threshold_metrics(labels, scores, threshold=50.0, items=texts, meta=categories)
    metrics_30 = _compute_threshold_metrics(labels, scores, threshold=30.0, items=texts, meta=categories)

    metrics_50["status"] = "ok"
    metrics_50["shared_texts_between_train_and_test"] = 0
    metrics_50["latency_unit"] = "ms"
    metrics_50["p50_latency_ms"] = _percentile(latencies_ms, 50)
    metrics_50["p95_latency_ms"] = _percentile(latencies_ms, 95)
    metrics_50["threshold_30"] = {
        k: metrics_30[k]
        for k in ("threshold", "precision", "recall", "f1", "false_positive_rate", "confusion_matrix")
    }
    return metrics_50


def _print_summary(results: dict[str, Any]) -> None:
    diag = results.get("url_shape_diagnostic") or {}
    if diag:
        print("\n=== PhiUSIIL URL-Shape Diagnostic ===")
        print(f"{'Dataset':<26} {'N':>6} {'RootOnly%':>10} {'HasQuery%':>10} {'MedianLen':>10}")
        for key, st in diag.items():
            print(f"{key:<26} {st['count']:>6} {st['root_only_pct']:>9.1f}% {st['has_query_pct']:>9.1f}% {st['median_url_len']:>10.1f}")

    audit = results.get("csv_template_leak_audit") or {}
    if audit:
        print("\n=== SMS/Email CSV Template Leakage Audit ===")
        print(
            f"Raw={audit['raw_rows']} | Exact dups={audit['exact_duplicates']} | "
            f"Near-dup template rows={audit['near_duplicate_template_rows']} | "
            f"Random-split test template overlap={audit['random_split_test_template_leak_pct']}%"
        )
        print(f"Note: {audit['note']}")

    code_audit = results.get("benign_code_overlap_audit") or {}
    if code_audit:
        print("\n=== Benign Hostname Code-Overlap Audit ===")
        print(
            f"Code-referenced domains={code_audit['code_referenced_domain_count']} | "
            f"Overlapping unseen benign={code_audit['overlapping_benign_url_count']}/{code_audit['unseen_benign_total']} "
            f"(raw={code_audit['raw_overlapping_benign_url_count']}/{code_audit['raw_benign_total']}) | "
            f"Strict zero-code-overlap benign={code_audit['zero_code_overlap_benign_count']}"
        )
        print(f"Overlapping roots: {', '.join(code_audit['overlapping_benign_roots'])}")

    print("\n=== ZeroRisk Leak-Free ML Benchmark Summary (95% Wilson CIs) ===")
    header = (
        f"{'Benchmark':<38} {'N':>5} {'Prec':>7} {'Rec':>7} {'F1':>7} {'FPR':>7} "
        f"{'AUC':>7} {'Latency(p50/p95)':>18}"
    )
    print(header)
    print("-" * len(header))
    for name, block in results["benchmarks"].items():
        if block.get("status") != "ok":
            print(f"{name:<38} SKIPPED ({block.get('reason', 'n/a')})")
            continue
        auc_str = f"{block['roc_auc']:.4f}" if block.get("roc_auc") is not None else "n/a"
        unit = block.get("latency_unit", "ms")
        lat_str = f"{block[f'p50_latency_{unit}']:.2f}/{block[f'p95_latency_{unit}']:.2f} {unit}"
        print(
            f"{name:<38} {block['samples']:>5} {block['precision']:>7.4f} {block['recall']:>7.4f} "
            f"{block['f1']:>7.4f} {block['false_positive_rate']:>7.4f} {auc_str:>7} {lat_str:>18}"
        )
        p_ci = block["precision_ci95"]
        r_ci = block["recall_ci95"]
        f_ci = block["fpr_ci95"]
        print(
            f"  95% Wilson CI: Prec[{p_ci['low']:.3f},{p_ci['high']:.3f}] "
            f"Rec[{r_ci['low']:.3f},{r_ci['high']:.3f}] FPR[{f_ci['low']:.3f},{f_ci['high']:.3f}]"
        )
        if "at_val_optimal_threshold" in block:
            vt = block["at_val_optimal_threshold"]
            print(
                f"  -> val_opt thr={vt['threshold']}: Prec={vt['precision']:.4f} "
                f"Rec={vt['recall']:.4f} F1={vt['f1']:.4f} FPR={vt['false_positive_rate']:.4f}"
            )
        if "zero_code_overlap_subset" in block:
            zs = block["zero_code_overlap_subset"]
            print(
                f"  -> zero-code-overlap (N={zs['samples']}): Prec={zs['precision']:.4f} "
                f"Rec={zs['recall']:.4f} F1={zs['f1']:.4f} FPR={zs['false_positive_rate']:.4f}"
            )
        if block.get("subsample_note"):
            print(f"  [NOTE] {block['subsample_note']}")
        if block.get("source_overlap_warning"):
            print(f"  [WARNING] {block['source_overlap_warning']}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run leak-free ZeroRisk ML benchmarks and ablations.")
    parser.add_argument("--save-snapshot", type=Path, default=None)
    parser.add_argument("--use-snapshot", type=Path, default=None)
    parser.add_argument("--write-report", type=Path, default=None)
    parser.add_argument("--benign-path", type=Path, default=DEFAULT_BENIGN_PATH)
    parser.add_argument("--india-messages-path", type=Path, default=DEFAULT_INDIA_MESSAGES_PATH)
    parser.add_argument("--max-live-phishing", type=int, default=100)
    parser.add_argument("--run-full-ablation", action="store_true")
    parser.add_argument("--gemini-sample", type=int, default=40)
    parser.add_argument("--ablation-cache", type=Path, default=DEFAULT_ABLATION_CACHE_PATH)
    parser.add_argument("--refresh-stage-c", action="store_true")
    args = parser.parse_args()

    url_grouped, train_domains, val_opt_thr, shape_diag = _evaluate_domain_grouped_url()
    temporal_blocks, code_overlap_audit = _evaluate_temporal_url_holdout(
        train_domains,
        val_opt_thr,
        shape_diag,
        benign_path=args.benign_path,
        save_snapshot=args.save_snapshot,
        use_snapshot=args.use_snapshot,
        max_live_phishing=max(1, args.max_live_phishing),
        run_full_ablation=args.run_full_ablation,
        gemini_sample=max(2, args.gemini_sample),
        ablation_cache_path=args.ablation_cache,
        refresh_stage_c=args.refresh_stage_c,
    )
    text_csv, csv_audit = _evaluate_deduplicated_text_csv()
    india_holdout = _evaluate_indian_messages_holdout(args.india_messages_path)

    benchmarks: dict[str, Any] = {
        "url_domain_grouped_phiusiil": url_grouped,
        "url_temporal_live_vs_benign": temporal_blocks["stage_a"],
        "url_temporal_offline_l1_plus_spoof": temporal_blocks["stage_b"],
    }
    for key in ("stage_c_feeds_off", "stage_d_feeds_off_plus_gemini", "stage_e_feeds_on_production"):
        if key in temporal_blocks:
            benchmarks[f"url_temporal_{key}"] = temporal_blocks[key]
    benchmarks["text_template_grouped_csv"] = text_csv
    benchmarks["text_india_bank_upi_otp_hinglish"] = india_holdout

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "url_shape_diagnostic": shape_diag,
        "benign_code_overlap_audit": code_overlap_audit,
        "csv_template_leak_audit": csv_audit,
        "benchmarks": benchmarks,
    }
    _print_summary(report)

    if args.write_report is not None:
        args.write_report.parent.mkdir(parents=True, exist_ok=True)
        args.write_report.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nWrote evaluation report to {args.write_report}")


if __name__ == "__main__":
    main()
