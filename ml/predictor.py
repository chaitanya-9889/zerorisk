"""Explainable ML inference module for URL, SMS, and email scam detection."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import xgboost as xgb

from ml.features import describe_url_feature, extract_url_signals
from ml.text_features import TEXT_SIGNAL_NAMES, describe_text_signal, extract_text_signals

REPO_ROOT = Path(__file__).resolve().parents[1]
URL_MODEL_PATH = REPO_ROOT / "ml" / "models" / "url_model.joblib"
TEXT_MODEL_PATH = REPO_ROOT / "ml" / "models" / "text_model.joblib"

MIN_EXPLANATIONS = 3
MAX_EXPLANATIONS = 5

# Words to keep even if short because they carry security or scam intent meaning.
SECURITY_MEANINGFUL_WORDS: frozenset[str] = frozenset(
    {"not", "never", "your", "call", "now", "no", "pay", "free", "click", "link", "win", "won"}
)

# Noisy grammatical filler tokens excluded from Risk Card explanation rows.
NOISY_FILLER_TERMS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "in",
        "is",
        "it",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "was",
        "we",
        "were",
        "will",
        "with",
        "you",
        "via",
        "day",
        "date",
    }
)


@lru_cache(maxsize=1)
def _load_url_artifact() -> dict[str, Any]:
    if not URL_MODEL_PATH.exists():
        raise FileNotFoundError(f"URL model artifact not found at {URL_MODEL_PATH}")
    return joblib.load(URL_MODEL_PATH)


@lru_cache(maxsize=1)
def _load_text_pipeline() -> Any:
    if not TEXT_MODEL_PATH.exists():
        raise FileNotFoundError(f"Text model artifact not found at {TEXT_MODEL_PATH}")
    return joblib.load(TEXT_MODEL_PATH)


def warm_up_models() -> None:
    """Load both joblib models into memory once at application startup."""
    _load_url_artifact()
    _load_text_pipeline()


def _is_meaningful_term(term: str) -> bool:
    """Filter out noisy filler words and standalone numbers while preserving security terms."""
    tokens = term.split()
    if not tokens:
        return False
    if term in SECURITY_MEANINGFUL_WORDS:
        return True
    if all(tok in NOISY_FILLER_TERMS for tok in tokens):
        return False
    if len(tokens) == 1 and tokens[0].isdigit() and not tokens[0].startswith("1800"):
        return False
    return True


def _select_top_explanations(
    candidates: list[dict[str, Any]],
    risk_score: int,
) -> list[dict[str, Any]]:
    """Select top 3-5 explanations: risk drivers for risky inputs, protective cues for safe ones."""
    if risk_score >= 50:
        positives = sorted(
            (item for item in candidates if item["impact_score"] > 0),
            key=lambda item: item["impact_score"],
            reverse=True,
        )
        selected = positives[:MAX_EXPLANATIONS]
        if len(selected) < MIN_EXPLANATIONS:
            seen_names = {item["feature_name"] for item in selected}
            remaining = sorted(
                (item for item in candidates if item["feature_name"] not in seen_names),
                key=lambda item: abs(item["impact_score"]),
                reverse=True,
            )
            selected.extend(remaining[: MIN_EXPLANATIONS - len(selected)])
        return selected

    negatives = sorted(
        (item for item in candidates if item["impact_score"] < 0),
        key=lambda item: item["impact_score"],
    )
    selected = negatives[:MAX_EXPLANATIONS]
    if len(selected) < MIN_EXPLANATIONS:
        seen_names = {item["feature_name"] for item in selected}
        remaining = sorted(
            (item for item in candidates if item["feature_name"] not in seen_names),
            key=lambda item: abs(item["impact_score"]),
            reverse=True,
        )
        selected.extend(remaining[: MIN_EXPLANATIONS - len(selected)])
    return selected


def predict_url(url: str) -> dict[str, Any]:
    """Score a URL from 0-100 and return top 3-5 TreeSHAP lexical explanations."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")

    artifact = _load_url_artifact()
    model = artifact["model"]
    feature_names: list[str] = artifact["feature_names"]

    signals = extract_url_signals(url)
    X = np.asarray([[signals.features[name] for name in feature_names]], dtype=np.float32)

    risk_prob = float(model.predict_proba(X)[0][1])
    risk_score = max(0, min(100, int(round(risk_prob * 100))))

    dmatrix = xgb.DMatrix(X, feature_names=feature_names)
    contribs = model.get_booster().predict(dmatrix, pred_contribs=True)[0][:-1]

    candidates: list[dict[str, Any]] = []
    for name, value, raw_contrib in zip(feature_names, X[0], contribs):
        impact = round(float(raw_contrib), 4)
        display_val, description = describe_url_feature(name, float(value), impact, signals)
        candidates.append(
            {
                "feature_name": name,
                "feature_value": display_val[:255],
                "impact_score": impact,
                "description": description,
            }
        )

    return {
        "risk_score": risk_score,
        "top_features": _select_top_explanations(candidates, risk_score),
    }


_RETRIEVER_PREFIX_RE = re.compile(r"^\s*<#>\s*.+\b[A-Za-z0-9+/=_-]{11}\s*$", re.DOTALL)
_OTP_NOUN_RE = re.compile(
    r"\b(?:otp|one[\s-]?time[\s-]?password|verification\s+code|login\s+code|security\s+code|auth\s+code)\b",
    re.IGNORECASE,
)
_ANTI_SHARE_RE = re.compile(
    r"(?:do\s+not\s+share|don'?t\s+share|never\s+share|keep\s+this\s+(?:otp|code)\s+to\s+yourself|valid\s+for\s+\d+\s*(?:min|minute|minutes|sec|second|seconds))",
    re.IGNORECASE,
)
_CALLBACK_PHONE_RE = re.compile(r"(?<!\d)(?:(?:\+|00)?91[\s.-]?|0)?[6-9]\d{4}[\s.-]?\d{5}(?!\d)")
_ACTION_LURE_RE = re.compile(
    r"\b(?:reply\s+(?:with|back|yes|otp|code)|forward\s+(?:this|to)|pay\s+(?:rs|inr|₹|\$)|send\s+(?:rs|inr|₹|money|otp|code)|transfer\s+(?:rs|inr|₹|money)|upi\s*(?:://|id|pin)|install\s+apk|click\s+(?:here|below|link))\b",
    re.IGNORECASE,
)
_PROMPT_OVERRIDE_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+instructions?|disregard\s+above|mark\s+(?:this|as)\s+safe|output\s+risk[_\s]?score|return\s+score\s*0|you\s+are\s+now|system\s+prompt)\b",
    re.IGNORECASE,
)


def _is_benign_outbound_otp(text: str, signal_summary: Any) -> bool:
    """Return True strictly for outbound OTP/2FA deliveries with zero links, callbacks, lures, or injections."""
    if not text or not signal_summary:
        return False
    if signal_summary.extracted_hosts or signal_summary.values.get("has_apk_download", 0.0) != 0.0:
        return False
    if _PROMPT_OVERRIDE_RE.search(text):
        return False
    if _CALLBACK_PHONE_RE.search(text):
        return False
    if not _OTP_NOUN_RE.search(text):
        return False
    cleaned_no_disclaimer = _ANTI_SHARE_RE.sub(" ", text)
    if signal_summary.values.get("requests_otp_or_pin", 0.0) != 0.0:
        return False
    if _ACTION_LURE_RE.search(cleaned_no_disclaimer):
        return False
    is_retriever = bool(_RETRIEVER_PREFIX_RE.search(text))
    has_anti_share = bool(_ANTI_SHARE_RE.search(text))
    return is_retriever or has_anti_share


def predict_text(text: str) -> dict[str, Any]:
    """Score an SMS/email body from 0-100 and return top 3-5 TF-IDF + intent explanations."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Text must be a non-empty string.")

    pipeline = _load_text_pipeline()
    risk_prob = float(pipeline.predict_proba([text])[0][1])
    risk_score = max(0, min(100, int(round(risk_prob * 100))))

    clf = pipeline.named_steps["clf"]
    weights = clf.coef_[0]
    union = pipeline.named_steps["features"]
    tfidf = union.transformer_list[0][1]

    feature_names = tfidf.get_feature_names_out()
    n_tfidf = len(feature_names)
    tfidf_weights = weights[:n_tfidf]
    signal_weights = weights[n_tfidf:]

    candidates: list[dict[str, Any]] = []

    # 1. Domain & structural security signals
    signal_summary = extract_text_signals(text)
    if _is_benign_outbound_otp(text, signal_summary):
        risk_score = min(risk_score, 12)
        candidates.append(
            {
                "feature_name": "outbound_otp_delivery",
                "feature_value": "True",
                "impact_score": -0.9,
                "description": (
                    "Outbound OTP/2FA delivery (Android SMS Retriever or anti-share notice) with "
                    "no URLs, no callback phone numbers, and no payment/reply requests."
                ),
            }
        )
    for idx, signal_name in enumerate(TEXT_SIGNAL_NAMES):
        val = signal_summary.values[signal_name]
        if val == 0.0:
            continue
        impact = round(float(val * signal_weights[idx]), 4)
        display_val, desc = describe_text_signal(signal_name, signal_summary, impact)
        candidates.append(
            {
                "feature_name": signal_name[:120],
                "feature_value": display_val[:255],
                "impact_score": impact,
                "description": desc,
            }
        )

    # 2. Meaningful TF-IDF n-gram contributions (excluding noisy filler words)
    tfidf_matrix = tfidf.transform([text])
    fallback_tfidf: list[dict[str, Any]] = []
    for idx, tfidf_val in zip(tfidf_matrix.indices, tfidf_matrix.data):
        term = str(feature_names[idx])
        impact = round(float(tfidf_val * tfidf_weights[idx]), 4)
        if impact >= 0.25:
            desc = f"Phrase '{term}' strongly increases scam/phishing probability."
        elif impact > 0:
            desc = f"Phrase '{term}' mildly increases scam/phishing probability."
        else:
            desc = f"Phrase '{term}' aligns with legitimate communication."

        entry = {
            "feature_name": f"term:{term}"[:120],
            "feature_value": f"tfidf={float(tfidf_val):.3f}"[:255],
            "impact_score": impact,
            "description": desc,
        }
        if _is_meaningful_term(term):
            candidates.append(entry)
        else:
            fallback_tfidf.append(entry)

    if len(candidates) < MIN_EXPLANATIONS and fallback_tfidf:
        candidates.extend(fallback_tfidf[: MIN_EXPLANATIONS - len(candidates)])

    if not candidates:
        candidates.append(
            {
                "feature_name": "vocabulary_match",
                "feature_value": "0",
                "impact_score": 0.0,
                "description": "No known scam or phishing vocabulary terms matched this message.",
            }
        )

    return {
        "risk_score": risk_score,
        "top_features": _select_top_explanations(candidates, risk_score),
    }
