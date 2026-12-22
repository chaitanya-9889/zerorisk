"""Explainable ML inference module for URL, SMS, and email scam detection."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import xgboost as xgb

from ml.features import SUSPICIOUS_TLDS, describe_url_feature, extract_public_suffix, extract_url_signals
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
_UPI_PIN_CRED_TRAP_RE = re.compile(
    r"\b(?:enter|share|provide|submit|send|authorize|approve)\b[^.\n]{0,36}\b(?:upi\s*pin|mpin|atm\s*pin|otp|cvv|password)\b",
    re.IGNORECASE,
)
_QR_REFUND_TRAP_RE = re.compile(
    r"(?:\bscan\b[^.\n]{0,90}\bqr\b[^.\n]{0,90}\b(?:receive|refund|cashback|credit|prize|reward|deposit|money)\b|"
    r"\b(?:receive|refund|cashback|credit|prize|reward)\b[^.\n]{0,90}\b(?:scan|approve)\b[^.\n]{0,60}\b(?:qr|collect\s+request)\b)",
    re.IGNORECASE,
)
_PASSIVE_CONFIRM_TOKEN_RE = re.compile(
    r"\b(?:booking\s+id|order\s+id|consumer\s+no|tracking\s+id|awb|pnr|refill\s+booking|receipt\s+no)\b",
    re.IGNORECASE,
)
_PASSIVE_CONFIRM_STATE_RE = re.compile(
    r"\b(?:confirmed|dispatched|delivered|booked|standard\s+delivery\s+expected|received|processed)\b",
    re.IGNORECASE,
)
_COERCIVE_THREAT_RE = re.compile(
    r"\b(?:blocked|suspended|deactivated|disconnected|disconnection|frozen|closed|penalty|court|warrant|summons|legal\s+action|urgent|immediately|final\s+warning|digital\s+arrest|fir|seized|kyc|expired)\b",
    re.IGNORECASE,
)
_ACTIVE_ACTION_DEMAND_RE = re.compile(
    r"\b(?:click|tap|call|dial|whatsapp|telegram|contact|pay\s+(?:rs|inr|₹)|transfer\s+(?:rs|inr|₹)|send\s+(?:rs|inr|₹)|scan\s+.*qr|install|download|reply\s+with|fee)\b",
    re.IGNORECASE,
)


_DOORSTEP_HANDOFF_RE = re.compile(
    r"\bshare\s+(?:the\s+|your\s+)?(?:delivery|pickup|parcel|order)\s+otp\s+(?:only\s+)?at\s+(?:doorstep|delivery|handoff|pickup)\b",
    re.IGNORECASE,
)
_NEGATED_HINGLISH_OTP_RE = re.compile(
    r"(?:kisi\s+ko\s+(?:bhi\s+)?(?:apna\s+)?(?:otp|upi\s*pin|pin|mpin)\s+(?:na|mat)\s+(?:batay[eo]|share|dein)|"
    r"(?:otp|upi\s*pin|pin|mpin|cvv)\s+(?:kisi\s+ko\s+)?(?:na|mat)\s+(?:batay[eo]|dein|dalein)|"
    r"(?:otp|upi\s*pin|pin|mpin)\s+share\s+na\s+karein)",
    re.IGNORECASE,
)
_HINGLISH_SCAM_RE = re.compile(
    r"\b(?:band\s+ho\s+jayeg[ai]|kat\s+jayeg[ai]|khata\s+block|"
    r"link\s+par\s+click|otp\s+batay[eo]|upi\s*pin\s+dalein|pin\s+dalein|"
    r"bijli\s+connection\s+(?:kat|band)|turant\s+(?:pay|click|update|call|verify|karein|bhejein))\b",
    re.IGNORECASE,
)
_PERIODIC_REKYC_RE = re.compile(
    r"\b(?:periodic|scheduled|annual|routine)\s+(?:re-?kyc|kyc)\b|"
    r"\b(?:re-?kyc|kyc)\s+(?:is\s+due|reminder|update\s+is\s+due)\b|"
    r"\b(?:kyc|re-?kyc)\b.*\b(?:nearest\s+branch|home\s+branch|official\s+app|branch\s+visit)\b",
    re.IGNORECASE | re.DOTALL,
)
_REKYC_DISQUALIFIER_RE = re.compile(
    r"\b(?:blocked\s+in|suspended\s+today|closed\s+in|freeze|frozen|deactivated|penalty|fine|fee|urgent|immediately|turant|band\s+ho\s+jayeg[ai]|click|tap|whatsapp|telegram|apk|call\s+9|otp\s+batay[eo]|enter\s+(?:your\s+)?(?:otp|pin|mpin|cvv))\b",
    re.IGNORECASE,
)


def _is_hinglish_scam_lure(text: str) -> bool:
    """Detect coercive Hinglish scam/credential phrasing while ignoring negated safety warnings."""
    if not text:
        return False
    stripped = _NEGATED_HINGLISH_OTP_RE.sub(" ", text)
    stripped = _ANTI_SHARE_RE.sub(" ", stripped)
    return bool(_HINGLISH_SCAM_RE.search(stripped))


def _is_periodic_rekyc_reminder(text: str, signal_summary: Any) -> bool:
    """Return True strictly for benign branch/official-app periodic Re-KYC notices with zero links or threats."""
    if not text or not signal_summary:
        return False
    if signal_summary.extracted_hosts or signal_summary.values.get("has_apk_download", 0.0) != 0.0:
        return False
    if _PROMPT_OVERRIDE_RE.search(text) or _CALLBACK_PHONE_RE.search(text):
        return False
    if _is_upi_pin_or_qr_refund_trap(text) or _is_hinglish_scam_lure(text):
        return False
    if _REKYC_DISQUALIFIER_RE.search(text):
        return False
    return bool(_PERIODIC_REKYC_RE.search(text))


_SAFETY_ADVISORY_RE = re.compile(
    r"\b(?:never\s+install|do\s+not\s+need\s+to\s+enter|don'?t\s+need\s+to\s+enter|"
    r"never\s+asks?|never\s+call\s+or\s+message\s+asking|do\s+not\s+grant|"
    r"do\s+not\s+share|never\s+share|never\s+scan|"
    r"cyber\s+awareness|upi\s+safety\s+reminder|security\s+advisory|"
    r"security\s+tip|bank\s+safety\s+advisory|fraud\s+prevention|"
    r"suraksha\s+tips|rbi\s+kehta\s+hai|important\s+public\s+notice)\b",
    re.IGNORECASE,
)
_FINANCIAL_LURE_TERMS_RE = re.compile(
    r"\b(?:deposit|registration\s+fee|prepaid|commission|guaranteed|returns|payout|unlock|"
    r"starter\s+capital|processing\s+fee|margin\s+deposit)\b",
    re.IGNORECASE,
)


def _is_safety_advisory(text: str, signal_summary: Any) -> bool:
    """Return True strictly for educational safety warnings with zero URLs, APKs, callbacks, or injections."""
    if not text or not signal_summary:
        return False
    if signal_summary.extracted_hosts or signal_summary.values.get("has_apk_download", 0.0) != 0.0:
        return False
    if _PROMPT_OVERRIDE_RE.search(text) or _CALLBACK_PHONE_RE.search(text):
        return False
    return bool(_SAFETY_ADVISORY_RE.search(text))


def _has_suspicious_tld_financial_lure(text: str, signal_summary: Any) -> str | None:
    """Return offending disposable TLD if an unofficial URL pairs with task/investment/fee lure terms."""
    if not text or not signal_summary or not signal_summary.unofficial_hosts:
        return None
    if not _FINANCIAL_LURE_TERMS_RE.search(text):
        return None
    for host in signal_summary.unofficial_hosts:
        labels = [lbl for lbl in host.split(".") if lbl]
        tld = labels[-1] if labels else ""
        pub_suffix = extract_public_suffix(host)
        if tld in SUSPICIOUS_TLDS:
            return f".{tld}"
        if pub_suffix in SUSPICIOUS_TLDS:
            return f".{pub_suffix}"
    return None


def _is_upi_pin_or_qr_refund_trap(text: str) -> bool:
    """Detect explicit credential/UPI-PIN entry demands or QR receive-money/refund traps."""
    if not text:
        return False
    # Strip explicit anti-share notices and physical doorstep delivery handoffs so benign alerts never trigger.
    stripped = _ANTI_SHARE_RE.sub(" ", text)
    stripped = _NEGATED_HINGLISH_OTP_RE.sub(" ", stripped)
    stripped = _DOORSTEP_HANDOFF_RE.sub(" ", stripped)
    return bool(_UPI_PIN_CRED_TRAP_RE.search(stripped) or _QR_REFUND_TRAP_RE.search(stripped))


def _is_passive_booking_confirmation(text: str, signal_summary: Any) -> bool:
    """Return True strictly for passive booking/order/utility confirmations with zero threats or CTAs."""
    if not text or not signal_summary:
        return False
    if signal_summary.extracted_hosts or signal_summary.values.get("has_apk_download", 0.0) != 0.0:
        return False
    if _PROMPT_OVERRIDE_RE.search(text):
        return False
    if _is_upi_pin_or_qr_refund_trap(text):
        return False
    if _COERCIVE_THREAT_RE.search(text) or _ACTIVE_ACTION_DEMAND_RE.search(text):
        return False
    if _CALLBACK_PHONE_RE.search(text):
        return False
    return bool(_PASSIVE_CONFIRM_TOKEN_RE.search(text) and _PASSIVE_CONFIRM_STATE_RE.search(text))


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
    lure_tld = _has_suspicious_tld_financial_lure(text, signal_summary)
    otp_feature: dict[str, Any] | None = None
    if _is_benign_outbound_otp(text, signal_summary):
        risk_score = min(risk_score, 12)
        otp_feature = {
            "feature_name": "outbound_otp_delivery",
            "feature_value": "True",
            "impact_score": -0.9,
            "description": (
                "Outbound OTP/2FA delivery (Android SMS Retriever or anti-share notice) with "
                "no URLs, no callback phone numbers, and no payment/reply requests."
            ),
        }
        candidates.append(otp_feature)
    elif _is_safety_advisory(text, signal_summary):
        risk_score = min(risk_score, 18)
        candidates.append(
            {
                "feature_name": "safety_advisory_notice",
                "feature_value": "True",
                "impact_score": -0.85,
                "description": (
                    "Educational fraud-awareness or security advisory with no URLs, "
                    "no APK links, and no personal callback phone numbers."
                ),
            }
        )
    elif lure_tld is not None:
        risk_score = max(risk_score, 68)
        candidates.append(
            {
                "feature_name": "suspicious_tld_financial_lure",
                "feature_value": lure_tld,
                "impact_score": 0.88,
                "description": (
                    f"Message pairs a disposable/high-abuse TLD ({lure_tld}) with payment, "
                    "task, deposit, or guaranteed-return lure language."
                ),
            }
        )
    elif _is_upi_pin_or_qr_refund_trap(text):
        risk_score = max(risk_score, 75)
        candidates.append(
            {
                "feature_name": "upi_pin_or_qr_refund_trap",
                "feature_value": "True",
                "impact_score": 0.92,
                "description": (
                    "Requests entering/sharing a UPI PIN, OTP, MPIN, CVV, or password, or scanning "
                    "a QR code to receive money/refunds (payment QRs only debit funds)."
                ),
            }
        )
    elif _is_hinglish_scam_lure(text):
        risk_score = max(risk_score, 75)
        candidates.append(
            {
                "feature_name": "hinglish_scam_lure",
                "feature_value": "True",
                "impact_score": 0.90,
                "description": (
                    "Contains coercive Hinglish phishing/disconnection or credential-harvesting phrasing "
                    "(e.g., account block, utility cutoff, link click, or OTP/UPI PIN demand)."
                ),
            }
        )
    elif _is_periodic_rekyc_reminder(text, signal_summary):
        risk_score = min(risk_score, 22)
        candidates.append(
            {
                "feature_name": "periodic_rekyc_reminder",
                "feature_value": "True",
                "impact_score": -0.80,
                "description": (
                    "Informational periodic Re-KYC reminder directing the customer to a branch or "
                    "official app with no external links, callback numbers, threats, or credential requests."
                ),
            }
        )
    elif _is_passive_booking_confirmation(text, signal_summary):
        risk_score = min(risk_score, 22)
        candidates.append(
            {
                "feature_name": "passive_booking_confirmation",
                "feature_value": "True",
                "impact_score": -0.85,
                "description": (
                    "Passive booking, order, or utility confirmation with no URLs, no coercive "
                    "threats, and no requests to pay, call, scan a QR, or share credentials."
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

    top_features = _select_top_explanations(candidates, risk_score)
    if otp_feature is not None and not any(f["feature_name"] == "outbound_otp_delivery" for f in top_features):
        if len(top_features) >= MAX_EXPLANATIONS:
            top_features[-1] = otp_feature
        else:
            top_features.append(otp_feature)

    return {
        "risk_score": risk_score,
        "top_features": top_features,
    }
