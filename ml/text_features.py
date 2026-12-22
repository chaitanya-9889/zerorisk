"""Reusable domain and structural text signal extraction for SMS and email scam detection."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.base import BaseEstimator, TransformerMixin

TRUSTED_OFFICIAL_DOMAINS: frozenset[str] = frozenset(
    {
        "echallan.parivahan.gov.in",
        "parivahan.gov.in",
        "indiapost.gov.in",
        "phon.pe",
        "phonepe.com",
        "sbi.co.in",
        "onlinesbi.sbi",
        "hdfcbank.com",
        "icicibank.com",
        "axisbank.com",
        "kotak.com",
        "jio.com",
        "airtel.in",
        "myvi.in",
        "npci.org.in",
    }
)

URL_SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "rb.gy",
        "cutt.ly",
        "goo.gl",
        "shorturl.at",
        "ow.ly",
    }
)

TEXT_SIGNAL_NAMES: tuple[str, ...] = (
    "has_unofficial_or_suspicious_link",
    "has_trusted_official_link",
    "has_no_url",
    "has_apk_download",
    "requests_otp_or_pin",
    "has_urgency_or_threat",
    "has_whatsapp_or_mobile_sender_cue",
    "has_passive_bank_txn_cue",
    "has_official_courier_or_inapp_cue",
    "has_govt_echallan_cue",
    "has_security_disclaimer",
)

# Match full http(s)/www URLs or bare domain-like references with common TLDs.
_FULL_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"(?<![@\w.])([a-z0-9-]+(?:\.[a-z0-9-]+)*\."
    r"(?:gov\.in|nic\.in|co\.in|org\.in|com|in|org|net|xyz|top|tk|ml|ga|cf|gq|"
    r"site|online|info|biz|club|live|click|link|pw|ru|cc|pe|ly|io|app|dev))"
    r"(?:/[^\s<>\"']*)?(?![\w.])",
    re.IGNORECASE,
)

_APK_RE = re.compile(
    r"(?:\b[a-z0-9_.-]+\.apk\b|\binstall\s+apk\b|\bdownload\s+(?:the\s+)?app\b)",
    re.IGNORECASE,
)
_SECURITY_DISCLAIMER_RE = re.compile(
    r"(?:never\s+share\s+(?:your\s+)?(?:otp|pin|upi\s*pin|cvv|password)|"
    r"do\s+not\s+share\s+(?:your\s+)?(?:otp|pin|upi\s*pin|cvv)|"
    r"do\s+not\s+need\s+to\s+enter\s+(?:your\s+)?(?:otp|pin|upi\s*pin|mpin|cvv)|"
    r"don'?t\s+need\s+to\s+enter\s+(?:your\s+)?(?:otp|pin|upi\s*pin|mpin|cvv)|"
    r"never\s+install\s+apk|"
    r"do\s+not\s+grant\s+screen[\s-]?sharing|"
    r"never\s+scan\s+payment\s+qr|"
    r"kisi\s+ko\s+(?:bhi\s+)?(?:otp|pin)\s+na\s+batay[eo]|"
    r"(?:otp|pin)\s+share\s+na\s+karein|"
    r"never\s+asks?\s+for\s+(?:otp|pin))",
    re.IGNORECASE,
)
_OTP_PIN_REQUEST_RE = re.compile(
    r"(?:(?:enter|share|submit|provide|verify|confirm|update|send|authorize|approve)\s+"
    r"(?:your\s+|the\s+)?(?:\d{1,2}[\s-]?digit\s+)?(?:otp|upi\s*pin|mpin|atm\s*pin|pin|cvv|password|pan(?:\s+details)?|kyc)|"
    r"\b(?:otp\s+batay[eo]|upi\s*pin\s+dalein|pin\s+dalein|otp\s+share\s+karein)\b|"
    r"\b(?:upi\s*pin|kyc|pan)\s+(?:update|verification|expire|expired|pending|suspended)\b|"
    r"\bupdate\s+(?:your\s+)?(?:pan|kyc|upi)\b|"
    r"\bscan\b[^.\n]{0,80}\bqr\b[^.\n]{0,80}\b(?:receive|refund|cashback|credit|prize|reward|deposit)\b)",
    re.IGNORECASE,
)
_URGENCY_THREAT_RE = re.compile(
    r"(?:\b(?:account\s+(?:will\s+be\s+)?(?:blocked|suspended|deactivated|frozen|locked|closed)|"
    r"kyc\s+(?:will\s+)?(?:expire|expired|pending|suspended)|"
    r"license\s+(?:suspension|suspended|cancelled)|"
    r"court\s+(?:warrant|notice|summon|action)|"
    r"legal\s+action|penalty\s+notice|urgent|immediately|"
    r"band\s+ho\s+jayeg[ai]|kat\s+jayeg[ai]|turant|khata\s+block|"
    r"link\s+par\s+click|bijli\s+connection\s+(?:kat|band)|"
    r"(?<!expected\s)(?<!delivered\s)(?<!arrives\s)within\s+\d+\s+(?:hour|hours|hr|hrs|minutes)|"
    r"incomplete\s+address|parcel\s+(?:held|on\s+hold|returned)|"
    r"redelivery\s+fee|pay\s+(?:small\s+)?fee)\b)",
    re.IGNORECASE,
)
_WHATSAPP_OR_LURE_RE = re.compile(
    r"(?:\b(?:whatsapp|wa\.me|congratulations|winner|claim\s+(?:now|reward|prize|gift|cashback|free)|"
    r"free\s+(?:recharge|data|gb)|won\s+(?:rs|inr|\$|₹))\b|"
    r"\b(?:call|contact|msg)\s+(?:\+91[- ]?)?[6-9]\d{9}\b)",
    re.IGNORECASE,
)
_PASSIVE_BANK_TXN_RE = re.compile(
    r"(?:\b(?:a/c|ac|acct)\s*[x*]+\d{3,6}\b|\bdebit\s+card\s+ending\b)"
    r".*\b(?:debited|credited|trf\s+to|transfer\s+from|spent)\b"
    r".*\b(?:ref\s*no|refno|utr|if\s+not\s+u\?|1800\d{4,7})\b",
    re.IGNORECASE | re.DOTALL,
)
_TOLLFREE_RE = re.compile(r"\b1800[- ]?\d{4,7}\b")
_OFFICIAL_COURIER_RE = re.compile(
    r"(?:\bsp_inland_parcel\b|\bdelivery\s+attempt\b.*\bis\s+successful\b|"
    r"\b(?:parcel|shipment)\s+(?:no|id)\s*:?\s*[a-z]{2}\d+in\b.*\b(?:delivered|dispatched|successful)\b|"
    r"\b(?:booking\s+id|order\s+id|consumer\s+no|tracking\s+id)\b.*\b(?:confirmed|dispatched|delivered|standard\s+delivery\s+expected)\b|"
    r"\blog\s*in\s+to\s+yono\s*>|\bopen\s+(?:the\s+)?official\s+(?:app|portal)\b)",
    re.IGNORECASE | re.DOTALL,
)
_GOVT_ECHALLAN_RE = re.compile(
    r"(?:\bechalln\b|\bechallan\.parivahan\.gov\.in\b|"
    r"(?:\be-?challan\b.*\b(?:vehicle|challan\s+no)\b.*\bparivahan\.gov\.in\b))",
    re.IGNORECASE | re.DOTALL,
)


@dataclass(frozen=True)
class TextSignalSummary:
    """Extracted structural/domain signals and matched evidence strings for a message."""

    values: dict[str, float]
    extracted_hosts: tuple[str, ...]
    trusted_hosts: tuple[str, ...]
    unofficial_hosts: tuple[str, ...]


def _extract_hosts(text: str) -> tuple[str, ...]:
    hosts: list[str] = []
    seen: set[str] = set()

    for match in _FULL_URL_RE.finditer(text):
        raw = match.group(0).rstrip(".,);:!?")
        parseable = f"http://{raw}" if raw.lower().startswith("www.") else raw
        try:
            host = (urlsplit(parseable).hostname or "").lower().rstrip(".")
        except ValueError:
            host = ""
        if host.startswith("www."):
            host = host[4:]
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)

    # Strip full URLs before looking for bare domains so paths/substrings aren't double-counted.
    stripped = _FULL_URL_RE.sub(" ", text)
    for match in _BARE_DOMAIN_RE.finditer(stripped):
        host = match.group(1).lower().rstrip(".")
        if host.startswith("www."):
            host = host[4:]
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)

    return tuple(hosts)


def _is_trusted_domain(host: str) -> bool:
    if host in URL_SHORTENER_DOMAINS:
        return False
    if host.endswith(".gov.in") or host.endswith(".nic.in"):
        return True
    return any(host == d or host.endswith(f".{d}") for d in TRUSTED_OFFICIAL_DOMAINS)


def extract_text_signals(text: str) -> TextSignalSummary:
    """Compute interpretable security signals from SMS or email content without brand whitelisting."""
    cleaned = (text or "").strip()
    hosts = _extract_hosts(cleaned)
    trusted = tuple(h for h in hosts if _is_trusted_domain(h))
    unofficial = tuple(h for h in hosts if not _is_trusted_domain(h))

    has_apk = bool(_APK_RE.search(cleaned))
    has_disclaimer = bool(_SECURITY_DISCLAIMER_RE.search(cleaned))

    # Strip explicit anti-scam disclaimers ("Never share OTP") before checking OTP/PIN requests.
    text_no_disclaimer = _SECURITY_DISCLAIMER_RE.sub(" ", cleaned)
    requests_otp_pin = bool(_OTP_PIN_REQUEST_RE.search(text_no_disclaimer))
    has_urgency = bool(_URGENCY_THREAT_RE.search(text_no_disclaimer))
    has_whatsapp_lure = bool(_WHATSAPP_OR_LURE_RE.search(cleaned))

    has_unofficial_link = bool(unofficial)
    has_trusted_link = bool(trusted) and not has_unofficial_link and not has_apk
    has_no_url = len(hosts) == 0 and not has_apk

    is_passive_context = not has_unofficial_link and not has_apk and not has_urgency and not requests_otp_pin
    passive_bank = is_passive_context and (
        bool(_PASSIVE_BANK_TXN_RE.search(cleaned))
        or (bool(_TOLLFREE_RE.search(cleaned)) and bool(re.search(r"\b(?:a/c|debited|credited|trf|ref\s*no|refno)\b", cleaned, re.I)))
    )
    passive_courier_or_app = is_passive_context and bool(_OFFICIAL_COURIER_RE.search(cleaned))
    govt_echallan = is_passive_context and not has_whatsapp_lure and bool(_GOVT_ECHALLAN_RE.search(cleaned))

    values = {
        "has_unofficial_or_suspicious_link": float(int(has_unofficial_link)),
        "has_trusted_official_link": float(int(has_trusted_link)),
        "has_no_url": float(int(has_no_url)),
        "has_apk_download": float(int(has_apk)),
        "requests_otp_or_pin": float(int(requests_otp_pin)),
        "has_urgency_or_threat": float(int(has_urgency)),
        "has_whatsapp_or_mobile_sender_cue": float(int(has_whatsapp_lure)),
        "has_passive_bank_txn_cue": float(int(passive_bank)),
        "has_official_courier_or_inapp_cue": float(int(passive_courier_or_app)),
        "has_govt_echallan_cue": float(int(govt_echallan)),
        "has_security_disclaimer": float(int(has_disclaimer)),
    }
    return TextSignalSummary(
        values=values,
        extracted_hosts=hosts,
        trusted_hosts=trusted,
        unofficial_hosts=unofficial,
    )


class TextSignalTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer turning raw SMS/email strings into a sparse domain-signal matrix."""

    def fit(self, X: list[str], y: object = None) -> "TextSignalTransformer":
        return self

    def transform(self, X: list[str]) -> csr_matrix:
        rows = [
            [extract_text_signals(text).values[name] for name in TEXT_SIGNAL_NAMES]
            for text in X
        ]
        return csr_matrix(np.asarray(rows, dtype=np.float64))

    def get_feature_names_out(self, input_features: object = None) -> np.ndarray:
        return np.asarray(TEXT_SIGNAL_NAMES, dtype=object)


def describe_text_signal(
    name: str,
    summary: TextSignalSummary,
    impact: float,
) -> tuple[str, str]:
    """Return (feature_value, plain_english_description) for a domain/structural text signal."""
    if name == "has_unofficial_or_suspicious_link":
        hosts = ", ".join(summary.unofficial_hosts) or "external link"
        return hosts[:255], f"Contains an unofficial or suspicious external link ({hosts})."

    if name == "has_trusted_official_link":
        hosts = ", ".join(summary.trusted_hosts) or "official portal"
        return hosts[:255], f"References only verified official portal ({hosts}) with no unofficial links."

    if name == "has_no_url":
        return "True", "Contains no clickable external URL or download link."

    if name == "has_apk_download":
        return "True", "Prompts downloading or installing an Android .apk file, a common smishing vector."

    if name == "requests_otp_or_pin":
        return "True", "Requests OTP, UPI PIN, PAN/KYC update, or sensitive credentials."

    if name == "has_urgency_or_threat":
        return "True", "Uses urgent or threatening language (e.g., account block, expiry, legal notice, fee)."

    if name == "has_whatsapp_or_mobile_sender_cue":
        return "True", "Includes reward/prize lure, WhatsApp redirect, or personal mobile callback prompt."

    if name == "has_passive_bank_txn_cue":
        return "True", "Matches a passive banking alert (masked account, Ref/UTR number, or 1800 helpline)."

    if name == "has_official_courier_or_inapp_cue":
        return "True", "Matches an informational delivery confirmation or in-app navigation prompt without phishing links."

    if name == "has_govt_echallan_cue":
        return "True", "Matches informational official E-Challan portal guidance (echallan.parivahan.gov.in)."

    if name == "has_security_disclaimer":
        return "True", "Includes a standard warning never to share OTP or PIN."

    return "True", f"Domain signal '{name}' contributed {impact:+.3f} to risk log-odds."
