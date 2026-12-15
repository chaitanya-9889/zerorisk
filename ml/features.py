"""Reusable lexical and structural URL feature extraction for training and inference."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

try:
    from publicsuffixlist import PublicSuffixList as _PublicSuffixList
except ImportError:  # pragma: no cover - safe fallback when optional dependency is absent
    _PublicSuffixList = None

PHISHING_KEYWORDS: tuple[str, ...] = (
    "login",
    "verify",
    "bank",
    "secure",
    "update",
    "kyc",
    "upi",
)

FALLBACK_MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "ac.in",
        "edu.in",
        "res.in",
        "gov.in",
        "co.in",
        "org.in",
        "net.in",
        "nic.in",
        "ac.uk",
        "co.uk",
        "org.uk",
        "gov.uk",
        "edu.au",
        "com.au",
        "net.au",
        "org.au",
        "ac.jp",
        "co.jp",
        "ne.jp",
        "edu.sg",
        "com.sg",
        "com.br",
        "co.nz",
        "co.za",
    }
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "club",
        "online",
        "site",
        "website",
        "space",
        "info",
        "biz",
        "click",
        "link",
        "work",
        "live",
        "rest",
        "cyou",
        "cfd",
        "sbs",
        "icu",
        "buzz",
        "cc",
        "to",
        "sx",
        "bz",
        "lol",
        "lat",
        "vip",
        "stream",
        "watch",
        "pw",
        "ru",
        "su",
        "zip",
        "mov",
    }
)

URL_FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "dot_count",
    "subdomain_count",
    "hyphen_count",
    "has_at_symbol",
    "is_ip_host",
    "is_https",
    "is_suspicious_tld",
    "digit_ratio",
    "phishing_keyword_count",
)


@dataclass(frozen=True)
class ParsedUrlSignals:
    """Extracted lexical feature dictionary and human-readable metadata for a URL."""

    features: dict[str, float]
    matched_keywords: tuple[str, ...]
    tld: str
    hostname: str
    registered_root: str = ""
    public_suffix: str = ""
    hostname_keywords: tuple[str, ...] = ()


@lru_cache(maxsize=1)
def _get_psl() -> Any | None:
    """Load Mozilla Public Suffix List once into memory with a safe None fallback."""
    if _PublicSuffixList is None:
        return None
    try:
        return _PublicSuffixList()
    except Exception:
        return None


def _coerce_hostname(hostname_or_url: str) -> str:
    raw = (hostname_or_url or "").strip()
    if not raw:
        return ""
    if "://" in raw or "/" in raw or raw.startswith("//"):
        _, parseable = normalize_url(raw)
        _, hostname = _safe_urlsplit(parseable)
        return hostname
    return raw.lower().rstrip(".")


def extract_public_suffix(hostname_or_url: str) -> str:
    """Resolve the exact public suffix (e.g., ac.in, edu.au, com) via PSL with safe fallback."""
    hostname = _coerce_hostname(hostname_or_url)
    if not hostname or _is_ip_address(hostname):
        return ""

    psl = _get_psl()
    if psl is not None:
        try:
            suffix = psl.publicsuffix(hostname)
            if suffix:
                return str(suffix).lower()
        except Exception:
            pass

    labels = [lbl for lbl in hostname.split(".") if lbl]
    if not labels:
        return ""
    if len(labels) >= 2:
        tail_two = ".".join(labels[-2:])
        if tail_two in FALLBACK_MULTI_PART_PUBLIC_SUFFIXES:
            return tail_two
    return labels[-1]


def extract_registered_root(hostname_or_url: str) -> str:
    """Resolve the registered eTLD+1 root domain via PSL (stripping www.) with safe fallback."""
    hostname = _coerce_hostname(hostname_or_url)
    if not hostname:
        return ""
    if _is_ip_address(hostname):
        return hostname

    cleaned = hostname[4:] if hostname.startswith("www.") else hostname
    psl = _get_psl()
    if psl is not None:
        try:
            root = psl.privatesuffix(cleaned)
            if root:
                return str(root).lower()
        except Exception:
            pass

    labels = [lbl for lbl in cleaned.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    tail_two = ".".join(labels[-2:])
    if tail_two in FALLBACK_MULTI_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail_two


def _compute_subdomain_count(hostname: str, registered_root: str, is_ip: bool) -> int:
    if is_ip or not hostname:
        return 0
    host_no_www = hostname[4:] if hostname.startswith("www.") else hostname
    root_no_www = registered_root[4:] if registered_root.startswith("www.") else registered_root
    if not root_no_www or host_no_www == root_no_www:
        return 0
    if host_no_www.endswith(f".{root_no_www}"):
        prefix = host_no_www[: -(len(root_no_www) + 1)]
        return len([lbl for lbl in prefix.split(".") if lbl])
    labels = [lbl for lbl in host_no_www.split(".") if lbl]
    return max(0, len(labels) - 2)


def normalize_url(url: str) -> tuple[str, str]:
    """Strip whitespace and default schemeless inputs to https:// while preserving explicit schemes."""
    raw = (url or "").strip()
    if not raw:
        return "", ""
    if raw.startswith("//"):
        return raw, f"https:{raw}"
    lower = raw.lower()
    if "://" in raw:
        return raw, raw
    if lower.startswith(("javascript:", "data:", "file:", "vbscript:", "about:", "upi:", "mailto:")):
        return raw, raw
    return raw, f"https://{raw}"


def _safe_urlsplit(parseable_url: str) -> tuple[str, str]:
    """Return lowercased (scheme, hostname) safely even on malformed URLs."""
    if not parseable_url:
        return "", ""
    try:
        parts = urlsplit(parseable_url)
        scheme = (parts.scheme or "").lower()
        hostname = (parts.hostname or "").lower().rstrip(".")
        return scheme, hostname
    except ValueError:
        without_scheme = parseable_url.split("://", 1)[-1]
        authority = without_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        host_part = authority.rsplit("@", 1)[-1].split(":", 1)[0].lower().rstrip(".")
        scheme = parseable_url.split("://", 1)[0].lower() if "://" in parseable_url else ""
        return scheme, host_part


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal."""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def extract_url_signals(url: str) -> ParsedUrlSignals:
    """Extract lexical and structural URL features strictly from the raw URL string."""
    raw_url, parseable_url = normalize_url(url)
    scheme, hostname = _safe_urlsplit(parseable_url)
    lowered_url = raw_url.lower()

    is_ip = _is_ip_address(hostname)
    host_labels = [part for part in hostname.split(".") if part]
    tld = host_labels[-1] if (host_labels and not is_ip) else ""
    public_suffix = extract_public_suffix(hostname) if not is_ip else ""
    registered_root = extract_registered_root(hostname)
    subdomain_count = _compute_subdomain_count(hostname, registered_root, is_ip)

    digit_count = sum(ch.isdigit() for ch in raw_url)
    digit_ratio = round(digit_count / max(len(raw_url), 1), 6)

    matched_keywords = tuple(kw for kw in PHISHING_KEYWORDS if kw in lowered_url)
    hostname_keywords = tuple(kw for kw in PHISHING_KEYWORDS if kw in hostname)
    is_suspicious_tld = int(
        (bool(tld) and tld in SUSPICIOUS_TLDS)
        or (bool(public_suffix) and public_suffix in SUSPICIOUS_TLDS)
    )

    features: dict[str, float] = {
        "url_length": float(len(raw_url)),
        "hostname_length": float(len(hostname)),
        "dot_count": float(raw_url.count(".")),
        "subdomain_count": float(subdomain_count),
        "hyphen_count": float(raw_url.count("-")),
        "has_at_symbol": float(int("@" in raw_url)),
        "is_ip_host": float(int(is_ip)),
        "is_https": float(int(scheme == "https")),
        "is_suspicious_tld": float(is_suspicious_tld),
        "digit_ratio": float(digit_ratio),
        "phishing_keyword_count": float(len(matched_keywords)),
    }
    return ParsedUrlSignals(
        features=features,
        matched_keywords=matched_keywords,
        tld=tld,
        hostname=hostname,
        registered_root=registered_root,
        public_suffix=public_suffix,
        hostname_keywords=hostname_keywords,
    )


def extract_url_features(url: str) -> list[float]:
    """Return ordered feature vector aligned with URL_FEATURE_NAMES."""
    signals = extract_url_signals(url)
    return [signals.features[name] for name in URL_FEATURE_NAMES]


def describe_url_feature(
    feature_name: str,
    value: float,
    impact_score: float,
    signals: ParsedUrlSignals,
) -> tuple[str, str]:
    """Format (display_value, plain_english_description) for an extracted URL signal."""
    risk_up = impact_score > 0

    if feature_name == "url_length":
        display = str(int(value))
        if risk_up and value >= 55:
            return display, f"Long URL ({display} chars) increases phishing suspicion."
        if risk_up:
            return display, f"URL length ({display} chars) contributed slightly to risk alongside other signals."
        return display, f"Short/standard URL length ({display} chars) looks benign."

    if feature_name == "hostname_length":
        display = str(int(value))
        if risk_up and value >= 25:
            return display, f"Long hostname ({display} chars) often indicates spoofed subdomains."
        if risk_up:
            return display, f"Hostname length ({display} chars) had minor positive risk contribution."
        return display, f"Concise hostname length ({display} chars) is typical of legitimate domains."

    if feature_name == "dot_count":
        display = str(int(value))
        if risk_up and value >= 3:
            return display, f"URL contains {display} dots, consistent with nested spoofing structures."
        if risk_up:
            return display, f"URL dot count ({display}) contributed modestly to the risk score."
        return display, f"URL dot count ({display}) is within normal bounds."

    if feature_name == "subdomain_count":
        display = str(int(value))
        if int(value) >= 2 and risk_up:
            return display, f"Multiple subdomains ({display}) can mimic trusted brand prefixes."
        if int(value) == 1 and risk_up:
            return display, "Non-www subdomain present, which is sometimes used to spoof brands."
        if risk_up:
            return display, f"Subdomain structure ({display} subdomains) contributed to elevated risk."
        return display, f"Subdomain depth ({display}) aligns with normal domains."

    if feature_name == "hyphen_count":
        display = str(int(value))
        if int(value) > 0:
            return display, f"Contains {display} hyphen(s), frequently used in lookalike phishing domains."
        return display, "No hyphens detected in the URL."

    if feature_name == "has_at_symbol":
        present = bool(int(value))
        display = "True" if present else "False"
        if present:
            return display, "Contains '@' symbol, which can obscure the true destination host."
        return display, "No '@' credential-masking symbol present."

    if feature_name == "is_ip_host":
        present = bool(int(value))
        display = "True" if present else "False"
        if present:
            return display, "Uses a raw IP address instead of a registered domain name."
        return display, "Uses a standard domain hostname rather than a raw IP address."

    if feature_name == "is_https":
        present = bool(int(value))
        display = "True" if present else "False"
        if not present:
            return display, "Uses unencrypted HTTP instead of HTTPS."
        if risk_up:
            return display, "Uses HTTPS, though other URL signals indicate phishing risk."
        return display, "Uses HTTPS encryption."

    if feature_name == "is_suspicious_tld":
        present = bool(int(value))
        display = f"True (.{signals.tld})" if present and signals.tld else ("True" if present else "False")
        if present:
            return display, f"Top-level domain '.{signals.tld}' is commonly abused in phishing campaigns."
        return display, "Top-level domain is not on the high-abuse TLD list."

    if feature_name == "digit_ratio":
        display = f"{value:.2%}"
        if risk_up and value >= 0.08:
            return display, f"Digit density ({display}) is elevated, common in auto-generated scam URLs."
        if risk_up and value > 0:
            return display, f"Contains numeric characters ({display} of URL), slightly raising suspicion."
        return display, f"Low digit density ({display}) in the URL."

    if feature_name == "phishing_keyword_count":
        count = int(value)
        kw_list = ", ".join(signals.matched_keywords)
        display = f"{count} ({kw_list})" if kw_list else "0"
        if count > 0:
            return display, f"Contains high-risk phishing/scam keyword(s): {kw_list}."
        return display, "No high-risk login, banking, KYC, or UPI lure keywords detected."

    return str(value), f"Feature '{feature_name}' contributed {impact_score:+.3f} to risk log-odds."
