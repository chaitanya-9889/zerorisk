"""Pure-Python safe redirect unwrapper, SSRF guard, and Punycode/lookalike detector."""

from __future__ import annotations

import ipaddress
import re
import socket
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

REPO_ROOT = str(Path(__file__).resolve().parents[3])
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ml.features import extract_public_suffix, extract_registered_root  # noqa: E402

from ..schemas.reports import UrlHopResponse, UrlIntelResponse

MAX_REDIRECT_HOPS = 5
PER_HOP_TIMEOUT_SECONDS = 1.5
TOTAL_TRACE_BUDGET_SECONDS = 4.5
MAX_HTML_SNIFF_BYTES = 32_768
HTML_FALLBACK_STATUS_CODES: frozenset[int] = frozenset({400, 403, 405, 501})

_META_REFRESH_RE = re.compile(
    r"""<meta[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_META_REFRESH_ALT_RE = re.compile(
    r"""<meta[^>]*content\s*=\s*["']([^"']+)["'][^>]*http-equiv\s*=\s*["']?refresh["']?""",
    re.IGNORECASE,
)
_META_URL_PARAM_RE = re.compile(r"""url\s*=\s*['"]?([^'";>\s]+)""", re.IGNORECASE)
_JS_REDIRECT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""(?:window\.|top\.|self\.|document\.)?location\.(?:replace|assign)\s*\(\s*["']([^"']+)["']""", re.IGNORECASE),
    re.compile(r"""(?:window\.|top\.|self\.|document\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']""", re.IGNORECASE),
)

REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "cutt.ly",
        "rb.gy",
        "is.gd",
        "rebrand.ly",
        "shorturl.at",
        "ow.ly",
        "buff.ly",
        "goo.gl",
        "lnkd.in",
    }
)

MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.in",
        "gov.in",
        "ac.in",
        "org.in",
        "net.in",
        "edu.in",
        "nic.in",
        "res.in",
        "bank.in",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "com.br",
        "com.sg",
        "co.nz",
        "co.za",
    }
)

BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "google": ("google.com", "google.co.in"),
    "paypal": ("paypal.com",),
    "amazon": ("amazon.com", "amazon.in"),
    "microsoft": ("microsoft.com",),
    "apple": ("apple.com",),
    "netflix": ("netflix.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"),
    "onlinesbi": ("onlinesbi.sbi", "sbi.co.in", "sbi.bank.in"),
    "hdfc": ("hdfcbank.com", "hdfc.bank.in"),
    "hdfcbank": ("hdfcbank.com", "hdfc.bank.in"),
    "icici": ("icicibank.com", "icici.bank.in"),
    "icicibank": ("icicibank.com", "icici.bank.in"),
    "axis": ("axisbank.com", "axis.bank.in"),
    "axisbank": ("axisbank.com", "axis.bank.in"),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "indiapost": ("indiapost.gov.in",),
    "irctc": ("irctc.co.in",),
    "uidai": ("uidai.gov.in",),
    "jio": ("jio.com",),
    "airtel": ("airtel.in",),
    "github": ("github.com",),
    "gitlab": ("gitlab.com",),
    "bitbucket": ("bitbucket.org",),
    "gitea": ("gitea.com", "gitea.io"),
    "payoneer": ("payoneer.com",),
    "payu": ("payu.in", "payu.com"),
    "razorpay": ("razorpay.com",),
}
ALL_OFFICIAL_BRAND_ROOTS: frozenset[str] = frozenset(
    dom for domains in BRAND_OFFICIAL_DOMAINS.values() for dom in domains
)

# Explicit private/reserved CIDRs enforced alongside ipaddress properties.
BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

# Common Cyrillic / Greek / Unicode homoglyphs mapped to ASCII skeleton characters.
CONFUSABLE_CHAR_MAP: dict[str, str] = {
    "\u0430": "a",  # Cyrillic а
    "\u0432": "b",  # Cyrillic в
    "\u0441": "c",  # Cyrillic с
    "\u0501": "d",  # Cyrillic ԁ
    "\u0435": "e",  # Cyrillic е
    "\u0454": "e",  # Cyrillic є
    "\u04bb": "h",  # Cyrillic һ
    "\u0456": "i",  # Cyrillic і
    "\u0457": "i",  # Cyrillic ї
    "\u0458": "j",  # Cyrillic ј
    "\u043a": "k",  # Cyrillic к
    "\u04cf": "l",  # Cyrillic ӏ
    "\u043c": "m",  # Cyrillic м
    "\u043e": "o",  # Cyrillic о
    "\u0440": "p",  # Cyrillic р
    "\u051b": "q",  # Cyrillic ԛ
    "\u0455": "s",  # Cyrillic ѕ
    "\u0442": "t",  # Cyrillic т
    "\u0443": "y",  # Cyrillic у
    "\u0445": "x",  # Cyrillic х
    "\u051d": "w",  # Cyrillic ԝ
    "\u03b1": "a",  # Greek α
    "\u03b2": "b",  # Greek β
    "\u03b5": "e",  # Greek ε
    "\u03b9": "i",  # Greek ι
    "\u03ba": "k",  # Greek κ
    "\u03bd": "v",  # Greek ν
    "\u03bf": "o",  # Greek ο
    "\u03c1": "p",  # Greek ρ
    "\u03c2": "s",  # Greek ς
    "\u03c4": "t",  # Greek τ
    "\u03c5": "u",  # Greek υ
    "\u03c7": "x",  # Greek χ
    "\u0131": "i",  # Latin dotless ı
    "\u0251": "a",  # Latin ɑ
    "\u0261": "g",  # Latin ɡ
}


@dataclass(frozen=True)
class DomainInspection:
    """Punycode, mixed-script, and brand lookalike inspection for one hostname."""

    raw_domain: str
    decoded_domain: str | None
    registered_root: str
    has_punycode: bool
    has_non_ascii: bool
    has_mixed_script: bool
    lookalike_brands: list[str] = field(default_factory=list)
    lookalike_targets: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class UrlIntelResult:
    """Combined safe redirect trace and domain spoofing analysis."""

    original_url: str
    final_url: str
    redirect_count: int
    hop_chain: list[dict[str, Any]]
    is_shortener: bool
    trace_status: str
    has_punycode: bool = False
    decoded_domain: str | None = None
    has_mixed_script: bool = False
    lookalike_brands: list[str] = field(default_factory=list)
    lookalike_targets: list[str] = field(default_factory=list)
    spoofing_signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "original_url": self.original_url,
            "final_url": self.final_url,
            "redirect_count": self.redirect_count,
            "hop_chain": list(self.hop_chain),
            "is_shortener": self.is_shortener,
            "trace_status": self.trace_status,
            "has_punycode": self.has_punycode,
            "decoded_domain": self.decoded_domain,
            "has_mixed_script": self.has_mixed_script,
            "lookalike_brands": list(self.lookalike_brands),
            "lookalike_targets": list(self.lookalike_targets),
            "spoofing_signals": list(self.spoofing_signals),
        }


def _has_explicit_scheme(raw_url: str) -> bool:
    cleaned = (raw_url or "").strip()
    lower = cleaned.lower()
    return (
        "://" in cleaned
        or lower.startswith(("javascript:", "data:", "file:", "vbscript:", "about:", "upi:", "mailto:"))
    )


def _normalize_input_url(raw_url: str, default_scheme: str = "https") -> str:
    """Normalize schemeless URLs to https:// by default while preserving explicit schemes."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return ""
    if cleaned.startswith("//"):
        return f"{default_scheme}:{cleaned}"
    if _has_explicit_scheme(cleaned):
        return cleaned
    return f"{default_scheme}://{cleaned}"


def _extract_host_port_scheme(url: str) -> tuple[str, str, int | None]:
    """Safely parse (scheme, host, port) without raising on malformed URLs."""
    try:
        parsed = urlsplit(url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        port = parsed.port
        return scheme, host, port
    except ValueError:
        return "", "", None


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_blocked_ip(ip_obj.ipv4_mapped):
            return True
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    return any(ip_obj in net for net in BLOCKED_NETWORKS)


def _resolve_and_pin_target(url: str) -> tuple[str, str | None, str | None, int | None, str | None, str | None]:
    """Resolve DNS once, validate every IP against SSRF blocks, and return IP-pinning target info.

    Returns (status, pinned_ip, ascii_host, target_port, host_header, pinned_url).
    """
    scheme, host, port = _extract_host_port_scheme(url)
    if scheme not in ALLOWED_SCHEMES or not host:
        return "blocked_private_ip", None, None, None, None, None

    if host == "localhost" or host.endswith(".localhost"):
        return "blocked_private_ip", None, None, None, None, None

    try:
        parsed = urlsplit(url)
    except ValueError:
        return "blocked_private_ip", None, None, None, None, None

    default_port = 443 if scheme == "https" else 80
    target_port = port or default_port
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    path_and_query = f"{path}{query}"

    try:
        literal_ip = ipaddress.ip_address(host)
        if _is_blocked_ip(literal_ip):
            return "blocked_private_ip", None, None, None, None, None
        ip_str = str(literal_ip)
        host_fmt = f"[{ip_str}]" if ":" in ip_str else ip_str
        host_header = f"{host_fmt}:{port}" if (port and port != default_port) else host_fmt
        pinned_url = f"{scheme}://{host_fmt}:{target_port}{path_and_query}"
        return "ok", ip_str, None, target_port, host_header, pinned_url
    except ValueError:
        pass

    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return "unreachable", None, None, None, None, None

    try:
        addr_infos = socket.getaddrinfo(ascii_host, target_port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError):
        return "unreachable", None, None, None, None, None

    if not addr_infos:
        return "unreachable", None, None, None, None, None

    validated_ips: list[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_blocked_ip(ip_obj):
            return "blocked_private_ip", None, None, None, None, None
        validated_ips.append(str(ip_obj))

    if not validated_ips:
        return "unreachable", None, None, None, None, None

    pinned_ip = validated_ips[0]
    ip_host_fmt = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    host_header = f"{ascii_host}:{port}" if (port and port != default_port) else ascii_host
    pinned_url = f"{scheme}://{ip_host_fmt}:{target_port}{path_and_query}"
    return "ok", pinned_ip, ascii_host, target_port, host_header, pinned_url


def _check_ssrf_target(url: str) -> str:
    """Validate URL scheme and resolved IPs before any HTTP hop.

    Returns 'ok', 'blocked_private_ip', or 'unreachable'.
    """
    status, *_ = _resolve_and_pin_target(url)
    return status


def _extract_html_redirect(html_text: str) -> tuple[str | None, str | None]:
    """Extract a meta-refresh or JavaScript redirect target from <= 32 KB HTML text."""
    if not html_text:
        return None, None

    for pattern in (_META_REFRESH_RE, _META_REFRESH_ALT_RE):
        match = pattern.search(html_text)
        if match:
            url_match = _META_URL_PARAM_RE.search(match.group(1))
            if url_match:
                target = url_match.group(1).strip()
                if target:
                    return target, "meta_refresh"

    for js_pattern in _JS_REDIRECT_PATTERNS:
        match = js_pattern.search(html_text)
        if match:
            target = match.group(1).strip()
            if target and not target.startswith(("#", "javascript:")):
                return target, "js_redirect"

    return None, None


def _build_pinned_request_kwargs(
    scheme: str,
    host_header: str,
    ascii_host: str | None,
    timeout: float,
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "headers": {"Host": host_header},
        "timeout": timeout,
    }
    if scheme == "https" and ascii_host:
        kwargs["extensions"] = {"sni_hostname": ascii_host}
    return kwargs


def _is_shortener_host(host: str) -> bool:
    normalized = host.lower().rstrip(".")
    if normalized.startswith("www."):
        normalized = normalized[4:]
    return normalized in URL_SHORTENERS


def _extract_registered_root(domain: str) -> str:
    """Resolve eTLD+1 registered root domain via Public Suffix List with safe fallback."""
    return extract_registered_root(domain)


def _decode_punycode_domain(host: str) -> tuple[str, bool, bool]:
    """Decode xn-- labels via IDNA safely, returning (decoded_host, has_punycode, has_non_ascii)."""
    labels = [lbl for lbl in host.split(".") if lbl]
    has_punycode = any(lbl.startswith("xn--") for lbl in labels)
    has_non_ascii = any(ord(ch) > 127 for ch in host)

    decoded_labels: list[str] = []
    for lbl in labels:
        if lbl.startswith("xn--"):
            try:
                decoded_labels.append(lbl.encode("ascii").decode("idna"))
            except UnicodeError:
                decoded_labels.append(lbl)
        else:
            decoded_labels.append(lbl)
    return ".".join(decoded_labels), has_punycode, has_non_ascii


def _detect_mixed_script(decoded_host: str) -> bool:
    """Detect mixed scripts across alphabetic characters or non-Latin scripts in domain labels."""
    all_scripts: set[str] = set()
    for label in decoded_host.split("."):
        label_scripts: set[str] = set()
        for ch in label:
            if not ch.isalpha():
                continue
            if "a" <= ch <= "z":
                script = "LATIN"
            else:
                name = unicodedata.name(ch, "")
                script = name.split()[0] if name else "UNKNOWN"
            label_scripts.add(script)
            all_scripts.add(script)
        if len(label_scripts) > 1:
            return True
    return len(all_scripts) > 1


def _to_ascii_skeleton(text: str) -> str:
    """Fold confusable Cyrillic/Greek letters and accented Latin marks into ASCII."""
    mapped: list[str] = []
    for ch in text.lower():
        if ch in CONFUSABLE_CHAR_MAP:
            mapped.append(CONFUSABLE_CHAR_MAP[ch])
            continue
        decomposed = unicodedata.normalize("NFKD", ch)
        for sub in decomposed:
            if unicodedata.category(sub) == "Mn":
                continue
            mapped.append(CONFUSABLE_CHAR_MAP.get(sub, sub))
    return "".join(mapped)


def _leetspeak_variants(token: str) -> set[str]:
    """Generate normalized leetspeak/homograph token candidates (0->o, 1->l/i, rn->m, etc.)."""
    base = _to_ascii_skeleton(token)
    base = base.replace("rn", "m").replace("vv", "w")
    base = (
        base.replace("0", "o")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("8", "b")
        .replace("@", "a")
    )
    if "1" not in base:
        return {base}
    return {
        base.replace("1", "l"),
        base.replace("1", "i"),
        base.replace("1", "l", 1).replace("1", "i"),
        base.replace("1", "i", 1).replace("1", "l"),
    }


def _edit_distance(a: str, b: str) -> int:
    """Compute exact Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


BRAND_AFFIXES: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "security",
    "update",
    "updates",
    "kyc",
    "upi",
    "bank",
    "banking",
    "netbanking",
    "pay",
    "payment",
    "payments",
    "auth",
    "account",
    "accounts",
    "support",
    "care",
    "help",
    "helpdesk",
    "service",
    "services",
    "reward",
    "rewards",
    "offer",
    "offers",
    "recharge",
    "refund",
    "claim",
    "card",
    "cards",
    "pin",
    "otp",
    "online",
    "portal",
    "official",
    "alert",
    "alerts",
    "unlock",
    "restore",
    "recover",
    "recovery",
    "confirm",
    "wallet",
    "app",
    "web",
    "id",
)


def _is_affix_chain(text: str) -> bool:
    """Return True if text is empty or segments cleanly into known phishing/service affixes."""
    if not text:
        return True
    n = len(text)
    dp = [False] * (n + 1)
    dp[0] = True
    for i in range(n):
        if not dp[i]:
            continue
        for affix in BRAND_AFFIXES:
            end = i + len(affix)
            if end <= n and text.startswith(affix, i):
                dp[end] = True
    return dp[n]


def _matches_brand_with_affixes(alnum: str, brand: str) -> bool:
    """Match brand concatenated directly with one or more known phishing/service affixes."""
    start = 0
    while True:
        idx = alnum.find(brand, start)
        if idx == -1:
            return False
        prefix = alnum[:idx]
        suffix = alnum[idx + len(brand) :]
        if (prefix or suffix) and _is_affix_chain(prefix) and _is_affix_chain(suffix):
            return True
        start = idx + 1


def _token_matches_brand(token: str, brand: str) -> bool:
    """Determine whether a domain label/token impersonates or typosquats a protected brand."""
    if not token or len(token) < 3:
        return False

    variants = _leetspeak_variants(token)
    for cand in variants:
        alnum = "".join(ch for ch in cand if ch.isalnum())
        if not alnum:
            continue
        if alnum == brand:
            return True

        # 3. Brand concatenated directly with known phishing/account/service affixes only.
        if len(alnum) > len(brand) and brand in alnum:
            if _matches_brand_with_affixes(alnum, brand):
                return True

        # 1 & 2. Bounded edit-distance check (avoids false positives like 'pineapple' or 'snapple').
        if len(brand) >= 6:
            max_dist = 2
        elif len(brand) == 5:
            max_dist = 1
        else:
            max_dist = 0

        if max_dist > 0 and len(alnum) >= 4 and abs(len(alnum) - len(brand)) <= max_dist:
            if _edit_distance(alnum, brand) <= max_dist:
                return True

    return False


def inspect_domain_spoofing(url: str) -> DomainInspection:
    """Inspect a single URL's hostname for Punycode, homograph scripts, and brand lookalikes."""
    _, raw_host, _ = _extract_host_port_scheme(url)
    if not raw_host:
        return DomainInspection(
            raw_domain="",
            decoded_domain=None,
            registered_root="",
            has_punycode=False,
            has_non_ascii=False,
            has_mixed_script=False,
        )

    decoded_host, has_punycode, has_non_ascii = _decode_punycode_domain(raw_host)
    has_mixed_script = _detect_mixed_script(decoded_host)
    registered_root = _extract_registered_root(raw_host)

    # Extract domain labels excluding the PSL public suffix so TLDs never trigger matches.
    non_tld_host_part = decoded_host
    suffix = extract_public_suffix(decoded_host)
    if suffix and decoded_host.endswith(f".{suffix}"):
        non_tld_host_part = decoded_host[: -(len(suffix) + 1)]
    else:
        root_labels = registered_root.split(".")
        if len(root_labels) >= 2:
            fallback_suffix = (
                ".".join(root_labels[-2:])
                if ".".join(root_labels[-2:]) in MULTI_PART_PUBLIC_SUFFIXES
                else root_labels[-1]
            )
            if decoded_host.endswith(f".{fallback_suffix}"):
                non_tld_host_part = decoded_host[: -(len(fallback_suffix) + 1)]

    tokens: list[str] = []
    seen_tokens: set[str] = set()

    def _add_token(tok: str) -> None:
        if tok and tok not in seen_tokens:
            seen_tokens.add(tok)
            tokens.append(tok)

    for idx, dot_lbl in enumerate(non_tld_host_part.split(".")):
        if not dot_lbl or (idx == 0 and dot_lbl == "www"):
            continue
        # Full normalized label (e.g. appple, paypa1, g00gle, applesupport).
        _add_token(dot_lbl)
        if "-" in dot_lbl or "_" in dot_lbl:
            _add_token(dot_lbl.replace("-", "").replace("_", ""))
        # Individual delimiter-separated tokens (split on -, _, and digit boundaries).
        for delim_part in re.split(r"[-_]+", dot_lbl):
            if not delim_part:
                continue
            _add_token(delim_part)
            for alpha_part in re.findall(r"[^\W\d_]+", delim_part):
                _add_token(alpha_part)

    matched_brands: list[str] = []
    matched_targets: list[str] = []
    seen_targets: set[str] = set()

    # Zero false positives: skip lookalike checks on any registered brand's verified official root.
    if registered_root not in ALL_OFFICIAL_BRAND_ROOTS or has_punycode or has_non_ascii:
        for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
            if registered_root in official_domains and not has_punycode and not has_non_ascii:
                continue

            if any(_token_matches_brand(tok, brand) for tok in tokens):
                matched_brands.append(brand)
                for target in official_domains:
                    if target not in seen_targets:
                        seen_targets.add(target)
                        matched_targets.append(target)

    return DomainInspection(
        raw_domain=raw_host,
        decoded_domain=decoded_host if (has_punycode or has_non_ascii) else None,
        registered_root=registered_root,
        has_punycode=has_punycode,
        has_non_ascii=has_non_ascii,
        has_mixed_script=has_mixed_script,
        lookalike_brands=matched_brands,
        lookalike_targets=matched_targets,
    )


def _trace_redirect_hops(
    start_url: str,
    deadline: float,
) -> tuple[str, list[dict[str, Any]], int, bool, str, bool]:
    """Trace up to MAX_REDIRECT_HOPS using IP-pinned HEAD + bounded 32 KB HTML GET fallback.

    Returns (final_url, hop_chain, redirect_count, is_shortener, trace_status, hop0_connect_error).
    """
    _, orig_host, _ = _extract_host_port_scheme(start_url)
    is_shortener = _is_shortener_host(orig_host)
    hop_chain: list[dict[str, Any]] = []
    current_url = start_url
    final_url = start_url
    redirect_count = 0
    trace_status = "ok"
    hop0_connect_error = False

    try:
        with httpx.Client(follow_redirects=False) as client:
            for hop_idx in range(MAX_REDIRECT_HOPS):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    trace_status = "timeout"
                    break

                ssrf_status, _, ascii_host, _, host_header, pinned_url = _resolve_and_pin_target(
                    current_url
                )
                if ssrf_status != "ok" or not pinned_url or not host_header:
                    trace_status = ssrf_status if ssrf_status != "ok" else "blocked_private_ip"
                    final_url = current_url
                    break

                scheme, _, _ = _extract_host_port_scheme(current_url)
                hop_timeout = min(PER_HOP_TIMEOUT_SECONDS, remaining)
                req_kwargs = _build_pinned_request_kwargs(scheme, host_header, ascii_host, hop_timeout)
                try:
                    response = client.head(pinned_url, **req_kwargs)
                except httpx.TimeoutException:
                    trace_status = "timeout"
                    final_url = current_url
                    break
                except httpx.RequestError:
                    if hop_idx == 0:
                        hop0_connect_error = True
                    trace_status = "unreachable"
                    final_url = current_url
                    break

                status_code = int(response.status_code)
                final_url = current_url
                location = response.headers.get("location")
                if status_code in REDIRECT_STATUS_CODES and location and location.strip():
                    hop_chain.append(
                        {"url": current_url, "status_code": status_code, "redirect_type": "http_3xx"}
                    )
                    next_url = urljoin(current_url, location.strip())
                    _, next_host, _ = _extract_host_port_scheme(next_url)
                    if next_host and _is_shortener_host(next_host):
                        is_shortener = True
                    redirect_count += 1
                    current_url = next_url
                    final_url = next_url
                    continue

                content_type = (response.headers.get("content-type") or "").lower()
                needs_html_sniff = (
                    status_code in HTML_FALLBACK_STATUS_CODES
                    or (status_code == 200 and "text/html" in content_type)
                )
                redirect_target: str | None = None
                redirect_type: str | None = None

                if needs_html_sniff:
                    rem_get = deadline - time.monotonic()
                    if rem_get > 0:
                        get_kwargs = _build_pinned_request_kwargs(
                            scheme, host_header, ascii_host, min(PER_HOP_TIMEOUT_SECONDS, rem_get)
                        )
                        try:
                            with client.stream("GET", pinned_url, **get_kwargs) as get_resp:
                                get_status = int(get_resp.status_code)
                                status_code = get_status
                                get_loc = get_resp.headers.get("location")
                                if get_status in REDIRECT_STATUS_CODES and get_loc and get_loc.strip():
                                    redirect_target = get_loc.strip()
                                    redirect_type = "http_3xx"
                                else:
                                    get_ctype = (get_resp.headers.get("content-type") or "").lower()
                                    if 200 <= get_status < 400 and ("text/html" in get_ctype or not get_ctype):
                                        collected = bytearray()
                                        for chunk in get_resp.iter_bytes(chunk_size=4096):
                                            if not chunk:
                                                continue
                                            need = MAX_HTML_SNIFF_BYTES - len(collected)
                                            collected.extend(chunk[:need])
                                            if len(collected) >= MAX_HTML_SNIFF_BYTES:
                                                break
                                        html_text = collected.decode("utf-8", errors="ignore")
                                        redirect_target, redirect_type = _extract_html_redirect(html_text)
                        except (httpx.TimeoutException, httpx.RequestError):
                            pass

                if redirect_target and redirect_type:
                    hop_chain.append(
                        {"url": current_url, "status_code": status_code, "redirect_type": redirect_type}
                    )
                    next_url = urljoin(current_url, redirect_target)
                    _, next_host, _ = _extract_host_port_scheme(next_url)
                    if next_host and _is_shortener_host(next_host):
                        is_shortener = True
                    redirect_count += 1
                    current_url = next_url
                    final_url = next_url
                else:
                    hop_chain.append(
                        {"url": current_url, "status_code": status_code, "redirect_type": None}
                    )
                    trace_status = "ok"
                    break
            else:
                # Reached MAX_REDIRECT_HOPS while still receiving redirect responses.
                trace_status = "max_hops_reached"
    except Exception:
        trace_status = "unreachable"

    return final_url, hop_chain, redirect_count, is_shortener, trace_status, hop0_connect_error


def analyze_url_intel(url: str) -> UrlIntelResult:
    """Safely trace up to 5 HEAD redirects with SSRF protection and inspect domain spoofing."""
    raw_cleaned = (url or "").strip()
    is_schemeless = bool(raw_cleaned) and not _has_explicit_scheme(raw_cleaned)
    normalized = _normalize_input_url(raw_cleaned, default_scheme="https")
    if not normalized:
        return UrlIntelResult(
            original_url="",
            final_url="",
            redirect_count=0,
            hop_chain=[],
            is_shortener=False,
            trace_status="unreachable",
        )

    deadline = time.monotonic() + TOTAL_TRACE_BUDGET_SECONDS
    final_url, hop_chain, redirect_count, is_shortener, trace_status, hop0_connect_error = (
        _trace_redirect_hops(normalized, deadline)
    )

    # For schemeless input, probe https:// first and fall back to http:// only on connection/TLS error.
    if is_schemeless and hop0_connect_error and (deadline - time.monotonic()) > 0.1:
        http_candidate = _normalize_input_url(raw_cleaned, default_scheme="http")
        fb_final, fb_hops, fb_redir, fb_shortener, fb_status, _ = _trace_redirect_hops(
            http_candidate, deadline
        )
        if fb_hops:
            normalized = http_candidate
            final_url = fb_final
            hop_chain = fb_hops
            redirect_count = fb_redir
            is_shortener = fb_shortener
            trace_status = fb_status

    _, orig_host, _ = _extract_host_port_scheme(normalized)

    orig_insp = inspect_domain_spoofing(normalized)
    final_insp = inspect_domain_spoofing(final_url) if final_url != normalized else orig_insp

    has_punycode = orig_insp.has_punycode or final_insp.has_punycode
    decoded_domain = final_insp.decoded_domain or orig_insp.decoded_domain
    has_mixed_script = orig_insp.has_mixed_script or final_insp.has_mixed_script

    combined_brands: list[str] = []
    for b in [*orig_insp.lookalike_brands, *final_insp.lookalike_brands]:
        if b not in combined_brands:
            combined_brands.append(b)

    combined_targets: list[str] = []
    for t in [*orig_insp.lookalike_targets, *final_insp.lookalike_targets]:
        if t not in combined_targets:
            combined_targets.append(t)

    spoofing_signals: list[str] = []
    if trace_status == "blocked_private_ip":
        spoofing_signals.append(f"Blocked private/local network or unsafe scheme target ({final_url}).")
    if is_shortener:
        spoofing_signals.append(f"URL shortener detected ({orig_host or 'shortlink'}).")
    if redirect_count > 0:
        spoofing_signals.append(f"Expanded {redirect_count} redirect hop(s) to {final_url}.")
    if has_punycode or orig_insp.has_non_ascii or final_insp.has_non_ascii:
        display_dec = decoded_domain or final_insp.raw_domain or orig_insp.raw_domain
        spoofing_signals.append(f"Punycode / internationalized domain detected ({display_dec}).")
    if has_mixed_script:
        spoofing_signals.append("Mixed Unicode script homograph characters detected in domain.")
    if combined_brands:
        brands_str = ", ".join(combined_brands)
        targets_str = ", ".join(combined_targets[:3])
        spoofing_signals.append(
            f"Brand lookalike / typosquat detected ({brands_str}; official: {targets_str})."
        )

    return UrlIntelResult(
        original_url=normalized,
        final_url=final_url,
        redirect_count=redirect_count,
        hop_chain=hop_chain,
        is_shortener=is_shortener,
        trace_status=trace_status,
        has_punycode=has_punycode,
        decoded_domain=decoded_domain,
        has_mixed_script=has_mixed_script,
        lookalike_brands=combined_brands,
        lookalike_targets=combined_targets,
        spoofing_signals=spoofing_signals,
    )


URL_INTEL_FEATURE_NAMES: frozenset[str] = frozenset(
    {
        "url_ssrf_blocked",
        "url_shortener",
        "url_redirect_chain",
        "url_trace_status",
        "url_punycode_homograph",
        "url_brand_lookalike",
    }
)


def compute_url_intel_floor_score(intel: UrlIntelResult) -> int:
    """Return a minimum risk score floor when deterministic spoofing or SSRF signals fire."""
    if intel.trace_status == "blocked_private_ip":
        return 85
    if intel.lookalike_brands or intel.has_mixed_script:
        return 82
    if intel.has_punycode or intel.trace_status == "max_hops_reached":
        return 65
    return 0


def build_url_intel_feature_dicts(intel: UrlIntelResult) -> list[dict[str, Any]]:
    """Build RiskFeature-compatible dictionaries from a UrlIntelResult."""
    items: list[dict[str, Any]] = []

    if intel.trace_status == "blocked_private_ip":
        items.append(
            {
                "feature_name": "url_ssrf_blocked",
                "feature_value": intel.final_url[:255] or "blocked_private_ip",
                "impact_score": 0.95,
                "description": (
                    f"SSRF guard blocked private/local target {intel.final_url} "
                    f"(from {intel.original_url})."
                ),
            }
        )

    if intel.is_shortener:
        _, short_host, _ = _extract_host_port_scheme(intel.original_url)
        items.append(
            {
                "feature_name": "url_shortener",
                "feature_value": (short_host or "shortener")[:255],
                "impact_score": 0.45,
                "description": (
                    f"Uses URL shortener '{short_host or 'shortlink'}' which masks the final destination."
                ),
            }
        )

    if intel.redirect_count > 0 or intel.trace_status == "max_hops_reached":
        _, orig_host, _ = _extract_host_port_scheme(intel.original_url)
        _, final_host, _ = _extract_host_port_scheme(intel.final_url)
        cross_domain = bool(orig_host and final_host and orig_host != final_host)
        hop_parts = " -> ".join(f"{h['url']} ({h['status_code']})" for h in intel.hop_chain)
        desc = f"Redirect trace [{intel.trace_status}] final={intel.final_url}"
        if hop_parts:
            desc = f"{desc}: {hop_parts}"
        items.append(
            {
                "feature_name": "url_redirect_chain",
                "feature_value": f"{intel.redirect_count} hop(s) [{intel.trace_status}]"[:255],
                "impact_score": 0.55 if (cross_domain or intel.trace_status == "max_hops_reached") else 0.25,
                "description": desc,
            }
        )
    elif intel.trace_status in ("timeout", "unreachable"):
        items.append(
            {
                "feature_name": "url_trace_status",
                "feature_value": intel.trace_status,
                "impact_score": 0.15,
                "description": (
                    f"Redirect tracer could not reach host ({intel.trace_status}) for {intel.original_url}."
                ),
            }
        )

    if intel.has_punycode or intel.has_mixed_script:
        encoded_flag = f"decoded={intel.decoded_domain or ''}; punycode={intel.has_punycode}; mixed_script={intel.has_mixed_script}"
        items.append(
            {
                "feature_name": "url_punycode_homograph",
                "feature_value": encoded_flag[:255],
                "impact_score": 0.85 if intel.has_mixed_script else 0.65,
                "description": (
                    f"Internationalized/Punycode domain decodes to '{intel.decoded_domain or 'unknown'}'"
                    + (
                        " with mixed Unicode scripts (homograph spoofing risk)."
                        if intel.has_mixed_script
                        else "."
                    )
                ),
            }
        )

    if intel.lookalike_brands:
        brands_str = ", ".join(intel.lookalike_brands)
        targets_str = ", ".join(intel.lookalike_targets[:3]) or "official domain"
        items.append(
            {
                "feature_name": "url_brand_lookalike",
                "feature_value": brands_str[:255],
                "impact_score": 0.90,
                "description": (
                    f"Lookalike/typosquat domain impersonates {brands_str} (official: {targets_str})."
                ),
            }
        )

    return items


def to_url_intel_response(intel: UrlIntelResult) -> UrlIntelResponse:
    """Convert internal UrlIntelResult dataclass into API response schema."""
    return UrlIntelResponse(
        original_url=intel.original_url,
        final_url=intel.final_url,
        redirect_count=intel.redirect_count,
        hop_chain=[
            UrlHopResponse(
                url=h["url"],
                status_code=int(h["status_code"]),
                redirect_type=h.get("redirect_type"),
            )
            for h in intel.hop_chain
        ],
        is_shortener=intel.is_shortener,
        trace_status=intel.trace_status,
        has_punycode=intel.has_punycode,
        decoded_domain=intel.decoded_domain,
        has_mixed_script=intel.has_mixed_script,
        lookalike_brands=list(intel.lookalike_brands),
        lookalike_targets=list(intel.lookalike_targets),
        spoofing_signals=list(intel.spoofing_signals),
    )


def reconstruct_url_intel_from_features(
    content: str,
    risk_features: list[Any],
    is_image_channel: bool = False,
) -> UrlIntelResponse | None:
    """Reconstruct summary UrlIntelResponse from persisted risk_features without an extra DB table."""
    intel_feats = [f for f in risk_features if getattr(f, "feature_name", "") in URL_INTEL_FEATURE_NAMES]
    if not intel_feats:
        return None

    by_name = {f.feature_name: f for f in intel_feats}

    base_url = ""
    if is_image_channel:
        url_match = re.search(r"https?://[^\s,|]+", content or "")
        if url_match:
            base_url = url_match.group(0)
    else:
        base_url = _normalize_input_url(content)

    hop_chain: list[UrlHopResponse] = []
    redirect_count = 0
    trace_status = "ok"
    final_url = base_url

    if "url_redirect_chain" in by_name:
        feat = by_name["url_redirect_chain"]
        desc = str(feat.description or "")
        val = str(feat.feature_value or "")
        count_match = re.match(r"(\d+)\s+hop", val)
        if count_match:
            redirect_count = int(count_match.group(1))
        status_match = re.search(r"\[([a-z_]+)\]", val)
        if status_match:
            trace_status = status_match.group(1)
        final_match = re.search(r"final=(\S+?)(?::\s|$)", desc)
        if final_match:
            final_url = final_match.group(1)
        for hop_url, hop_code in re.findall(r"(https?://\S+?)\s+\((\d{3})\)", desc):
            hop_chain.append(UrlHopResponse(url=hop_url, status_code=int(hop_code)))
        if hop_chain:
            base_url = hop_chain[0].url
        if not final_url and hop_chain:
            final_url = hop_chain[-1].url

    if "url_trace_status" in by_name:
        trace_status = str(by_name["url_trace_status"].feature_value or trace_status)
        if not base_url:
            orig_match = re.search(r"for\s+(\S+)\.$", str(by_name["url_trace_status"].description or ""))
            if orig_match:
                base_url = orig_match.group(1)

    if "url_ssrf_blocked" in by_name:
        trace_status = "blocked_private_ip"
        blocked_val = str(by_name["url_ssrf_blocked"].feature_value or "").strip()
        if blocked_val:
            final_url = blocked_val
        from_match = re.search(
            r"\(from\s+(\S+)\)\.$", str(by_name["url_ssrf_blocked"].description or "")
        )
        if from_match:
            base_url = from_match.group(1)
        elif not base_url and blocked_val:
            base_url = blocked_val

    is_shortener = "url_shortener" in by_name

    has_punycode = False
    has_mixed_script = False
    decoded_domain: str | None = None
    if "url_punycode_homograph" in by_name:
        val = str(by_name["url_punycode_homograph"].feature_value or "")
        dec_m = re.search(r"decoded=([^;]*)", val)
        if dec_m and dec_m.group(1).strip():
            decoded_domain = dec_m.group(1).strip()
        has_punycode = "punycode=True" in val
        has_mixed_script = "mixed_script=True" in val

    lookalike_brands: list[str] = []
    lookalike_targets: list[str] = []
    if "url_brand_lookalike" in by_name:
        raw_brands = str(by_name["url_brand_lookalike"].feature_value or "")
        lookalike_brands = [b.strip() for b in raw_brands.split(",") if b.strip()]
        seen_t: set[str] = set()
        for b in lookalike_brands:
            for t in BRAND_OFFICIAL_DOMAINS.get(b, ()):
                if t not in seen_t:
                    seen_t.add(t)
                    lookalike_targets.append(t)

    spoofing_signals = [str(f.description) for f in intel_feats if getattr(f, "description", None)]

    return UrlIntelResponse(
        original_url=base_url or final_url,
        final_url=final_url or base_url,
        redirect_count=redirect_count,
        hop_chain=hop_chain,
        is_shortener=is_shortener,
        trace_status=trace_status,
        has_punycode=has_punycode,
        decoded_domain=decoded_domain,
        has_mixed_script=has_mixed_script,
        lookalike_brands=lookalike_brands,
        lookalike_targets=lookalike_targets,
        spoofing_signals=spoofing_signals,
    )
