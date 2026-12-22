"""Deterministic pure-Python PII masking, URL-safe redaction, and keyed HMAC-SHA256 hashing."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections.abc import Callable
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from ..core.security import get_jwt_secret

# Protect http(s) URLs during PII masking so URL ML, redirect traces, and domain waves stay intact.
_HTTP_URL_RE = re.compile(r"https?://[^\s,|;<>'\"()\[\]]+", re.IGNORECASE)
_DEFANG_DOMAIN_RE = re.compile(r"([a-z0-9-])\.([a-z]{2,})", re.IGNORECASE)

_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_UPI_URI_RE = re.compile(r"\bupi://[^\s,|;<>'\"]+", re.IGNORECASE)
_UPI_HANDLE_RE = re.compile(r"\b([a-zA-Z0-9][a-zA-Z0-9._-]{1,64}@[a-zA-Z]{2,32})\b")

_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_AADHAAR_RE = re.compile(r"(?<!\d)(\d{4}[\s-]?\d{4}[\s-]?\d{4})(?!\d)")

_OTP_CONTEXT_RE = re.compile(
    r"(\b(?:otp|one[\s-]?time[\s-]?password|verification\s+code|security\s+code|login\s+code|"
    r"auth\s+code|passcode|pin|cvv|password)\b[^\d\n]{0,20})(\d{4,8})(?!\d)",
    re.IGNORECASE,
)
_RETRIEVER_OTP_RE = re.compile(r"(<#>[^\n]{0,120}?\b)(\d{4,8})(\b)")
_LEADING_OTP_RE = re.compile(
    r"(?<!\d)(\d{4,8})(\s+is\s+(?:(?:the|your|a|an)\s+)?(?:(?:one[\s-]?time|login|security|verification|auth)\s+)?"
    r"(?:otp|one[\s-]?time[\s-]?password|verification\s+code|security\s+code|login\s+code|auth\s+code|code|pin|passcode|password)\b)",
    re.IGNORECASE,
)
_ACTION_OTP_RE = re.compile(
    r"(\b(?:use|enter|type|input|provide)\s+)(\d{4,8})"
    r"(\s+to\s+(?:verify|confirm|log\s*in|login|sign\s*in|authenticate|complete|reset)\b)",
    re.IGNORECASE,
)

_SENSITIVE_QUERY_KEYS: dict[str, tuple[str, str]] = {
    "phone": ("phone", "[PHONE]"),
    "mobile": ("phone", "[PHONE]"),
    "tel": ("phone", "[PHONE]"),
    "email": ("email", "[EMAIL]"),
    "mail": ("email", "[EMAIL]"),
    "otp": ("otp", "[OTP]"),
    "code": ("otp", "[OTP]"),
    "pin": ("otp", "[OTP]"),
    "account": ("account", "[ACCOUNT]"),
    "acct": ("account", "[ACCOUNT]"),
    "card": ("account", "[ACCOUNT]"),
    "upi": ("upi_id", "[UPI_ID]"),
    "vpa": ("upi_id", "[UPI_ID]"),
    "pan": ("id", "[ID_REDACTED]"),
    "aadhaar": ("id", "[ID_REDACTED]"),
    "token": ("otp", "[REDACTED]"),
}

_TOLLFREE_RE = re.compile(r"^1800\d{4,7}$")
_IN_PHONE_RE = re.compile(
    r"(?<!\d)((?:(?:\+|00)?91[\s.-]?|0)?[6-9]\d{4}[\s.-]?\d{5})(?!\d)"
)
_ACCOUNT_LABEL_RE = re.compile(
    r"(\b(?:a/c|ac|acct|account|card)(?:\s*(?:no\.?|number|#|:))?\s*)(\d{6,18})(?!\d)",
    re.IGNORECASE,
)
_LONG_DIGIT_RE = re.compile(r"(?<!\d)(\d[\d\s-]{7,20}\d)(?!\d)")


def _get_pii_hash_key() -> bytes:
    """Return the HMAC key from PII_HASH_SECRET, or a domain-separated subkey derived from JWT secret."""
    explicit = os.getenv("PII_HASH_SECRET", "").strip()
    if explicit:
        return explicit.encode("utf-8")
    jwt_secret = get_jwt_secret()
    return hmac.new(
        jwt_secret.encode("utf-8"),
        b"zerorisk-pii-hmac-v1",
        hashlib.sha256,
    ).digest()


def hash_identifier(value: str) -> str:
    """Return a keyed HMAC-SHA256 16-hex prefix for privacy-preserving wave clustering."""
    normalized = (value or "").strip().lower()
    key = _get_pii_hash_key()
    return hmac.new(key, normalized.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def defang_text(text: str) -> str:
    """Defang URLs and bare domain dots so public feed content is never clickable."""
    safe = re.sub(r"https://", "hxxps://", text or "", flags=re.IGNORECASE)
    safe = re.sub(r"http://", "hxxp://", safe, flags=re.IGNORECASE)
    return _DEFANG_DOMAIN_RE.sub(r"\1[.]\2", safe)


def extract_pii_hashes(text: str) -> list[tuple[str, str]]:
    """Extract hashed UPI handle and Indian mobile signatures before raw PII is masked."""
    if not text:
        return []

    raw_no_http = _HTTP_URL_RE.sub(" ", text)
    results: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(feat_name: str, prefixed_hash: str) -> None:
        item = (feat_name, prefixed_hash)
        if item not in seen:
            seen.add(item)
            results.append(item)

    for uri_match in _UPI_URI_RE.finditer(raw_no_http):
        try:
            params = dict(parse_qsl(urlsplit(uri_match.group(0)).query, keep_blank_values=False))
            pa = params.get("pa")
            if pa and "@" in pa:
                _add("pii_upi_hash", f"upi:{hash_identifier(pa)}")
        except ValueError:
            continue

    without_emails = _EMAIL_RE.sub(" ", raw_no_http)
    for match in _UPI_HANDLE_RE.finditer(without_emails):
        _add("pii_upi_hash", f"upi:{hash_identifier(match.group(1))}")

    for match in _IN_PHONE_RE.finditer(raw_no_http):
        digits = re.sub(r"\D", "", match.group(1))
        if digits.startswith("0091") and len(digits) == 14:
            digits = digits[4:]
        elif digits.startswith("91") and len(digits) == 12:
            digits = digits[2:]
        elif digits.startswith("0") and len(digits) == 11:
            digits = digits[1:]
        if len(digits) == 10 and not _TOLLFREE_RE.match(digits) and digits[0] in "6789":
            _add("pii_contact_hash", f"phone:{hash_identifier('+91-' + digits)}")

    return results


def _mask_url_value_patterns(value: str, record: Callable[[str], None]) -> str:
    """Apply value-based PII regexes to a URL query parameter value or fragment string."""
    val = value

    def _sub_email(_: re.Match[str]) -> str:
        record("email")
        return "[EMAIL]"

    def _sub_upi(_: re.Match[str]) -> str:
        record("upi_id")
        return "[UPI_ID]"

    def _sub_id(_: re.Match[str]) -> str:
        record("id")
        return "[ID_REDACTED]"

    def _sub_phone(match: re.Match[str]) -> str:
        raw = match.group(1)
        digits = re.sub(r"\D", "", raw)
        if _TOLLFREE_RE.match(digits):
            return raw
        if digits.startswith("0091") and len(digits) == 14:
            core = digits[4:]
        elif digits.startswith("91") and len(digits) == 12:
            core = digits[2:]
        elif digits.startswith("0") and len(digits) == 11:
            core = digits[1:]
        else:
            core = digits
        if len(core) == 10 and core[0] in "6789":
            record("phone")
            return "[PHONE]"
        return raw

    def _sub_acct(match: re.Match[str]) -> str:
        raw = match.group(1)
        digits = re.sub(r"\D", "", raw)
        if _TOLLFREE_RE.match(digits):
            return raw
        if 9 <= len(digits) <= 18:
            record("account")
            return "[ACCOUNT]"
        return raw

    val = _EMAIL_RE.sub(_sub_email, val)
    val = _UPI_HANDLE_RE.sub(_sub_upi, val)
    val = _PAN_RE.sub(_sub_id, val)
    val = _AADHAAR_RE.sub(_sub_id, val)
    val = _IN_PHONE_RE.sub(_sub_phone, val)
    val = _LONG_DIGIT_RE.sub(_sub_acct, val)
    return val


def _sanitize_kv_segment(segment: str, record: Callable[[str], None]) -> str:
    """Mask PII-sensitive query/fragment key=value pairs without corrupting safe values."""
    pairs = parse_qsl(segment, keep_blank_values=True)
    if not pairs:
        return _mask_url_value_patterns(segment, record)
    sanitized_parts: list[str] = []
    for key, val in pairs:
        key_rule = _SENSITIVE_QUERY_KEYS.get(key.strip().lower())
        if key_rule is not None and val:
            label, placeholder = key_rule
            record(label)
            sanitized_parts.append(f"{quote(key, safe='._~-')}={placeholder}")
            continue
        masked_val = _mask_url_value_patterns(val, record)
        if masked_val != val:
            sanitized_parts.append(f"{quote(key, safe='._~-')}={masked_val}")
        else:
            sanitized_parts.append(f"{quote(key, safe='._~-')}={quote(val, safe=':/@._~-,;+')}")
    return "&".join(sanitized_parts)


def _sanitize_url_pii(raw_url: str, record: Callable[[str], None]) -> str:
    """Keep scheme://netloc/path intact while masking PII inside query strings and fragments."""
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return raw_url

    if not parsed.query and not parsed.fragment:
        return raw_url

    new_query = _sanitize_kv_segment(parsed.query, record) if parsed.query else ""
    if parsed.fragment:
        new_fragment = (
            _sanitize_kv_segment(parsed.fragment, record)
            if "=" in parsed.fragment
            else _mask_url_value_patterns(parsed.fragment, record)
        )
    else:
        new_fragment = ""

    if new_query == parsed.query and new_fragment == parsed.fragment:
        return raw_url
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, new_fragment))


def mask_pii(text: str) -> tuple[str, list[str]]:
    """Mask OTPs, phones, accounts, emails, UPI handles, PANs, Aadhaar, and URL query/fragment PII."""
    if not text:
        return "", []

    redacted: list[str] = []

    def _record(label: str) -> None:
        if label not in redacted:
            redacted.append(label)

    # 1. Protect http(s) scheme://netloc/path while sanitizing PII in query strings & fragments.
    protected_urls: list[str] = []

    def _protect_url(match: re.Match[str]) -> str:
        idx = len(protected_urls)
        protected_urls.append(_sanitize_url_pii(match.group(0), _record))
        return f"__ZR_URL_{idx}__"

    working = _HTTP_URL_RE.sub(_protect_url, text)

    # 2. Mask exposed personal email addresses before UPI handles so @gmail.com -> [EMAIL].
    def _mask_email(_: re.Match[str]) -> str:
        _record("email")
        return "[EMAIL]"

    working = _EMAIL_RE.sub(_mask_email, working)

    # 3. Mask UPI payment URI payee handles (upi://pay?pa=...) and bare UPI handles.
    def _mask_upi_uri(match: re.Match[str]) -> str:
        uri = match.group(0)
        masked_uri = re.sub(
            r"(pa=)([^&\s]+)",
            lambda m: f"{m.group(1)}[UPI_ID]",
            uri,
            flags=re.IGNORECASE,
        )
        if masked_uri != uri:
            _record("upi_id")
        return masked_uri

    working = _UPI_URI_RE.sub(_mask_upi_uri, working)

    def _mask_upi(_: re.Match[str]) -> str:
        _record("upi_id")
        return "[UPI_ID]"

    working = _UPI_HANDLE_RE.sub(_mask_upi, working)

    # 4. Mask PAN and 12-digit government ID / Aadhaar numbers before account/phone rules.
    def _mask_id(_: re.Match[str]) -> str:
        _record("id")
        return "[ID_REDACTED]"

    working = _PAN_RE.sub(_mask_id, working)
    working = _AADHAAR_RE.sub(_mask_id, working)

    # 5. Mask OTP / verification codes near OTP/PIN/code keywords or <#> SMS Retriever tags.
    def _mask_otp_ctx(match: re.Match[str]) -> str:
        _record("otp")
        return f"{match.group(1)}[OTP]"

    def _mask_otp_lead(match: re.Match[str]) -> str:
        _record("otp")
        return f"[OTP]{match.group(2)}"

    def _mask_otp_action(match: re.Match[str]) -> str:
        _record("otp")
        return f"{match.group(1)}[OTP]{match.group(3)}"

    working = _RETRIEVER_OTP_RE.sub(_mask_otp_ctx, working)
    working = _OTP_CONTEXT_RE.sub(_mask_otp_ctx, working)
    working = _LEADING_OTP_RE.sub(_mask_otp_lead, working)
    working = _ACTION_OTP_RE.sub(_mask_otp_action, working)

    # 6. Mask labeled bank account / card numbers while leaving XXXXXX1234 patterns untouched.
    def _mask_labeled_acct(match: re.Match[str]) -> str:
        _record("account")
        return f"{match.group(1)}[ACCOUNT]"

    working = _ACCOUNT_LABEL_RE.sub(_mask_labeled_acct, working)

    # 7. Mask 10-digit Indian mobile numbers (skipping 1800 toll-free dispute helplines).
    def _mask_phone(match: re.Match[str]) -> str:
        raw = match.group(1)
        digits = re.sub(r"\D", "", raw)
        if _TOLLFREE_RE.match(digits):
            return raw
        if digits.startswith("0091") and len(digits) == 14:
            core = digits[4:]
        elif digits.startswith("91") and len(digits) == 12:
            core = digits[2:]
        elif digits.startswith("0") and len(digits) == 11:
            core = digits[1:]
        else:
            core = digits
        if len(core) == 10 and core[0] in "6789":
            _record("phone")
            return "[PHONE]"
        return raw

    working = _IN_PHONE_RE.sub(_mask_phone, working)

    # 8. Mask remaining standalone 9–18 digit bank account or card numbers (skipping 1800 toll-free).
    def _mask_long_acct(match: re.Match[str]) -> str:
        raw = match.group(1)
        digits = re.sub(r"\D", "", raw)
        if _TOLLFREE_RE.match(digits):
            return raw
        if 9 <= len(digits) <= 18:
            _record("account")
            return "[ACCOUNT]"
        return raw

    working = _LONG_DIGIT_RE.sub(_mask_long_acct, working)

    # 9. Restore protected http(s) URLs intact.
    for idx, original_url in enumerate(protected_urls):
        working = working.replace(f"__ZR_URL_{idx}__", original_url)

    return working, redacted
