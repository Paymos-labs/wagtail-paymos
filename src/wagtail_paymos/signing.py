"""Canonical Paymos HMAC-SHA256 request signing, dual-v1 webhook verification,
and domain-separated checkout form tamper protection.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote

from .constants import (
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
)

PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp"
PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"
MAX_UNIX_TIMESTAMP = 999_999_999_999

# Printable ASCII (0x21..0x7E) excluding space (0x20) and colon (0x3A).
_VALID_API_KEY_RE = re.compile(r"^[!-9;-~]+$", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_INVALID_PATH_RE = re.compile(r"[\x00-\x1f\x7f\s?#\\]")
_INVALID_QUERY_RE = re.compile(r"[\x00-\x1f\x7f\s#]")
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
# Strictly positive Unix timestamp (1..12 ASCII digits, no leading zeros).
_POSITIVE_UNIX_TS_RE = re.compile(r"^[1-9][0-9]{0,11}$", re.ASCII)
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$", re.ASCII)


class WebhookVerificationError(ValueError):
    """Raised when a Paymos webhook signature or replay window fails verification."""

    def __init__(self, message: str, *, reason: str = "invalid_signature") -> None:
        super().__init__(message)
        self.reason = reason


class WebhookPayloadError(ValueError):
    """Raised when a cryptographically verified webhook body is not a valid UTF-8 JSON object."""

    def __init__(self, message: str, *, reason: str = "invalid_payload") -> None:
        super().__init__(message)
        self.reason = reason


class WebhookEnvironmentMismatchError(ValueError):
    """Raised when webhook credentials or event ``data.is_test`` disagree on environment."""

    def __init__(
        self,
        message: str = "Webhook event environment does not match configured Paymos credentials.",
        *,
        reason: str = "environment_mismatch",
    ) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class SignedRequest:
    """Result of canonical Paymos HMAC-SHA256 request signing."""

    timestamp: str
    body_hash: str
    string_to_sign: str
    signature: str
    authorization: str
    headers: Mapping[str, str]


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook verification result."""

    valid: bool
    reason: str | None = None
    message: str = ""
    timestamp: int | None = None
    matched_index: int | None = None
    signature_count: int = 0
    skew_seconds: int | None = None


def utf16_len(value: str) -> int:
    """Return the exact UTF-16 code unit length of ``value``."""
    if not isinstance(value, str):
        raise TypeError("Expected a string for UTF-16 code unit measurement.")
    return sum(2 if ord(ch) > 0xFFFF else 1 for ch in value)


def _to_optional_request_bytes(body: bytes | bytearray | memoryview | str | None) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Request body string must be valid UTF-8.") from exc
    raise TypeError("Request body must be bytes, bytearray, memoryview, str, or None.")


def _to_required_webhook_bytes(body: bytes | bytearray | memoryview | str) -> bytes | None:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError:
            return None
    return None


def sha256_hex(body: bytes | bytearray | memoryview | str | None = None) -> str:
    """Return lowercase hex SHA-256 of exact body bytes, or ``""`` when empty.

    Paymos canonical request signing defines ``body_hash`` as the empty string
    for empty request bodies (never ``sha256("")``).
    """
    raw = _to_optional_request_bytes(body)
    if len(raw) == 0:
        return ""
    return hashlib.sha256(raw).hexdigest()


def encode_path_segment(value: str) -> str:
    """RFC 3986 percent-encode a single URI path segment."""
    if not isinstance(value, str):
        raise TypeError("Path segment must be a string.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Path segment must be valid UTF-8.") from exc
    return quote(value, safe="-._~")


def canonicalize_query(params: Mapping[str, Any] | str | None) -> str:
    """Build a canonical Paymos query string with RFC 3986 encoding.

    Sorts parameter names and repeated values lexicographically and includes a
    leading ``?`` whenever at least one parameter is present.
    """
    if params is None or params == "" or params == "?":
        return ""

    if isinstance(params, str):
        if not params.isascii() or _INVALID_QUERY_RE.search(params):
            raise ValueError(
                "Query string must be ASCII and must not contain '#', whitespace, or control characters."
            )
        raw_query = params[1:] if params.startswith("?") else params
        if not raw_query:
            return ""
        if "?" in raw_query:
            raise ValueError("Query string must not contain multiple '?' characters.")
        grouped: dict[str, list[str]] = {}
        for pair in raw_query.split("&"):
            if not pair:
                raise ValueError("Query string must not contain empty parameter segments.")
            if "=" not in pair:
                raise ValueError("Each query parameter must be formatted as key=value.")
            raw_key, raw_value = pair.split("=", 1)
            if not raw_key or not raw_value:
                raise ValueError("Query parameters must have non-empty keys and values.")
            if _BAD_PERCENT_ESCAPE_RE.search(raw_key) or _BAD_PERCENT_ESCAPE_RE.search(raw_value):
                raise ValueError("Query string contains malformed percent-encoding.")
            try:
                decoded_key = unquote(raw_key, errors="strict")
                decoded_value = unquote(raw_value, errors="strict")
            except UnicodeDecodeError as exc:
                raise ValueError("Query string contains invalid UTF-8 percent-encoding.") from exc
            if (
                not decoded_key
                or not decoded_value
                or _CONTROL_OR_C1_RE.search(decoded_key)
                or _CONTROL_OR_C1_RE.search(decoded_value)
            ):
                raise ValueError("Query parameters must not contain empty values or control characters.")
            grouped.setdefault(decoded_key, []).append(decoded_value)
        parts: list[str] = []
        for key in sorted(grouped):
            encoded_key = quote(key, safe="-._~")
            for value in sorted(grouped[key]):
                parts.append(f"{encoded_key}={quote(value, safe='-._~')}")
        return "?" + "&".join(parts) if parts else ""

    if not isinstance(params, Mapping):
        raise TypeError("Query parameters must be a mapping, string, or None.")

    parts = []
    for key in sorted(params):
        if not isinstance(key, str) or not key or _CONTROL_OR_C1_RE.search(key):
            raise ValueError("Query parameter keys must be non-empty strings without control characters.")
        try:
            key.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Query parameter keys must be valid UTF-8.") from exc
        raw = params[key]
        if raw is None:
            continue
        if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes, bytearray)):
            if len(raw) == 0:
                raise ValueError(f"Paymos query filter cannot be empty: {key}")
            str_values: list[str] = []
            for item in raw:
                if isinstance(item, bool) or not isinstance(item, (str, int)) or str(item) == "":
                    raise ValueError(f"Invalid Paymos query filter value for: {key}")
                item_str = str(item)
                if _CONTROL_OR_C1_RE.search(item_str):
                    raise ValueError(f"Query filter value contains control characters: {key}")
                try:
                    item_str.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise ValueError(f"Query filter value must be valid UTF-8: {key}") from exc
                str_values.append(item_str)
            values = sorted(str_values)
        else:
            if isinstance(raw, bool) or not isinstance(raw, (str, int)) or str(raw) == "":
                raise ValueError(f"Invalid Paymos query filter value for: {key}")
            raw_str = str(raw)
            if _CONTROL_OR_C1_RE.search(raw_str):
                raise ValueError(f"Query filter value contains control characters: {key}")
            try:
                raw_str.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError(f"Query filter value must be valid UTF-8: {key}") from exc
            values = [raw_str]

        encoded_key = quote(key, safe="-._~")
        for value in values:
            parts.append(f"{encoded_key}={quote(value, safe='-._~')}")

    return "?" + "&".join(parts) if parts else ""


def _normalize_signing_timestamp(timestamp: int | str) -> str:
    if isinstance(timestamp, bool):
        raise ValueError("Request timestamp must be a positive integer Unix timestamp.")
    if isinstance(timestamp, int):
        if timestamp < 1 or timestamp > MAX_UNIX_TIMESTAMP:
            raise ValueError(
                f"Request timestamp must be a positive Unix timestamp between 1 and {MAX_UNIX_TIMESTAMP}."
            )
        return str(timestamp)
    if isinstance(timestamp, str):
        if not _POSITIVE_UNIX_TS_RE.fullmatch(timestamp):
            raise ValueError(
                "Request timestamp must be a canonical positive integer string (1 to 12 ASCII digits, no leading zeros)."
            )
        return timestamp
    raise TypeError("Request timestamp must be an int or str.")


def validate_api_key(api_key: str) -> str:
    """Validate Paymos API key format (printable ASCII without spaces, colons, or control chars)."""
    if not isinstance(api_key, str) or not _VALID_API_KEY_RE.fullmatch(api_key):
        raise ValueError(
            "api_key must be a non-empty printable ASCII string without whitespace, colons, or control characters."
        )
    return api_key


def validate_api_secret(api_secret: str) -> str:
    """Validate Paymos API secret (non-empty UTF-8 string without control characters)."""
    if (
        not isinstance(api_secret, str)
        or not api_secret.strip()
        or _CONTROL_OR_C1_RE.search(api_secret)
    ):
        raise ValueError("api_secret must be a non-empty string without control characters.")
    try:
        api_secret.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("api_secret must be valid UTF-8.") from exc
    return api_secret


def validate_request_path(path: str) -> str:
    """Validate a Paymos API request path against traversal and percent-encoding tricks."""
    if (
        not isinstance(path, str)
        or not path.isascii()
        or not path.startswith("/")
        or path.startswith("//")
        or _INVALID_PATH_RE.search(path)
    ):
        raise ValueError(
            "Request path must be ASCII, start with a single '/', and must not contain '?', '#', '\\', "
            "whitespace, or control characters."
        )
    if _BAD_PERCENT_ESCAPE_RE.search(path):
        raise ValueError("Request path contains malformed percent-encoding.")
    for segment in path.split("/"):
        if segment in (".", ".."):
            raise ValueError("Request path must not contain dot traversal segments ('.' or '..').")
        try:
            decoded = unquote(segment, errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("Request path contains invalid UTF-8 percent-encoding.") from exc
        if (
            decoded in (".", "..")
            or "/" in decoded
            or "\\" in decoded
            or "\x00" in decoded
            or _CONTROL_OR_C1_RE.search(decoded)
        ):
            raise ValueError(
                "Request path contains disallowed percent-encoded traversal, separator, or control characters."
            )
    return path


def sign_request(
    api_key: str,
    api_secret: str,
    timestamp: int | str,
    method: str,
    path: str,
    query: str | Mapping[str, Any] | None = "",
    body: bytes | bytearray | memoryview | str | None = "",
) -> SignedRequest:
    """Compute canonical Paymos HMAC-SHA256 request signing headers.

    Canonical string-to-sign:
        ``"{ts}\\n{METHOD}\\n{path}\\n{query}\\n{body_hash}"``
    Authorization header:
        ``"HMAC-SHA256 {api_key}:{base64(hmac_sha256(api_secret, string_to_sign))}"``
    """
    clean_key = validate_api_key(api_key)
    clean_secret = validate_api_secret(api_secret)
    ts_str = _normalize_signing_timestamp(timestamp)

    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()

    clean_path = validate_request_path(path)

    if query is None or query == "" or query == "?":
        query_str = ""
    elif isinstance(query, Mapping):
        query_str = canonicalize_query(query)
    elif isinstance(query, str):
        if not query.isascii() or _INVALID_QUERY_RE.search(query):
            raise ValueError(
                "Request query must be ASCII and must not contain '#', whitespace, or control characters."
            )
        raw_q = query[1:] if query.startswith("?") else query
        if "?" in raw_q:
            raise ValueError("Request query must not contain multiple '?' characters.")
        if _BAD_PERCENT_ESCAPE_RE.search(raw_q):
            raise ValueError("Request query contains malformed percent-encoding.")
        query_str = f"?{raw_q}" if raw_q else ""
    else:
        raise TypeError("Request query must be a string, mapping, or None.")

    body_hash = sha256_hex(body)
    string_to_sign = f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"
    digest = hmac.new(
        clean_secret.encode("utf-8"),
        string_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    signature = base64.b64encode(digest).decode("ascii")
    authorization = f"HMAC-SHA256 {clean_key}:{signature}"
    headers = {
        "Authorization": authorization,
        PAYMOS_TIMESTAMP_HEADER: ts_str,
    }
    return SignedRequest(
        timestamp=ts_str,
        body_hash=body_hash,
        string_to_sign=string_to_sign,
        signature=signature,
        authorization=authorization,
        headers=headers,
    )


def parse_webhook_signature_header(header: str | None) -> ParsedWebhookHeader | None:
    """Strictly parse a Paymos ``X-Webhook-Signature`` header (``t={unix},v1={hex}``).

    Supports dual-``v1=`` secret rotation and fails closed (returning ``None``) on:
    - missing, empty, or control-character-containing headers
    - empty comma segments or segments missing ``=``
    - duplicate, zero, negative, non-ASCII, >12-digit, or leading-zero ``t=`` values
    - any ``v1=`` entry that is not exactly 64 hexadecimal characters
    - missing ``t=`` or missing ``v1=``
    """
    if not isinstance(header, str) or not header.strip() or _CONTROL_OR_C1_RE.search(header):
        return None

    timestamp: int | None = None
    timestamp_count = 0
    signatures: list[str] = []

    for raw_part in header.split(","):
        part = raw_part.strip()
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep:
            return None
        key = key.strip()
        value = value.strip()
        if not key or not value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1:
                return None
            if not _POSITIVE_UNIX_TS_RE.fullmatch(value):
                return None
            try:
                parsed_ts = int(value)
            except ValueError:
                return None
            if parsed_ts < 1 or parsed_ts > MAX_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
        elif key == "v1":
            if not _HEX_64_RE.fullmatch(value):
                return None
            signatures.append(value)

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(timestamp=timestamp, signatures=tuple(signatures))


def sign_webhook_payload(
    secret: str,
    timestamp: int,
    raw_body: bytes | bytearray | memoryview | str,
) -> str:
    """Compute lowercase hex HMAC-SHA256 webhook signature over ``{timestamp}.{raw_body}``."""
    if not isinstance(secret, str) or not secret.strip():
        raise ValueError("Webhook secret must be a non-empty string.")
    try:
        secret_bytes = secret.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Webhook secret must be valid UTF-8.") from exc
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp < 1
        or timestamp > MAX_UNIX_TIMESTAMP
    ):
        raise ValueError(
            f"Webhook timestamp must be a positive Unix timestamp between 1 and {MAX_UNIX_TIMESTAMP}."
        )
    if raw_body is None or not isinstance(raw_body, (bytes, bytearray, memoryview, str)):
        raise TypeError("raw_body must be bytes, bytearray, memoryview, or str.")
    raw_bytes = _to_required_webhook_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("raw_body string must be valid UTF-8.")

    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: bytes | bytearray | memoryview | str,
    *,
    secondary_secret: str | None = None,
) -> str:
    """Build a Paymos ``X-Webhook-Signature`` header (with optional dual-``v1=`` rotation)."""
    primary = sign_webhook_payload(secret, timestamp, raw_body)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret.strip():
        secondary = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def verify_webhook_signature_detailed(
    raw_body: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    secret: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
) -> WebhookVerificationResult:
    """Verify a Paymos ``X-Webhook-Signature`` header fail-closed over exact raw body bytes."""
    if not isinstance(secret, str) or not secret.strip():
        return WebhookVerificationResult(
            valid=False,
            reason="empty_secret",
            message="Webhook signing secret is not configured.",
        )
    try:
        secret_bytes = secret.encode("utf-8")
    except UnicodeEncodeError:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_secret",
            message="Webhook signing secret is invalid.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message=(
                f"Webhook tolerance must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
            ),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, int)
            or now_seconds < 1
            or now_seconds > MAX_UNIX_TIMESTAMP
        ):
            return WebhookVerificationResult(
                valid=False,
                reason="invalid_timestamp",
                message="Reference Unix timestamp must be a positive integer.",
            )
        current = now_seconds

    raw_bytes = _to_required_webhook_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook body must be bytes or valid UTF-8 string.",
        )

    if signature_header is None or (isinstance(signature_header, str) and not signature_header.strip()):
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message=f"Missing {PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message=f"Malformed {PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.",
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_skew",
            message="Webhook timestamp is outside the allowed replay window.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    payload = f"{parsed.timestamp}.".encode("ascii") + raw_bytes
    expected_digest = hmac.new(secret_bytes, payload, hashlib.sha256).digest()

    matched_index: int | None = None
    for idx, candidate_hex in enumerate(parsed.signatures):
        try:
            candidate_bytes = bytes.fromhex(candidate_hex)
        except ValueError:
            continue
        if len(candidate_bytes) == len(expected_digest) and hmac.compare_digest(
            candidate_bytes, expected_digest
        ):
            if matched_index is None:
                matched_index = idx

    if matched_index is not None:
        return WebhookVerificationResult(
            valid=True,
            timestamp=parsed.timestamp,
            matched_index=matched_index,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="signature_mismatch",
        message="Webhook signature does not match payload.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.signatures),
        skew_seconds=skew,
    )


def expected_is_test_from_api_key(api_key: str | None) -> bool | None:
    """Resolve expected ``is_test`` boolean from a Paymos API key prefix."""
    if not isinstance(api_key, str):
        return None
    trimmed = api_key.strip()
    if trimmed.startswith(("pk_live_", "rk_live_")):
        return False
    if trimmed.startswith(("pk_test_", "rk_test_")):
        return True
    return None


def expected_is_test_from_webhook_secret(secret: str | None) -> bool | None:
    """Resolve expected ``is_test`` boolean from an explicit ``whsec_live_``/``whsec_test_`` prefix."""
    if not isinstance(secret, str):
        return None
    trimmed = secret.strip()
    if trimmed.startswith("whsec_live_"):
        return False
    if trimmed.startswith("whsec_test_"):
        return True
    return None


def resolve_expected_webhook_is_test(
    *,
    api_key: str | None = None,
    webhook_secret: str | None = None,
) -> bool | None:
    """Resolve expected ``data.is_test`` from ``api_key`` and ``webhook_secret`` prefixes.

    Raises :class:`WebhookEnvironmentMismatchError` when both specify conflicting
    environments (e.g., ``pk_live_*`` paired with ``whsec_test_*``).
    """
    key_is_test = expected_is_test_from_api_key(api_key)
    secret_is_test = expected_is_test_from_webhook_secret(webhook_secret)
    if key_is_test is not None and secret_is_test is not None and key_is_test is not secret_is_test:
        raise WebhookEnvironmentMismatchError(
            "Configured webhook signing secret environment conflicts with API key environment."
        )
    return key_is_test if key_is_test is not None else secret_is_test


def verify_webhook_environment_parity(
    payload: Mapping[str, Any],
    *,
    api_key: str | None = None,
    webhook_secret: str | None = None,
) -> bool | None:
    """Enforce credential prefix parity and strict boolean ``data.is_test`` matching.

    Returns the resolved expected ``is_test`` boolean (or ``None`` when neither
    credential declares an explicit environment). Raises
    :class:`WebhookEnvironmentMismatchError` on conflict, missing/non-boolean
    ``data.is_test``, or inverted environment.
    """
    expected = resolve_expected_webhook_is_test(
        api_key=api_key,
        webhook_secret=webhook_secret,
    )
    if expected is None:
        return None

    data = payload.get("data") if isinstance(payload, Mapping) else None
    if not isinstance(data, Mapping) or "is_test" not in data:
        raise WebhookEnvironmentMismatchError(
            "Webhook event payload is missing strict boolean data.is_test."
        )
    raw_is_test = data["is_test"]
    if type(raw_is_test) is not bool:
        raise WebhookEnvironmentMismatchError(
            "Webhook event payload data.is_test must be a strict JSON boolean."
        )
    if raw_is_test is not expected:
        raise WebhookEnvironmentMismatchError(
            "Webhook event environment does not match configured Paymos credentials."
        )
    return expected


def verify_webhook_signature(
    raw_body: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    secret: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
) -> bool:
    """Return ``True`` iff the Paymos ``X-Webhook-Signature`` header is valid."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    ).valid


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


class WebhookVerifier:
    """Fail-closed verifier and JSON event parser for Paymos webhooks."""

    DEFAULT_TOLERANCE_SECONDS = DEFAULT_WEBHOOK_TOLERANCE_SECONDS

    @classmethod
    def verify(
        cls,
        raw_body: bytes | bytearray | memoryview | str,
        signature_header: str | None,
        secret: str | None,
        *,
        tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        now_seconds: int | None = None,
    ) -> bool:
        """Verify ``X-Webhook-Signature`` with dual-``v1`` support and replay tolerance."""
        return verify_webhook_signature(
            raw_body,
            signature_header,
            secret,
            tolerance_seconds=tolerance_seconds,
            now_seconds=now_seconds,
        )

    @classmethod
    def construct_event(
        cls,
        raw_body: bytes | bytearray | memoryview | str,
        signature_header: str | None,
        secret: str | None,
        *,
        tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        now_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Verify ``X-Webhook-Signature`` over raw bytes and parse the JSON event object.

        Raises :class:`WebhookVerificationError` on invalid/missing/stale signature
        or secret, and :class:`WebhookPayloadError` on invalid UTF-8 or non-object JSON.
        """
        result = verify_webhook_signature_detailed(
            raw_body,
            signature_header,
            secret,
            tolerance_seconds=tolerance_seconds,
            now_seconds=now_seconds,
        )
        if not result.valid:
            raise WebhookVerificationError(
                result.message or "Invalid Paymos webhook signature.",
                reason=result.reason or "invalid_signature",
            )

        raw_bytes = _to_required_webhook_bytes(raw_body)
        if raw_bytes is None:
            raise WebhookPayloadError("Webhook body must be bytes or valid UTF-8.", reason="invalid_body")

        try:
            body_text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise WebhookPayloadError("Webhook body must be valid UTF-8.", reason="invalid_utf8") from exc

        json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
        try:
            event = json.loads(json_text, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise WebhookPayloadError("Webhook body must be valid JSON.", reason="invalid_json") from exc

        if not isinstance(event, dict):
            raise WebhookPayloadError("Webhook payload must be a JSON object.", reason="invalid_payload")

        return event


class CheckoutSigner:
    """Domain-separated HMAC-SHA256 tamper protection for hidden Wagtail checkout inputs.

    Binds both hidden form inputs and server-derived site/project context
    (``site_id``, ``project_id``) to prevent cross-site checkout replay in
    multi-site Wagtail installations. Normalizes ``\\r\\n`` and ``\\r`` line breaks
    to ``\\n`` so HTML form submission newline translation never invalidates
    legitimate signatures, fails closed on empty secrets, and verifies digests
    with ``hmac.compare_digest``.
    """

    DOMAIN_PREFIX = "wagtail-paymos-checkout-v1|"
    SIGNED_FIELDS: tuple[str, ...] = (
        "amount",
        "currency",
        "network",
        "description",
        "order_id_prefix",
        "site_id",
        "project_id",
    )

    @staticmethod
    def normalize_line_breaks(value: Any) -> str:
        """Normalize CRLF/CR line breaks to LF for deterministic form signing."""
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        if not isinstance(value, str):
            return ""
        if "\x00" in value:
            raise ValueError("Checkout field value must not contain NUL bytes.")
        return value.replace("\r\n", "\n").replace("\r", "\n")

    @classmethod
    def sanitize_single_line(cls, value: Any) -> str:
        """Collapse CR/LF line breaks into single spaces for safe HTML hidden inputs."""
        normalized = cls.normalize_line_breaks(value)
        return re.sub(r"\n+", " ", normalized).strip()

    @classmethod
    def canonical_payload(cls, fields: Mapping[str, Any]) -> str:
        """Serialize signed checkout fields into a domain-separated canonical JSON string."""
        normalized: dict[str, str] = {}
        for field_name in cls.SIGNED_FIELDS:
            raw_val = fields.get(field_name, "")
            normalized[field_name] = cls.normalize_line_breaks(raw_val)
        encoded = json.dumps(
            normalized,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return cls.DOMAIN_PREFIX + encoded

    @classmethod
    def sign(cls, fields: Mapping[str, Any], secret: str) -> str:
        """Compute a lowercase hex HMAC-SHA256 signature for checkout form fields.

        Fails closed (raises ``ValueError``) if ``secret`` is empty or invalid.
        """
        if not isinstance(secret, str) or not secret.strip() or _CONTROL_OR_C1_RE.search(secret):
            raise ValueError("A non-empty Paymos API secret is required to sign checkout forms.")
        clean_secret = secret.strip()
        canonical = cls.canonical_payload(fields)
        return hmac.new(
            clean_secret.encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    @classmethod
    def verify(cls, fields: Mapping[str, Any], signature: str | None, secret: str | None) -> bool:
        """Verify a checkout form signature in constant time.

        Always fails closed (returns ``False``) on missing/empty secret, invalid
        signature format, NUL bytes, or any field mismatch.
        """
        if not isinstance(secret, str) or not secret.strip() or _CONTROL_OR_C1_RE.search(secret):
            return False
        if not isinstance(signature, str):
            return False
        clean_sig = signature.strip()
        if not _HEX_64_RE.fullmatch(clean_sig):
            return False
        try:
            expected_hex = cls.sign(fields, secret)
            expected_bytes = bytes.fromhex(expected_hex)
            candidate_bytes = bytes.fromhex(clean_sig)
        except ValueError:
            return False
        return len(expected_bytes) == len(candidate_bytes) and hmac.compare_digest(
            expected_bytes,
            candidate_bytes,
        )
