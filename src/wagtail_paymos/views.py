"""Django/Wagtail checkout and fail-closed webhook views for Paymos."""

from __future__ import annotations

import logging
import re
import secrets
from collections.abc import Callable
from typing import Any

from django.core.exceptions import RequestDataTooBig
from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseRedirect,
    JsonResponse,
    UnreadablePostError,
)
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt

from .client import (
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    PaymosInvalidPaymentUrlError,
    is_valid_decimal_amount,
    is_valid_payment_url,
    redact_secrets,
)
from .conf import ResolvedPaymosConfig, resolve_paymos_config
from .constants import (
    is_crypto_currency,
    is_deposit_network,
    is_supported_currency,
)
from .signals import paymos_webhook_verified
from .signing import (
    PAYMOS_WEBHOOK_SIGNATURE_HEADER,
    CheckoutSigner,
    WebhookEnvironmentMismatchError,
    WebhookPayloadError,
    WebhookVerificationError,
    WebhookVerifier,
    verify_webhook_environment_parity,
)

logger = logging.getLogger(__name__)

_MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS = 18
_SAFE_ORDER_PREFIX_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HTTP_REASON_PHRASES: dict[int, str] = {
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
}
_WEBHOOK_PAYLOAD_ERRORS: dict[str, tuple[str, str]] = {
    "invalid_body": ("invalid_body", "Webhook request body could not be read."),
    "invalid_utf8": ("invalid_utf8", "Webhook request body must be valid UTF-8."),
    "invalid_json": ("invalid_json", "Webhook request body must be valid JSON."),
    "invalid_payload": ("invalid_payload", "Webhook payload must be a JSON object."),
}
_DEFAULT_WEBHOOK_PAYLOAD_ERROR: tuple[str, str] = ("invalid_payload", "Invalid webhook payload.")


def _read_bounded_request_body(
    request: HttpRequest,
    max_bytes: int,
) -> tuple[bytes | None, str | None, int | None]:
    """Read request body up to ``max_bytes`` without buffering unbounded chunked streams."""
    if hasattr(request, "_body"):
        try:
            raw_body = request.body
        except RequestDataTooBig:
            return None, "payload_too_large", 413
        except UnreadablePostError:
            return None, "invalid_body", 400
        if not isinstance(raw_body, (bytes, bytearray, memoryview)):
            return None, "invalid_body", 400
        raw_bytes = bytes(raw_body)
        if len(raw_bytes) > max_bytes:
            return None, "payload_too_large", 413
        return raw_bytes, None, None

    if hasattr(request, "read"):
        chunks: list[bytes] = []
        total = 0
        chunk_size = min(65_536, max_bytes + 1)
        try:
            while total <= max_bytes:
                remaining = max_bytes + 1 - total
                chunk = request.read(min(chunk_size, remaining))
                if not chunk:
                    break
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    return None, "invalid_body", 400
                chunk_bytes = bytes(chunk)
                chunks.append(chunk_bytes)
                total += len(chunk_bytes)
                if total > max_bytes:
                    return None, "payload_too_large", 413
        except RequestDataTooBig:
            return None, "payload_too_large", 413
        except UnreadablePostError:
            return None, "invalid_body", 400

        raw_bytes = b"".join(chunks)
        try:
            request._body = raw_bytes  # type: ignore[attr-defined]
        except AttributeError:
            pass
        return raw_bytes, None, None

    try:
        raw_body = request.body
    except RequestDataTooBig:
        return None, "payload_too_large", 413
    except UnreadablePostError:
        return None, "invalid_body", 400
    if not isinstance(raw_body, (bytes, bytearray, memoryview)):
        return None, "invalid_body", 400
    raw_bytes = bytes(raw_body)
    if len(raw_bytes) > max_bytes:
        return None, "payload_too_large", 413
    return raw_bytes, None, None


def _error_response(
    code: str,
    detail: str,
    status: int,
    *,
    title: str | None = None,
) -> JsonResponse:
    resolved_title = title if title else _HTTP_REASON_PHRASES.get(status, "Error")
    response = JsonResponse(
        {
            "type": f"https://paymos.io/docs/errors/codes#{code}",
            "title": resolved_title,
            "status": status,
            "detail": detail,
            "code": code,
        },
        status=status,
        content_type="application/problem+json; charset=utf-8",
    )
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-store"
    return response


def _get_header(request: HttpRequest, name: str) -> str | None:
    headers = getattr(request, "headers", None)
    if headers is not None:
        direct = headers.get(name)
        if direct is not None:
            return str(direct)
        target = name.lower()
        for key, value in headers.items():
            if str(key).lower() == target and value is not None:
                return str(value)
    meta = getattr(request, "META", None)
    if isinstance(meta, dict):
        meta_key = "HTTP_" + name.upper().replace("-", "_")
        if meta_key in meta and meta[meta_key] is not None:
            return str(meta[meta_key])
        if name.lower() == "content-length" and "CONTENT_LENGTH" in meta and meta["CONTENT_LENGTH"] is not None:
            return str(meta["CONTENT_LENGTH"])
    return None


class PaymosCheckoutView(View):
    """Verify HMAC-signed payment block form inputs, create a Paymos invoice, and redirect 303.

    Enforces:
    - ``POST`` only (``405`` with ``Allow: POST`` on other methods)
    - Django CSRF protection (standard ``CsrfViewMiddleware``, never ``@csrf_exempt``)
    - ``CheckoutSigner.verify`` BEFORE any outbound Paymos API call (``403`` on tamper or missing secret)
    - Strict positive decimal amount, currency allowlist, and deposit network validation (``400``)
    - Strict ``https://`` ``payment_url`` validation before issuing ``303 See Other`` (``502`` if invalid)
    """

    http_method_names = ["post"]

    def http_method_not_allowed(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        response = _error_response("method_not_allowed", "Only POST requests are accepted.", status=405)
        response["Allow"] = "POST"
        return response

    def get_config(self, request: HttpRequest) -> ResolvedPaymosConfig:
        return resolve_paymos_config(request=request)

    def get_client(self, request: HttpRequest, config: ResolvedPaymosConfig) -> PaymosClient:
        return PaymosClient(
            api_key=config.api_key,
            api_secret=config.api_secret,
            project_id=config.project_id,
            base_url=config.base_url,
            timeout_seconds=float(config.timeout_seconds),
        )

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        config = self.get_config(request)

        raw_amount = request.POST.get("amount", "")
        raw_currency = request.POST.get("currency", "")
        raw_network = request.POST.get("network", "")
        raw_description = request.POST.get("description", "")
        raw_prefix = request.POST.get("order_id_prefix", "")
        raw_signature = request.POST.get("paymos_sig", "")

        signed_fields = {
            "amount": raw_amount,
            "currency": raw_currency,
            "network": raw_network,
            "description": raw_description,
            "order_id_prefix": raw_prefix,
            "site_id": "" if config.site_id is None else str(config.site_id),
            "project_id": config.project_id,
        }

        if not config.api_secret or not CheckoutSigner.verify(signed_fields, raw_signature, config.api_secret):
            logger.warning("Paymos checkout rejected: missing or invalid HMAC checkout signature.")
            return _error_response(
                "invalid_signature",
                "Invalid checkout signature.",
                status=403,
            )

        amount = raw_amount.strip()
        if not is_valid_decimal_amount(amount):
            return _error_response("invalid_amount", "Invalid payment amount.", status=400)

        currency = raw_currency.strip().upper()
        if not is_supported_currency(currency):
            return _error_response("unsupported_currency", "Unsupported currency.", status=400)

        network: str | None = None
        if is_crypto_currency(currency) and raw_network.strip():
            clean_network = raw_network.strip().upper()
            if not is_deposit_network(clean_network):
                return _error_response("unsupported_network", "Unsupported deposit network.", status=400)
            network = clean_network

        if not config.api_key or not config.project_id:
            logger.error("Paymos checkout misconfigured: api_key or project_id is missing.")
            return _error_response(
                "not_configured",
                "Paymos checkout is not properly configured.",
                status=503,
            )

        clean_prefix = _SAFE_ORDER_PREFIX_RE.sub("-", raw_prefix.strip()).strip("-")[:64] or "wagtail"
        external_order_id = f"{clean_prefix}-{secrets.token_hex(8)}"[:128]

        description = CheckoutSigner.sanitize_single_line(raw_description)[:200]
        products = (
            [{"title": description, "quantity": 1, "unit_amount": amount}] if description else None
        )

        try:
            with self.get_client(request, config) as client:
                invoice = client.create_invoice(
                    amount=amount,
                    currency=currency,
                    external_order_id=external_order_id,
                    network=network,
                    products=products,
                )
        except PaymosInvalidPaymentUrlError:
            logger.error("Paymos checkout rejected upstream payment_url: non-HTTPS or invalid URL.")
            return _error_response(
                "invalid_payment_url",
                "Upstream payment URL is invalid.",
                status=502,
            )
        except PaymosConfigurationError as exc:
            logger.error(
                "Paymos checkout configuration error: %s",
                redact_secrets(str(exc), (config.api_secret,)),
            )
            return _error_response(
                "checkout_configuration_error",
                "Could not start Paymos checkout.",
                status=400,
            )
        except (PaymosApiError, PaymosError) as exc:
            logger.error(
                "Paymos checkout upstream error: %s",
                redact_secrets(str(exc), (config.api_secret,)),
            )
            return _error_response(
                "upstream_error",
                "Could not create Paymos invoice.",
                status=502,
            )

        payment_url = invoice.get("payment_url") if isinstance(invoice, dict) else None
        if not isinstance(payment_url, str) or not is_valid_payment_url(payment_url):
            logger.error("Paymos checkout rejected missing or non-HTTPS payment_url.")
            return _error_response(
                "invalid_payment_url",
                "Upstream payment URL is invalid.",
                status=502,
            )

        return HttpResponseRedirect(payment_url, status=303)


@method_decorator(csrf_exempt, name="dispatch")
class PaymosWebhookView(View):
    """Fail-closed CSRF-exempt webhook endpoint for Paymos events.

    Enforces:
    - ``POST`` only (``405`` with ``Allow: POST`` on other methods)
    - Maximum request body size cap (``max_body_bytes``, default 1 MiB -> ``413``)
    - ``WebhookVerifier.construct_event`` over exact raw body bytes (``401`` on invalid,
      stale, malformed, or missing-secret verification; ``400`` on invalid UTF-8 / non-object JSON)
    - Dispatches :data:`wagtail_paymos.signals.paymos_webhook_verified` with
      ``event_id``, ``event_type``, ``payload``, ``request``, and ``raw_body``
    - Returns HTTP ``200 {"received": true}``
    """

    http_method_names = ["post"]

    webhook_secret: str | None = None
    api_key: str | None = None
    tolerance_seconds: int | None = None
    max_body_bytes: int | None = None
    now_seconds: int | Callable[[], int] | None = None

    def http_method_not_allowed(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        response = _error_response("method_not_allowed", "Only POST requests are accepted.", status=405)
        response["Allow"] = "POST"
        return response

    def get_config(self, request: HttpRequest) -> ResolvedPaymosConfig:
        return resolve_paymos_config(request=request)

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        config = self.get_config(request)

        secret = config.webhook_secret if self.webhook_secret is None else self.webhook_secret
        tolerance = (
            config.webhook_tolerance_seconds
            if self.tolerance_seconds is None
            else self.tolerance_seconds
        )
        max_bytes = (
            config.max_webhook_body_bytes
            if self.max_body_bytes is None
            else self.max_body_bytes
        )

        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            logger.error("Paymos webhook misconfigured: max_body_bytes must be a positive integer.")
            return _error_response(
                "invalid_signature",
                "Invalid webhook signature.",
                status=401,
            )

        # Reject oversized Content-Length before reading body (guarded against digit-limit DoS).
        content_length_raw = _get_header(request, "Content-Length")
        if content_length_raw is not None:
            stripped_len = content_length_raw.strip()
            if stripped_len.isascii() and stripped_len.isdigit():
                significant = stripped_len.lstrip("0") or "0"
                if len(significant) > _MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS:
                    return _error_response(
                        "payload_too_large",
                        "Webhook request body exceeds maximum allowed size.",
                        status=413,
                    )
                if int(significant) > max_bytes:
                    return _error_response(
                        "payload_too_large",
                        "Webhook request body exceeds maximum allowed size.",
                        status=413,
                    )

        raw_bytes, _read_err_code, read_err_status = _read_bounded_request_body(request, max_bytes)
        if raw_bytes is None:
            if read_err_status == 413:
                return _error_response(
                    "payload_too_large",
                    "Webhook request body exceeds maximum allowed size.",
                    status=413,
                )
            return _error_response(
                "invalid_body",
                "Webhook request body could not be read.",
                status=400,
            )

        resolved_now: int | None
        if callable(self.now_seconds):
            resolved_now = self.now_seconds()
        else:
            resolved_now = self.now_seconds

        signature_header = _get_header(request, PAYMOS_WEBHOOK_SIGNATURE_HEADER)
        try:
            payload = WebhookVerifier.construct_event(
                raw_bytes,
                signature_header,
                secret,
                tolerance_seconds=tolerance,
                now_seconds=resolved_now,
            )
        except WebhookVerificationError as exc:
            logger.warning("Paymos webhook verification failed: %s", exc.reason)
            return _error_response(
                "invalid_signature",
                "Invalid webhook signature.",
                status=401,
            )
        except WebhookPayloadError as exc:
            public_code, public_detail = (
                _WEBHOOK_PAYLOAD_ERRORS.get(exc.reason, _DEFAULT_WEBHOOK_PAYLOAD_ERROR)
                if isinstance(exc.reason, str)
                else _DEFAULT_WEBHOOK_PAYLOAD_ERROR
            )
            logger.warning("Paymos webhook payload rejected: %s", public_code)
            return _error_response(public_code, public_detail, status=400)

        effective_api_key = config.api_key if self.api_key is None else self.api_key
        try:
            verify_webhook_environment_parity(
                payload,
                api_key=effective_api_key,
                webhook_secret=secret,
            )
        except WebhookEnvironmentMismatchError:
            logger.warning("Paymos webhook rejected: environment mismatch.")
            return _error_response(
                "environment_mismatch",
                "Webhook event environment does not match configured Paymos credentials.",
                status=403,
            )

        raw_event_id = payload.get("event_id")
        raw_event_type = payload.get("event_type")
        event_id = raw_event_id if isinstance(raw_event_id, str) else None
        event_type = raw_event_type if isinstance(raw_event_type, str) else None

        try:
            paymos_webhook_verified.send(
                sender=self.__class__,
                event_id=event_id,
                event_type=event_type,
                payload=payload,
                request=request,
                raw_body=raw_bytes,
            )
        except Exception as exc:
            logger.error(
                "Paymos webhook receiver raised %s for event_type=%s",
                type(exc).__name__,
                event_type or "unknown",
            )
            return _error_response(
                "webhook_handler_error",
                "Webhook processing failed.",
                status=500,
            )

        response = JsonResponse({"received": True}, status=200)
        response["X-Content-Type-Options"] = "nosniff"
        return response
