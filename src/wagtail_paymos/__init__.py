"""Official Paymos custodial crypto payment integration for Wagtail 6+ CMS."""

from __future__ import annotations

from typing import Any

from ._version import __version__
from .client import (
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    PaymosInvalidPaymentUrlError,
    is_valid_base_url,
    is_valid_decimal_amount,
    is_valid_non_negative_decimal_amount,
    is_valid_payment_url,
    normalize_base_url,
    parse_problem_details,
    redact_secrets,
)
from .constants import (
    CRYPTO_CURRENCIES,
    CURRENCY_CHOICES,
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    DEPOSIT_NETWORK_CHOICES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    INVOICE_STATUSES,
    PAYMOS_BASE_URL,
    PAYMOS_GOLD_BACKED_ASSETS,
    PAYMOS_STABLECOINS,
    SUPPORTED_CURRENCIES,
    USER_AGENT,
    WITHDRAWAL_NETWORKS,
    is_crypto_currency,
    is_deposit_network,
    is_fiat_currency,
    is_supported_currency,
    is_withdrawal_network,
)
from .signals import paymos_webhook_verified
from .signing import (
    PAYMOS_TIMESTAMP_HEADER,
    PAYMOS_WEBHOOK_SIGNATURE_HEADER,
    CheckoutSigner,
    ParsedWebhookHeader,
    SignedRequest,
    WebhookPayloadError,
    WebhookVerificationError,
    WebhookVerificationResult,
    WebhookVerifier,
    build_webhook_signature_header,
    canonicalize_query,
    encode_path_segment,
    parse_webhook_signature_header,
    sha256_hex,
    sign_request,
    sign_webhook_payload,
    utf16_len,
    validate_request_path,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

__all__ = [
    "__version__",
    "CRYPTO_CURRENCIES",
    "CURRENCY_CHOICES",
    "DEFAULT_MAX_WEBHOOK_BODY_BYTES",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_WEBHOOK_TOLERANCE_SECONDS",
    "DEPOSIT_NETWORK_CHOICES",
    "DEPOSIT_NETWORKS",
    "DEPOSIT_ONLY_NETWORKS",
    "FIAT_CURRENCIES",
    "INVOICE_STATUSES",
    "PAYMOS_BASE_URL",
    "PAYMOS_GOLD_BACKED_ASSETS",
    "PAYMOS_STABLECOINS",
    "PAYMOS_TIMESTAMP_HEADER",
    "PAYMOS_WEBHOOK_SIGNATURE_HEADER",
    "SUPPORTED_CURRENCIES",
    "USER_AGENT",
    "WITHDRAWAL_NETWORKS",
    "CheckoutSigner",
    "ParsedWebhookHeader",
    "PaymosApiError",
    "PaymosCheckoutView",
    "PaymosClient",
    "PaymosConfigurationError",
    "PaymosError",
    "PaymosInvalidPaymentUrlError",
    "PaymosPaymentBlock",
    "PaymosSettings",
    "PaymosWebhookView",
    "SignedRequest",
    "WebhookPayloadError",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "WebhookVerifier",
    "build_webhook_signature_header",
    "canonicalize_query",
    "encode_path_segment",
    "is_crypto_currency",
    "is_deposit_network",
    "is_fiat_currency",
    "is_supported_currency",
    "is_valid_base_url",
    "is_valid_decimal_amount",
    "is_valid_non_negative_decimal_amount",
    "is_valid_payment_url",
    "is_withdrawal_network",
    "normalize_base_url",
    "parse_problem_details",
    "parse_webhook_signature_header",
    "paymos_webhook_verified",
    "redact_secrets",
    "sha256_hex",
    "sign_request",
    "sign_webhook_payload",
    "utf16_len",
    "validate_request_path",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
]

_LAZY_EXPORTS = {
    "PaymosSettings": (".models", "PaymosSettings"),
    "PaymosPaymentBlock": (".blocks", "PaymosPaymentBlock"),
    "PaymosCheckoutView": (".views", "PaymosCheckoutView"),
    "PaymosWebhookView": (".views", "PaymosWebhookView"),
}


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        import importlib

        module_name, attr_name = _LAZY_EXPORTS[name]
        module = importlib.import_module(module_name, __name__)
        return getattr(module, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
