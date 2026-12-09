"""Wagtail StreamField payment block for Paymos hosted checkout."""

from __future__ import annotations

import logging
from typing import Any

from django.core.exceptions import ValidationError
from django.middleware.csrf import get_token
from django.urls import NoReverseMatch, reverse
from wagtail import blocks
from wagtail.blocks.struct_block import StructBlockValidationError

from .client import is_valid_decimal_amount
from .conf import resolve_paymos_config
from .constants import (
    CURRENCY_CHOICES,
    DEPOSIT_NETWORK_CHOICES,
    is_crypto_currency,
    is_deposit_network,
    is_supported_currency,
)
from .signing import CheckoutSigner

logger = logging.getLogger(__name__)


class PaymosPaymentBlock(blocks.StructBlock):
    """Wagtail StreamField block rendering a CSRF-protected, HMAC-signed Paymos payment button."""

    amount = blocks.CharBlock(
        max_length=40,
        help_text=(
            "Positive decimal amount (1-20 integer digits, 0-18 fractional digits), "
            "for example 49.99."
        ),
    )
    currency = blocks.ChoiceBlock(
        choices=CURRENCY_CHOICES,
        default="USD",
        help_text=(
            "Invoice currency (45 supported fiat currencies, 4 stablecoins, "
            "or gold-backed XAUT)."
        ),
    )
    network = blocks.ChoiceBlock(
        choices=(("", "Let payer choose at checkout"),) + DEPOSIT_NETWORK_CHOICES,
        required=False,
        default="",
        help_text=(
            "Optional deposit network (used only for crypto currencies; "
            "automatically omitted for fiat-priced invoices)."
        ),
    )
    description = blocks.CharBlock(
        max_length=200,
        required=False,
        default="",
        help_text="Optional product or item title shown on the Paymos hosted invoice.",
    )
    order_id_prefix = blocks.CharBlock(
        max_length=64,
        required=False,
        default="wagtail",
        help_text="Prefix used when generating external_order_id values.",
    )
    button_label = blocks.CharBlock(
        max_length=100,
        default="Pay with Paymos",
        help_text="Text displayed on the checkout button.",
    )

    class Meta:
        template = "wagtail_paymos/blocks/paymos_payment_block.html"
        icon = "tag"
        label = "Paymos Payment Button"

    def clean(self, value: Any) -> Any:
        cleaned = super().clean(value)
        block_errors: dict[str, ValidationError] = {}

        raw_amount = CheckoutSigner.sanitize_single_line(cleaned.get("amount", ""))
        if not is_valid_decimal_amount(raw_amount):
            block_errors["amount"] = ValidationError(
                "Enter a positive decimal amount (1-20 integer digits, 0-18 fractional digits)."
            )
        else:
            cleaned["amount"] = raw_amount

        currency = CheckoutSigner.sanitize_single_line(cleaned.get("currency", "")).upper()
        if not is_supported_currency(currency):
            block_errors["currency"] = ValidationError("Select a supported Paymos currency.")
        else:
            cleaned["currency"] = currency

        raw_network = CheckoutSigner.sanitize_single_line(cleaned.get("network", "")).upper()
        if is_crypto_currency(currency):
            if raw_network and not is_deposit_network(raw_network):
                block_errors["network"] = ValidationError("Select a supported Paymos deposit network.")
            else:
                cleaned["network"] = raw_network
        else:
            # Fiat invoices must not pin a blockchain network.
            cleaned["network"] = ""

        cleaned["description"] = CheckoutSigner.sanitize_single_line(cleaned.get("description", ""))[:200]
        cleaned["order_id_prefix"] = (
            CheckoutSigner.sanitize_single_line(cleaned.get("order_id_prefix", ""))[:64] or "wagtail"
        )
        cleaned["button_label"] = (
            CheckoutSigner.sanitize_single_line(cleaned.get("button_label", ""))[:100]
            or "Pay with Paymos"
        )

        if block_errors:
            raise StructBlockValidationError(block_errors=block_errors)
        return cleaned

    @staticmethod
    def _normalize_parent_context(parent_context: Any) -> Any:
        if parent_context is not None and hasattr(parent_context, "flatten"):
            flat = parent_context.flatten()
            if "request" not in flat and getattr(parent_context, "request", None) is not None:
                flat["request"] = parent_context.request
            return flat
        return parent_context

    def render(self, value: Any, context: Any = None) -> Any:
        return super().render(value, context=self._normalize_parent_context(context))

    def get_context(self, value: Any, parent_context: Any = None) -> dict[str, Any]:
        normalized_parent = self._normalize_parent_context(parent_context)
        context = super().get_context(value, parent_context=normalized_parent)
        request = normalized_parent.get("request") if hasattr(normalized_parent, "get") else None
        if request is None:
            request = context.get("request")

        existing_csrf = context.get("csrf_token")
        if request is not None and (not existing_csrf or str(existing_csrf) == "NOTPROVIDED"):
            context["csrf_token"] = get_token(request)

        resolved_csrf = context.get("csrf_token")
        has_valid_csrf = bool(resolved_csrf) and str(resolved_csrf).strip() not in ("", "NOTPROVIDED")

        config = resolve_paymos_config(request=request)

        try:
            amount = CheckoutSigner.sanitize_single_line(value.get("amount", ""))
            raw_currency = CheckoutSigner.sanitize_single_line(value.get("currency", ""))
            currency = (raw_currency or config.default_currency).upper()
            raw_network = CheckoutSigner.sanitize_single_line(value.get("network", "")).upper()
            network = raw_network if (is_crypto_currency(currency) and raw_network) else ""
            description = CheckoutSigner.sanitize_single_line(value.get("description", ""))[:200]
            order_id_prefix = (
                CheckoutSigner.sanitize_single_line(value.get("order_id_prefix", ""))[:64] or "wagtail"
            )
            button_label = (
                CheckoutSigner.sanitize_single_line(value.get("button_label", ""))[:100]
                or "Pay with Paymos"
            )
        except ValueError:
            amount = ""
            currency = config.default_currency
            network = ""
            description = ""
            order_id_prefix = "wagtail"
            button_label = "Pay with Paymos"

        try:
            checkout_url = reverse("wagtail_paymos:checkout")
        except NoReverseMatch:
            checkout_url = "/paymos/checkout/"

        fields_valid = (
            is_valid_decimal_amount(amount)
            and is_supported_currency(currency)
            and (network == "" or is_deposit_network(network))
        )

        site_id_str = "" if config.site_id is None else str(config.site_id)

        paymos_sig = ""
        paymos_ready = False
        if not has_valid_csrf:
            logger.warning(
                "PaymosPaymentBlock rendered without a valid CSRF token or request context; "
                "render StreamField blocks using {% include_block %} so CSRF protection is active."
            )
        elif fields_valid and config.api_secret:
            try:
                paymos_sig = CheckoutSigner.sign(
                    {
                        "amount": amount,
                        "currency": currency,
                        "network": network,
                        "description": description,
                        "order_id_prefix": order_id_prefix,
                        "site_id": site_id_str,
                        "project_id": config.project_id,
                    },
                    config.api_secret,
                )
                paymos_ready = True
            except ValueError:
                logger.warning(
                    "PaymosPaymentBlock could not sign checkout parameters; rendering disabled fallback."
                )
        elif not config.api_secret:
            logger.warning(
                "PaymosPaymentBlock rendered without api_secret configured; rendering disabled fallback."
            )

        context.update(
            {
                "checkout_url": checkout_url,
                "amount": amount,
                "currency": currency,
                "network": network,
                "description": description,
                "order_id_prefix": order_id_prefix,
                "button_label": button_label,
                "paymos_sig": paymos_sig,
                "paymos_ready": paymos_ready,
            }
        )
        return context
