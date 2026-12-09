"""Wagtail site settings model for Paymos custodial crypto payments."""

from __future__ import annotations

from typing import Any

from django import forms
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from wagtail.admin.forms import WagtailAdminModelForm
from wagtail.admin.panels import FieldPanel, MultiFieldPanel
from wagtail.contrib.settings.models import BaseSiteSetting, register_setting

from .client import PaymosClient
from .conf import ResolvedPaymosConfig, resolve_paymos_config
from .constants import (
    CURRENCY_CHOICES,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SECONDS,
)


class PaymosSettingsForm(WagtailAdminModelForm):
    """Admin form that masks secrets and preserves existing DB secrets when left blank."""

    def clean_api_secret(self) -> str:
        value = self.cleaned_data.get("api_secret", "")
        if not value and self.instance and self.instance.pk and self.instance.api_secret:
            return self.instance.api_secret
        return value

    def clean_webhook_secret(self) -> str:
        value = self.cleaned_data.get("webhook_secret", "")
        if not value and self.instance and self.instance.pk and self.instance.webhook_secret:
            return self.instance.webhook_secret
        return value


@register_setting(icon="cog")
class PaymosSettings(BaseSiteSetting):
    """Per-site Wagtail settings for Paymos Merchant API credentials and defaults.

    All credential fields may be left blank in the database to fall back cleanly to
    Django settings / environment variables (``PAYMOS_API_KEY``, ``PAYMOS_API_SECRET``,
    ``PAYMOS_PROJECT_ID``, ``PAYMOS_WEBHOOK_SECRET``).
    """

    base_form_class = PaymosSettingsForm

    api_key = models.CharField(
        max_length=255,
        blank=True,
        default="",
        verbose_name="API Key",
        help_text=(
            "Paymos Payment API key (pk_test_... for Sandbox or pk_live_... for Production). "
            "Leave blank to use Django settings.PAYMOS_API_KEY."
        ),
    )
    api_secret = models.CharField(
        max_length=255,
        blank=True,
        default="",
        verbose_name="API Secret",
        help_text=(
            "Paymos API secret used for HMAC-SHA256 API and checkout form signing. "
            "Leave blank to keep secrets out of the database and use Django settings.PAYMOS_API_SECRET."
        ),
    )
    project_id = models.CharField(
        max_length=128,
        blank=True,
        default="",
        verbose_name="Project ID",
        help_text=(
            "Paymos Project ID (prj_...). Leave blank to use Django settings.PAYMOS_PROJECT_ID."
        ),
    )
    webhook_secret = models.CharField(
        max_length=255,
        blank=True,
        default="",
        verbose_name="Webhook Signing Secret",
        help_text=(
            "Paymos webhook signing secret (whsec_...) for X-Webhook-Signature verification. "
            "Leave blank to use Django settings.PAYMOS_WEBHOOK_SECRET."
        ),
    )
    default_currency = models.CharField(
        max_length=10,
        choices=CURRENCY_CHOICES,
        default="USD",
        verbose_name="Default Currency",
        help_text=(
            "Default invoice currency (45 supported fiat currencies, 4 stablecoins, "
            "or gold-backed XAUT)."
        ),
    )
    timeout_seconds = models.PositiveSmallIntegerField(
        default=DEFAULT_TIMEOUT_SECONDS,
        validators=[
            MinValueValidator(MIN_TIMEOUT_SECONDS),
            MaxValueValidator(MAX_TIMEOUT_SECONDS),
        ],
        verbose_name="API Timeout (seconds)",
        help_text="HTTP timeout in seconds for Paymos API requests (1-120).",
    )

    panels = [
        MultiFieldPanel(
            [
                FieldPanel("api_key"),
                FieldPanel(
                    "api_secret",
                    widget=forms.PasswordInput(
                        render_value=False,
                        attrs={"autocomplete": "new-password"},
                    ),
                ),
                FieldPanel("project_id"),
                FieldPanel(
                    "webhook_secret",
                    widget=forms.PasswordInput(
                        render_value=False,
                        attrs={"autocomplete": "new-password"},
                    ),
                ),
            ],
            heading="Paymos API Credentials",
            help_text=(
                "Sandbox and Production share https://api.paymos.io; your API key prefix "
                "(pk_test_ vs pk_live_) selects the environment. Blank fields fall back to "
                "Django settings.PAYMOS_*."
            ),
        ),
        MultiFieldPanel(
            [
                FieldPanel("default_currency"),
                FieldPanel("timeout_seconds"),
            ],
            heading="Checkout & Request Defaults",
        ),
    ]

    class Meta:
        verbose_name = "Paymos payment settings"
        verbose_name_plural = "Paymos payment settings"

    def __str__(self) -> str:
        return f"PaymosSettings(site_id={self.site_id}, default_currency={self.default_currency})"

    def __repr__(self) -> str:
        return (
            f"PaymosSettings(pk={self.pk!r}, site_id={self.site_id!r}, "
            f"api_secret='[REDACTED]', webhook_secret='[REDACTED]', "
            f"default_currency={self.default_currency!r}, timeout_seconds={self.timeout_seconds!r})"
        )

    def resolve_config(self) -> ResolvedPaymosConfig:
        """Return effective settings with Django ``settings.PAYMOS_*`` fallback applied."""
        return resolve_paymos_config(paymos_settings=self)

    def get_effective_api_key(self) -> str:
        return self.resolve_config().api_key

    def get_effective_api_secret(self) -> str:
        return self.resolve_config().api_secret

    def get_effective_project_id(self) -> str:
        return self.resolve_config().project_id

    def get_effective_webhook_secret(self) -> str:
        return self.resolve_config().webhook_secret

    def get_effective_default_currency(self) -> str:
        return self.resolve_config().default_currency

    def get_effective_timeout_seconds(self) -> int:
        return self.resolve_config().timeout_seconds

    def build_client(self, **kwargs: Any) -> PaymosClient:
        """Instantiate a :class:`PaymosClient` from these site settings (with env fallback)."""
        return PaymosClient.from_settings(paymos_settings=self, **kwargs)
