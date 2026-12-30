"""Configuration resolver combining Wagtail ``PaymosSettings`` with Django ``settings.PAYMOS_*`` fallback."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from django.conf import settings as django_settings
from django.db import DatabaseError

from .constants import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_TIMEOUT_SECONDS,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_TIMEOUT_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    PAYMOS_BASE_URL,
    is_supported_currency,
)
from .signing import resolve_expected_webhook_is_test


@dataclass(frozen=True)
class ResolvedPaymosConfig:
    """Resolved Paymos settings for a Wagtail site with Django env-var fallback."""

    site_id: int | None = None
    api_key: str = ""
    api_secret: str = ""
    project_id: str = ""
    webhook_secret: str = ""
    default_currency: str = "USD"
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    base_url: str = PAYMOS_BASE_URL
    webhook_tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS
    max_webhook_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES

    def __repr__(self) -> str:
        key_hint = f"{self.api_key[:8]}***" if len(self.api_key) > 8 else ("***" if self.api_key else "")
        return (
            f"ResolvedPaymosConfig(site_id={self.site_id!r}, "
            f"api_key={key_hint!r}, "
            f"api_secret={'[REDACTED]' if self.api_secret else ''!r}, "
            f"project_id={self.project_id!r}, "
            f"webhook_secret={'[REDACTED]' if self.webhook_secret else ''!r}, "
            f"default_currency={self.default_currency!r}, "
            f"timeout_seconds={self.timeout_seconds!r}, "
            f"base_url={self.base_url!r})"
        )

    def expected_webhook_is_test(self, *, webhook_secret: str | None = None) -> bool | None:
        """Resolve and validate expected webhook ``data.is_test`` from configured credentials.

        Raises :class:`~wagtail_paymos.signing.WebhookEnvironmentMismatchError` when an
        explicit ``whsec_live_*``/``whsec_test_*`` secret conflicts with ``api_key``.
        """
        effective_secret = self.webhook_secret if webhook_secret is None else webhook_secret
        return resolve_expected_webhook_is_test(
            api_key=self.api_key,
            webhook_secret=effective_secret,
        )


def validate_webhook_environment_config(
    config: ResolvedPaymosConfig,
    *,
    webhook_secret: str | None = None,
) -> bool | None:
    """Validate and return expected ``data.is_test`` for a resolved Wagtail Paymos config."""
    return config.expected_webhook_is_test(webhook_secret=webhook_secret)


def _get_django_setting_value(name: str, dict_key: str) -> Any:
    """Read ``settings.PAYMOS_<NAME>`` first, then ``settings.PAYMOS['<KEY>']``."""
    direct = getattr(django_settings, name, None)
    if direct is not None and direct != "":
        return direct
    mapping = getattr(django_settings, "PAYMOS", None)
    if isinstance(mapping, Mapping):
        val = mapping.get(dict_key)
        if val is not None and val != "":
            return val
    return None


def _get_django_str(name: str, dict_key: str, default: str = "") -> str:
    val = _get_django_setting_value(name, dict_key)
    if isinstance(val, str) and val.strip():
        return val.strip()
    return default


def _get_django_int(
    name: str,
    dict_key: str,
    default: int,
    *,
    min_value: int,
    max_value: int | None = None,
) -> int:
    val = _get_django_setting_value(name, dict_key)
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, int):
        parsed = val
    elif isinstance(val, str):
        stripped = val.strip()
        if not stripped.isascii() or not stripped.isdigit():
            return default
        parsed = int(stripped)
    else:
        return default
    if parsed < min_value:
        return default
    if max_value is not None and parsed > max_value:
        return default
    return parsed


def _load_wagtail_settings(*, request: Any = None, site: Any = None) -> tuple[Any, int | None]:
    from wagtail.models import Site

    from .models import PaymosSettings

    try:
        target_site = site
        if target_site is None and request is not None:
            target_site = Site.find_for_request(request)
        if target_site is None:
            target_site = Site.objects.filter(is_default_site=True).first() or Site.objects.first()
        if target_site is None:
            return None, None
        target_site_id = getattr(target_site, "pk", None)
        return PaymosSettings.objects.filter(site=target_site).first(), target_site_id
    except (DatabaseError, LookupError, ValueError, RuntimeError):
        return None, None


def resolve_paymos_config(
    *,
    request: Any = None,
    site: Any = None,
    paymos_settings: Any = None,
) -> ResolvedPaymosConfig:
    """Resolve effective Paymos configuration for a Wagtail site.

    Precedence per field:
    1. Non-empty value saved on Wagtail's ``PaymosSettings`` model for the site.
    2. Django ``settings.PAYMOS_*`` attribute (e.g. ``PAYMOS_API_KEY``,
       ``PAYMOS_API_SECRET``, ``PAYMOS_PROJECT_ID``, ``PAYMOS_WEBHOOK_SECRET``).
    3. Django ``settings.PAYMOS`` dictionary (e.g. ``PAYMOS = {"API_KEY": ...}``).
    4. Safe defaults (``USD``, ``15s``, ``https://api.paymos.io``, ``300s``, ``1 MiB``).
    """
    if paymos_settings is not None:
        record = paymos_settings
        resolved_site_id = getattr(paymos_settings, "site_id", None)
    else:
        record, resolved_site_id = _load_wagtail_settings(request=request, site=site)

    db_api_key = (getattr(record, "api_key", "") or "").strip() if record is not None else ""
    db_api_secret = (getattr(record, "api_secret", "") or "").strip() if record is not None else ""
    db_project_id = (getattr(record, "project_id", "") or "").strip() if record is not None else ""
    db_webhook_secret = (getattr(record, "webhook_secret", "") or "").strip() if record is not None else ""
    db_currency = (getattr(record, "default_currency", "") or "").strip().upper() if record is not None else ""
    db_timeout = getattr(record, "timeout_seconds", None) if record is not None else None

    api_key = db_api_key or _get_django_str("PAYMOS_API_KEY", "API_KEY")
    api_secret = db_api_secret or _get_django_str("PAYMOS_API_SECRET", "API_SECRET")
    project_id = db_project_id or _get_django_str("PAYMOS_PROJECT_ID", "PROJECT_ID")
    webhook_secret = db_webhook_secret or _get_django_str("PAYMOS_WEBHOOK_SECRET", "WEBHOOK_SECRET")

    env_currency = _get_django_str("PAYMOS_DEFAULT_CURRENCY", "DEFAULT_CURRENCY").upper()
    if record is not None and getattr(record, "pk", None) is not None and is_supported_currency(db_currency):
        default_currency = db_currency
    elif is_supported_currency(env_currency):
        default_currency = env_currency
    elif is_supported_currency(db_currency):
        default_currency = db_currency
    else:
        default_currency = "USD"

    env_timeout = _get_django_int(
        "PAYMOS_TIMEOUT_SECONDS",
        "TIMEOUT_SECONDS",
        DEFAULT_TIMEOUT_SECONDS,
        min_value=MIN_TIMEOUT_SECONDS,
        max_value=MAX_TIMEOUT_SECONDS,
    )
    if (
        record is not None
        and getattr(record, "pk", None) is not None
        and isinstance(db_timeout, int)
        and not isinstance(db_timeout, bool)
        and MIN_TIMEOUT_SECONDS <= db_timeout <= MAX_TIMEOUT_SECONDS
    ):
        timeout_seconds = db_timeout
    else:
        timeout_seconds = env_timeout

    base_url = _get_django_str("PAYMOS_BASE_URL", "BASE_URL", PAYMOS_BASE_URL)
    webhook_tolerance_seconds = _get_django_int(
        "PAYMOS_WEBHOOK_TOLERANCE_SECONDS",
        "WEBHOOK_TOLERANCE_SECONDS",
        DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        min_value=MIN_WEBHOOK_TOLERANCE_SECONDS,
        max_value=MAX_WEBHOOK_TOLERANCE_SECONDS,
    )
    max_webhook_body_bytes = _get_django_int(
        "PAYMOS_MAX_WEBHOOK_BODY_BYTES",
        "MAX_WEBHOOK_BODY_BYTES",
        DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        min_value=1,
    )

    return ResolvedPaymosConfig(
        site_id=resolved_site_id,
        api_key=api_key,
        api_secret=api_secret,
        project_id=project_id,
        webhook_secret=webhook_secret,
        default_currency=default_currency,
        timeout_seconds=timeout_seconds,
        base_url=base_url,
        webhook_tolerance_seconds=webhook_tolerance_seconds,
        max_webhook_body_bytes=max_webhook_body_bytes,
    )
