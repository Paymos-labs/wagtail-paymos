"""Django AppConfig for wagtail-paymos."""

from __future__ import annotations

from django.apps import AppConfig


class WagtailPaymosConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "wagtail_paymos"
    verbose_name = "Wagtail Paymos"
