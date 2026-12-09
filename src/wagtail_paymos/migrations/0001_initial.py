# Generated for wagtail-paymos 1.0.0

import django.core.validators
import django.db.models.deletion
from django.db import migrations, models

from wagtail_paymos.constants import CURRENCY_CHOICES


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        ("wagtailcore", "0001_initial"),
    ]

    operations = [
        migrations.CreateModel(
            name="PaymosSettings",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                (
                    "api_key",
                    models.CharField(
                        blank=True,
                        default="",
                        help_text=(
                            "Paymos Payment API key (pk_test_... for Sandbox or pk_live_... for Production). "
                            "Leave blank to use Django settings.PAYMOS_API_KEY."
                        ),
                        max_length=255,
                        verbose_name="API Key",
                    ),
                ),
                (
                    "api_secret",
                    models.CharField(
                        blank=True,
                        default="",
                        help_text=(
                            "Paymos API secret used for HMAC-SHA256 API and checkout form signing. "
                            "Leave blank to keep secrets out of the database and use Django settings.PAYMOS_API_SECRET."
                        ),
                        max_length=255,
                        verbose_name="API Secret",
                    ),
                ),
                (
                    "project_id",
                    models.CharField(
                        blank=True,
                        default="",
                        help_text=(
                            "Paymos Project ID (prj_...). Leave blank to use Django settings.PAYMOS_PROJECT_ID."
                        ),
                        max_length=128,
                        verbose_name="Project ID",
                    ),
                ),
                (
                    "webhook_secret",
                    models.CharField(
                        blank=True,
                        default="",
                        help_text=(
                            "Paymos webhook signing secret (whsec_...) for X-Webhook-Signature verification. "
                            "Leave blank to use Django settings.PAYMOS_WEBHOOK_SECRET."
                        ),
                        max_length=255,
                        verbose_name="Webhook Signing Secret",
                    ),
                ),
                (
                    "default_currency",
                    models.CharField(
                        choices=CURRENCY_CHOICES,
                        default="USD",
                        help_text=(
                            "Default invoice currency (45 supported fiat currencies, 4 stablecoins, "
                            "or gold-backed XAUT)."
                        ),
                        max_length=10,
                        verbose_name="Default Currency",
                    ),
                ),
                (
                    "timeout_seconds",
                    models.PositiveSmallIntegerField(
                        default=15,
                        help_text="HTTP timeout in seconds for Paymos API requests (1-120).",
                        validators=[
                            django.core.validators.MinValueValidator(1),
                            django.core.validators.MaxValueValidator(120),
                        ],
                        verbose_name="API Timeout (seconds)",
                    ),
                ),
                (
                    "site",
                    models.OneToOneField(
                        editable=False,
                        on_delete=django.db.models.deletion.CASCADE,
                        to="wagtailcore.site",
                    ),
                ),
            ],
            options={
                "verbose_name": "Paymos payment settings",
                "verbose_name_plural": "Paymos payment settings",
            },
        ),
    ]
