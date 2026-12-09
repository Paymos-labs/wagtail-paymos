# wagtail-paymos

Official [Paymos](https://paymos.io) custodial crypto payment integration for **Wagtail 6+ CMS** and **Django 4.2 / 5.x**.

Paymos is a custodial crypto payment processor accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), settling into a unified double-entry merchant ledger per asset. Invoices can be priced in **45 fiat currencies** or directly in any of the 5 supported crypto assets.

- Website: [paymos.io](https://paymos.io)
- Overview Docs: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Server SDK Docs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Webhooks Docs: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- Pricing: [paymos.io/pricing](https://paymos.io/pricing) (1.0% standard incoming processing fee; high-volume merchants may qualify for 0.3% on request; no Paymos withdrawal commission — only a subsidised network fee applies)

## Features

- **Native Wagtail Site Settings (`PaymosSettings`):** Registered via `@register_setting` (`BaseSiteSetting`) with masked password widgets in the Wagtail Admin and automatic fallback to Django `settings.PAYMOS_*` environment variables so API and webhook secrets do not need to be stored in the database.
- **Native Wagtail StreamField Block (`PaymosPaymentBlock`):** Drop Paymos hosted checkout buttons directly into any Wagtail `StreamField` with server-side amount/currency/network validation, CSRF protection, and domain-separated HMAC-SHA256 tamper protection (`CheckoutSigner`) on all hidden form inputs. Renders a safe disabled fallback if `api_secret` is not configured.
- **Tamper-Proof Checkout Endpoint (`PaymosCheckoutView`):** CSRF-protected `POST`-only view that verifies `paymos_sig` before contacting the Paymos API (`403` on tamper or missing secret), omits `network` for fiat invoices, validates that `payment_url` is a public `https://` URL (`502` otherwise), and issues a `303 See Other` redirect to Paymos hosted checkout.
- **Fail-Closed Webhook Endpoint (`PaymosWebhookView`):** CSRF-exempt `POST`-only endpoint enforcing a 1 MiB request body cap (`413`), verifying `X-Webhook-Signature: t={unix},v1={hex}` over exact raw bytes with dual-`v1` secret rotation and a 300-second replay window (`401` on invalid, stale, malformed, or missing-secret requests), and dispatching the Django signal `paymos_webhook_verified`.
- **Canonical `httpx` Merchant API Client (`PaymosClient`):** Single canonical base URL `https://api.paymos.io` for Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`), canonical `Authorization: HMAC-SHA256 {api_key}:{base64_hmac}` and `X-Request-Timestamp` headers, anti-SSRF HTTPS origin validation, RFC 9457 error handling, safe secret redaction in `repr`/errors, and `create_invoice`, `get_invoice`, `list_invoices`, and `get_balances`.

## Installation

```bash
pip install wagtail-paymos
```

Add `wagtail.contrib.settings` and `wagtail_paymos` to `INSTALLED_APPS` in your Django settings:

```python
INSTALLED_APPS = [
    # ...
    "wagtail.contrib.settings",
    "wagtail_paymos",
]
```

Run migrations to create the `PaymosSettings` site settings table:

```bash
python manage.py migrate
```

## Configuration

Configure Paymos credentials either per site in **Wagtail Admin → Settings → Paymos payment settings**, or via Django settings / environment variables (recommended for production secrets):

```python
import os

PAYMOS_API_KEY = os.environ["PAYMOS_API_KEY"]          # pk_test_... or pk_live_...
PAYMOS_API_SECRET = os.environ["PAYMOS_API_SECRET"]
PAYMOS_PROJECT_ID = os.environ["PAYMOS_PROJECT_ID"]    # prj_...
PAYMOS_WEBHOOK_SECRET = os.environ["PAYMOS_WEBHOOK_SECRET"]  # whsec_...

# Optional defaults:
PAYMOS_DEFAULT_CURRENCY = "USD"
PAYMOS_TIMEOUT_SECONDS = 15
PAYMOS_WEBHOOK_TOLERANCE_SECONDS = 300
PAYMOS_MAX_WEBHOOK_BODY_BYTES = 1_048_576
```

Non-empty values saved in `PaymosSettings` override the corresponding `PAYMOS_*` Django setting for that Wagtail site; blank fields fall back cleanly to `settings.PAYMOS_*`.

## Mount Checkout & Webhook URLs

Include `wagtail_paymos.urls` in your root `urls.py` **before** Wagtail's catch-all `wagtail_urls`:

```python
from django.urls import include, path
from wagtail import urls as wagtail_urls
from wagtail.admin import urls as wagtailadmin_urls

urlpatterns = [
    path("cms/", include(wagtailadmin_urls)),
    # Exposes POST /paymos/checkout/ ("wagtail_paymos:checkout")
    # and POST /paymos/webhook/ ("wagtail_paymos:webhook")
    path("paymos/", include("wagtail_paymos.urls")),
    path("", include(wagtail_urls)),
]
```

## Add `PaymosPaymentBlock` to a Wagtail StreamField

```python
from wagtail import blocks
from wagtail.admin.panels import FieldPanel
from wagtail.fields import StreamField
from wagtail.models import Page
from wagtail_paymos.blocks import PaymosPaymentBlock


class ProductPage(Page):
    body = StreamField(
        [
            ("heading", blocks.CharBlock()),
            ("paragraph", blocks.RichTextBlock()),
            ("paymos_payment", PaymosPaymentBlock()),
        ]
    )

    content_panels = Page.content_panels + [
        FieldPanel("body"),
    ]
```

Editors can configure:

- **Amount:** Positive decimal string (1–20 integer digits, 0–18 fractional digits).
- **Currency:** Any of the 45 supported fiat currencies, 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), or gold-backed `XAUT`.
- **Network (optional):** Pin one of the 13 deposit networks for crypto-priced invoices (automatically omitted for fiat invoices so the payer chooses asset and network at checkout).
- **Description:** Optional item title sent in invoice `products`.
- **Order ID Prefix:** Prefix for generated `external_order_id` values.
- **Button Label:** Text on the submit button.

## Handle Verified Webhooks via Django Signals

Connect a receiver to `wagtail_paymos.signals.paymos_webhook_verified` (for example in your app's `AppConfig.ready()`):

```python
from django.dispatch import receiver
from wagtail_paymos.signals import paymos_webhook_verified


@receiver(paymos_webhook_verified)
def handle_paymos_webhook(sender, event_id, event_type, payload, request, **kwargs):
    if event_type == "invoice.paid":
        invoice_id = payload["data"]["invoice_id"]
        # Fulfill order idempotently using event_id
    elif event_type == "invoice.paid_late":
        # Reconcile late payment arrival
        pass
    elif event_type == "withdrawal.completed":
        # Record completed payout or refund
        pass
```

## Use `PaymosClient` Directly

```python
from wagtail_paymos import PaymosClient

with PaymosClient.from_settings(request=request) as client:
    # Fiat-priced invoice (network omitted)
    invoice = client.create_invoice(
        amount="49.00",
        currency="USD",
        external_order_id="order-1001",
    )
    checkout_url = invoice["payment_url"]

    # Crypto-priced invoice pinned to USDT on TRC20
    crypto_invoice = client.create_invoice(
        amount="100.00",
        currency="USDT",
        network="TRC20",
        external_order_id="order-1002",
    )

    fetched = client.get_invoice(invoice["invoice_id"])
    recent = client.list_invoices(limit=25, status=["paid", "paid_over"])
```

## License

MIT — Copyright (c) 2026 Paymos Labs
