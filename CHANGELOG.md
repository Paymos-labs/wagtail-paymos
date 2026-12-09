# Changelog

All notable changes to `wagtail-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-09

### Added

- Initial production release of `wagtail-paymos` for Wagtail 6+ CMS and Django 4.2 / 5.x.
- `PaymosSettings` Wagtail `@register_setting` (`BaseSiteSetting`) model with initial migration `0001_initial.py`, masked password admin widgets, and Django `settings.PAYMOS_*` fallback.
- `PaymosPaymentBlock` Wagtail `StructBlock` and template rendering CSRF-protected, HMAC-SHA256 signed checkout forms with safe disabled fallback when `api_secret` is missing.
- `CheckoutSigner` domain-separated HMAC-SHA256 signer with `\r`/`\n` line-break normalization and constant-time verification.
- `PaymosCheckoutView` (`POST`-only, CSRF-protected) with HMAC verification prior to invoice creation, strict `https://` `payment_url` check, and `303 See Other` redirect.
- `PaymosWebhookView` (`POST`-only, CSRF-exempt) with 1 MiB body limit (`413`), fail-closed dual-`v1` `X-Webhook-Signature` verification (`401`), and `paymos_webhook_verified` Django signal.
- `PaymosClient` (`httpx.Client`) with canonical HMAC-SHA256 signing, SSRF-hardened `https://` URL validation, RFC 9457 error handling, secret redaction, and `create_invoice`, `get_invoice`, `list_invoices`, and `get_balances`.
- Canonical constants for the 4 Paymos stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), 1 gold-backed asset (`XAUT`), 13 mainnet deposit networks, 11 withdrawal networks (`NEAR` and `SUI` deposit-only), and 45 fiat invoicing currencies.
