# Changelog

All notable changes to `wagtail-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.3] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.2] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.1] - 2026-12-09

### Security

- Prevented `PaymosWebhookView` from returning raw `WebhookPayloadError` exception text (`str(exc)`) in HTTP 400 responses; payload failures now map strictly through a static code/detail allowlist.
- Eliminated unauthenticated webhook configuration leaks and secret-presence oracles in `PaymosWebhookView`: all pre-verification failures (`WebhookVerificationError` and invalid `max_body_bytes` configuration) now fail closed with a uniform HTTP `401` (`code: "invalid_signature"`, `detail: "Invalid webhook signature."`) while logging diagnostics server-side only.

### Changed

- Updated `PaymosCheckoutView` and `PaymosWebhookView` error responses to canonical RFC 9457 Problem Details (`application/problem+json; charset=utf-8`) with `{type, title, status, detail, code}`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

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
