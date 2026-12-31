"""Tests for Paymos constants, SSRF URL validation, amount/currency rules,
PaymosClient methods, and secret redaction.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest

import wagtail_paymos
from wagtail_paymos.client import (
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosInvalidPaymentUrlError,
    is_valid_base_url,
    is_valid_decimal_amount,
    is_valid_payment_url,
    normalize_base_url,
)
from wagtail_paymos.constants import (
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    PAYMOS_BASE_URL,
    PAYMOS_GOLD_BACKED_ASSETS,
    PAYMOS_STABLECOINS,
    SUPPORTED_CURRENCIES,
    USER_AGENT,
    WITHDRAWAL_NETWORKS,
)


def test_canonical_constants_match_paymos_product_truth() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", wagtail_paymos.__version__)
    assert PAYMOS_BASE_URL == "https://api.paymos.io"
    assert USER_AGENT == f"paymos-wagtail/{wagtail_paymos.__version__}"

    # 4 stablecoins + 1 gold-backed asset (XAUT is never classified as a stablecoin).
    assert PAYMOS_STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert PAYMOS_GOLD_BACKED_ASSETS == ("XAUT",)
    assert "XAUT" not in PAYMOS_STABLECOINS
    assert CRYPTO_CURRENCIES == ("USDT", "USDC", "USD1", "DAI", "XAUT")

    # 13 deposit networks, 11 withdrawal networks (NEAR and SUI deposit-only).
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(set(DEPOSIT_NETWORKS)) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert set(DEPOSIT_NETWORKS) - set(WITHDRAWAL_NETWORKS) == {"NEAR", "SUI"}
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")

    # Exact 45 fiat invoicing currencies.
    assert len(FIAT_CURRENCIES) == 45
    assert len(set(FIAT_CURRENCIES)) == 45
    assert len(SUPPORTED_CURRENCIES) == 50


@pytest.mark.parametrize(
    "good_url",
    [
        "https://api.paymos.io",
        "https://api.paymos.io/",
        "https://api.paymos.io:443",
        "https://api.paymos.io:8443",
        "https://1.1.1.1",
        "https://[2606:4700:4700::1111]",
    ],
)
def test_ssrf_base_url_accepts_public_https(good_url: str) -> None:
    assert is_valid_base_url(good_url) is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://api.paymos.io",
        "https://localhost",
        "https://sub.localhost",
        "https://api.local",
        "https://service.internal",
        "https://metadata.google.internal",
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://172.16.0.5",
        "https://192.168.1.1",
        "https://169.254.169.254",
        "https://100.64.0.1",
        "https://0.0.0.0",
        "https://[::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[fe80::1]",
        "https://[fc00::1]",
        "https://[2001:db8::1]",
        "https://[2002:7f00:1::1]",
        "https://user:pass@api.paymos.io",
        "https://api.paymos.io/v1",
        "https://api.paymos.io?x=1",
        "https://api.paymos.io#frag",
        "https://api.paymos.io\r\nX-Injected: 1",
        "https://api.paymos.io ",
        "https://intranet",
        "https://0x7f000001",
        "https://2130706433",
    ],
)
def test_ssrf_base_url_blocks_unsafe_targets(bad_url: str) -> None:
    assert is_valid_base_url(bad_url) is False
    with pytest.raises(PaymosConfigurationError):
        normalize_base_url(bad_url)


def test_payment_url_validation() -> None:
    assert is_valid_payment_url("https://pay.paymos.io/i/inv_123?lang=en") is True
    assert is_valid_payment_url("https://checkout.paymos.io/invoice/inv_123") is True
    assert is_valid_payment_url("https://pay.paymos.io:443/i/inv_123") is True
    assert is_valid_payment_url("https://checkout.paymos.io:443/invoice/inv_123") is True
    assert is_valid_payment_url("http://pay.paymos.io/i/inv_123") is False
    assert is_valid_payment_url("javascript:alert(1)") is False
    assert is_valid_payment_url("https://evil.example/pay") is False
    assert is_valid_payment_url("https://evil.paymos.io/i/inv_123") is False
    assert is_valid_payment_url("https://pay.paymos.io.evil.com/i/inv_123") is False
    assert is_valid_payment_url("https://pay.paymos.io./i/inv_123") is False
    assert is_valid_payment_url("https://pay.paymos.io:8443/i/inv_123") is False
    assert is_valid_payment_url("https://pay.paymos.io:0443/i/inv_123") is False
    assert is_valid_payment_url("https://1.1.1.1/i/inv_123") is False
    assert is_valid_payment_url("https://127.0.0.1/i/inv_123") is False
    assert is_valid_payment_url("https://169.254.169.254/latest/meta-data") is False
    assert is_valid_payment_url("https://user:pass@pay.paymos.io/i/inv_123") is False
    assert is_valid_payment_url("https://pay.paymos.io@evil.example/i/inv_123") is False
    assert is_valid_payment_url("https://pay.paymos.io/i/inv_123\r\n") is False
    assert is_valid_payment_url("https://pay.paymos.io\\evil.example/i/inv_123") is False
    assert is_valid_payment_url(" https://pay.paymos.io/i/inv_123") is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("1", True),
        ("0.01", True),
        ("47.00", True),
        ("99999999999999999999.123456789012345678", True),
        ("0", False),
        ("0.00", False),
        ("-10.00", False),
        (" 10.00", False),
        ("10.00 ", False),
        ("1e5", False),
        ("123456789012345678901", False),  # 21 integer digits
        ("1.1234567890123456789", False),  # 19 fractional digits
        ("NaN", False),
        ("", False),
    ],
)
def test_decimal_amount_validation(raw: str, expected: bool) -> None:
    assert is_valid_decimal_amount(raw) is expected


def test_client_create_get_list_invoices_and_get_balances() -> None:
    recorded: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded.append(request)
        if request.method == "POST" and request.url.path == "/v1/invoices":
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                201,
                json={
                    "invoice_id": "inv_101",
                    "project_id": payload["project_id"],
                    "status": "awaiting_client",
                    "payment_url": "https://pay.paymos.io/i/inv_101",
                    "echo_keys": sorted(payload.keys()),
                },
            )
        if request.method == "GET" and request.url.path == "/v1/invoices/inv_101":
            return httpx.Response(200, json={"invoice_id": "inv_101", "status": "paid"})
        if request.method == "GET" and request.url.path == "/v1/invoices":
            return httpx.Response(200, json={"items": [{"invoice_id": "inv_101"}], "next_cursor": None})
        if request.method == "GET" and request.url.path == "/v1/balances":
            return httpx.Response(200, json={"balances": [{"currency": "USDT", "available": "250.00"}]})
        return httpx.Response(404, json={"title": "Not Found", "status": 404})

    with PaymosClient(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        project_id="prj_demo",
        transport=httpx.MockTransport(handler),
        clock=lambda: 1700000000.0,
    ) as client:
        # Fiat invoice must omit `network` even when passed.
        fiat_inv = client.create_invoice(
            amount="49.50",
            currency="USD",
            external_order_id="ord-fiat-1",
            network="TRC20",
        )
        assert fiat_inv["invoice_id"] == "inv_101"
        assert "network" not in fiat_inv["echo_keys"]

        # Crypto invoice includes validated `network`.
        crypto_inv = client.create_invoice(
            amount="100.00",
            currency="XAUT",
            network="ERC20",
            external_order_id="ord-xaut-1",
        )
        assert "network" in crypto_inv["echo_keys"]

        fetched = client.get_invoice("inv_101")
        assert fetched["status"] == "paid"

        listed = client.list_invoices(limit=50, project_id="prj/a", status=["paid_over", "paid"])
        assert listed["items"][0]["invoice_id"] == "inv_101"

        balances = client.get_balances()
        assert balances["balances"][0]["currency"] == "USDT"

    assert len(recorded) == 5
    for req in recorded:
        assert req.headers["User-Agent"] == USER_AGENT
        assert req.headers["X-Request-Timestamp"] == "1700000000"
        assert req.headers["Authorization"].startswith("HMAC-SHA256 pk_test_key:")
    # Verify canonical query vector on list_invoices matches contract.json!
    list_req = recorded[3]
    assert list_req.headers["Authorization"] == (
        "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    )


def test_client_validation_errors_and_bad_payment_url() -> None:
    returned_url = {"value": "http://pay.paymos.io/i/inv_bad"}

    def bad_url_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            201,
            json={"invoice_id": "inv_bad", "payment_url": returned_url["value"]},
        )

    with PaymosClient(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        project_id="prj_demo",
        transport=httpx.MockTransport(bad_url_handler),
    ) as client:
        with pytest.raises(PaymosConfigurationError):
            client.create_invoice(amount="0.00", currency="USD", external_order_id="ord-1")
        with pytest.raises(PaymosConfigurationError):
            client.create_invoice(amount="10.00", currency="BTC", external_order_id="ord-1")
        with pytest.raises(PaymosConfigurationError):
            client.create_invoice(
                amount="10.00",
                currency="USDT",
                network="DOGECHAIN",
                external_order_id="ord-1",
            )
        with pytest.raises(PaymosInvalidPaymentUrlError):
            client.create_invoice(amount="10.00", currency="USD", external_order_id="ord-1")

        # External HTTPS host outside checkout.paymos.io / pay.paymos.io must also fail closed.
        returned_url["value"] = "https://evil.example/pay/inv_bad"
        with pytest.raises(PaymosInvalidPaymentUrlError):
            client.create_invoice(amount="10.00", currency="USD", external_order_id="ord-2")


def test_client_secret_redaction_in_repr_and_errors() -> None:
    secret = "sk_live_super_secret_value_987654321"

    def echo_error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={
                "type": "about:blank",
                "title": "Unauthorized",
                "status": 401,
                "detail": f"Bad auth header {request.headers['Authorization']} with {secret}",
                "code": "unauthorized",
            },
        )

    with PaymosClient(
        api_key="pk_live_visible_key_123",
        api_secret=secret,
        project_id="prj_prod",
        transport=httpx.MockTransport(echo_error_handler),
    ) as client:
        client_repr = repr(client)
        assert secret not in client_repr
        assert "[REDACTED]" in client_repr

        with pytest.raises(PaymosApiError) as exc_info:
            client.get_balances()

        err = exc_info.value
        assert secret not in str(err)
        assert secret not in err.raw_body
        assert secret not in (err.detail or "")
        assert "[REDACTED]" in str(err)


def test_redact_secrets_preserves_json_problem_details_structure() -> None:
    def echoed_auth_at_json_end(request: httpx.Request) -> httpx.Response:
        # Echo Authorization header right before the closing quote and brace of JSON.
        raw_json = json.dumps(
            {
                "type": "about:blank",
                "title": "Unauthorized",
                "status": 401,
                "code": "unauthorized",
                "detail": f"Rejected {request.headers['Authorization']}",
            },
            separators=(",", ":"),
        )
        return httpx.Response(401, content=raw_json.encode("utf-8"), headers={"Content-Type": "application/problem+json"})

    with PaymosClient(
        api_key="pk_live_visible_key_123",
        api_secret="sk_live_secret_value_xyz",
        project_id="prj_prod",
        transport=httpx.MockTransport(echoed_auth_at_json_end),
    ) as client:
        with pytest.raises(PaymosApiError) as exc_info:
            client.get_balances()

        err = exc_info.value
        assert err.problem is not None
        assert err.code == "unauthorized"
        assert err.title == "Unauthorized"
        assert err.detail == "Rejected HMAC-SHA256 [REDACTED]"
        assert "pk_live_visible_key_123:" not in err.raw_body
        assert "sk_live_secret_value_xyz" not in err.raw_body


@pytest.mark.parametrize(
    ("detail_text", "expected_detail"),
    [
        (
            'Bad header "HMAC-SHA256 pk_live_123:sig==" rejected',
            'Bad header "HMAC-SHA256 [REDACTED]" rejected',
        ),
        (
            "Bad header HMAC-SHA256 pk_live_123:sig==\nRetry",
            "Bad header HMAC-SHA256 [REDACTED]\nRetry",
        ),
    ],
)
def test_redact_secrets_preserves_json_escaped_quotes_and_newlines(
    detail_text: str,
    expected_detail: str,
) -> None:
    raw_json = json.dumps(
        {
            "type": "about:blank",
            "title": "Unauthorized",
            "status": 401,
            "code": "unauthorized",
            "detail": detail_text,
        },
        separators=(",", ":"),
    )
    err = PaymosApiError(401, raw_json)
    assert err.problem is not None
    assert err.code == "unauthorized"
    assert err.detail == expected_detail
    assert "pk_live_123:sig==" not in err.raw_body
    assert "pk_live_123:sig==" not in str(err)
