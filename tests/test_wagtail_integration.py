"""Real Wagtail 6+ & Django 5+ integration tests:
- Migrations check (zero pending migrations)
- PaymosSettings Wagtail BaseSiteSetting model + masked admin panels + Django settings fallback
- PaymosPaymentBlock StreamField rendering (CSRF, HMAC, no secret leak, line breaks, fail-closed)
- PaymosCheckoutView & PaymosWebhookView real Django test client E2E
"""

from __future__ import annotations

import io
import json
import re
from typing import Any

import httpx
import pytest
import wagtail
from django import forms
from django.core.management import call_command
from django.http import HttpRequest, UnreadablePostError
from django.template import RequestContext, Template
from django.test import Client, RequestFactory, override_settings
from wagtail.admin.panels import get_edit_handler
from wagtail.blocks import StreamBlock
from wagtail.blocks.struct_block import StructBlockValidationError
from wagtail.contrib.settings.registry import registry as wagtail_settings_registry
from wagtail.models import Page, Site

from wagtail_paymos.blocks import PaymosPaymentBlock
from wagtail_paymos.client import PaymosClient
from wagtail_paymos.conf import resolve_paymos_config
from wagtail_paymos.models import PaymosSettings, PaymosSettingsForm
from wagtail_paymos.signals import paymos_webhook_verified
from wagtail_paymos.signing import CheckoutSigner, build_webhook_signature_header
from wagtail_paymos.views import PaymosCheckoutView, PaymosWebhookView

pytestmark = pytest.mark.django_db


def test_real_wagtail_is_installed_and_no_pending_migrations() -> None:
    major = int(wagtail.__version__.split(".")[0])
    assert major >= 6
    assert PaymosSettings in wagtail_settings_registry
    # Fails if models.py drifted from migrations/0001_initial.py.
    call_command("makemigrations", "wagtail_paymos", check=True, dry_run=True)


def test_paymos_settings_model_masked_panels_and_env_fallback() -> None:
    site = Site.objects.get(is_default_site=True)

    # Admin panels mask api_secret and webhook_secret with PasswordInput.
    panel_widgets: dict[str, Any] = {}
    for group in PaymosSettings.panels:
        for child in group.children:
            if getattr(child, "widget", None) is not None:
                panel_widgets[child.field_name] = child.widget
    assert isinstance(panel_widgets["api_secret"], forms.PasswordInput)
    assert isinstance(panel_widgets["webhook_secret"], forms.PasswordInput)
    assert panel_widgets["api_secret"].render_value is False
    assert panel_widgets["webhook_secret"].render_value is False

    # Empty DB settings fall back cleanly to Django settings.PAYMOS_*.
    with override_settings(
        PAYMOS_API_KEY="pk_test_env_key",
        PAYMOS_API_SECRET="sk_test_env_secret",
        PAYMOS_PROJECT_ID="prj_env",
        PAYMOS_WEBHOOK_SECRET="whsec_env",
        PAYMOS_DEFAULT_CURRENCY="EUR",
        PAYMOS_TIMEOUT_SECONDS=25,
    ):
        cfg = resolve_paymos_config(site=site)
        assert cfg.api_key == "pk_test_env_key"
        assert cfg.api_secret == "sk_test_env_secret"
        assert cfg.project_id == "prj_env"
        assert cfg.webhook_secret == "whsec_env"
        assert cfg.default_currency == "EUR"
        assert cfg.timeout_seconds == 25
        assert "sk_test_env_secret" not in repr(cfg)
        assert "whsec_env" not in repr(cfg)

    # Saved Wagtail PaymosSettings overrides env fallback while still allowing
    # secrets to stay out of the DB (blank api_secret falls back to env!).
    record = PaymosSettings.objects.create(
        site=site,
        api_key="pk_live_db_key",
        api_secret="",
        project_id="prj_db",
        webhook_secret="whsec_db_secret",
        default_currency="USDT",
        timeout_seconds=30,
    )
    assert "whsec_db_secret" not in repr(record)
    with override_settings(PAYMOS_API_SECRET="sk_live_from_env"):
        resolved = record.resolve_config()
        assert resolved.api_key == "pk_live_db_key"
        assert resolved.api_secret == "sk_live_from_env"
        assert resolved.project_id == "prj_db"
        assert resolved.webhook_secret == "whsec_db_secret"
        assert resolved.default_currency == "USDT"
        assert resolved.timeout_seconds == 30

    # Wagtail's real edit handler binds PaymosSettingsForm + masked widgets and preserves
    # existing DB secrets when left blank on admin edit.
    record.api_secret = "sk_stored_in_db"
    record.save()
    edit_handler = get_edit_handler(PaymosSettings)
    form_class = edit_handler.get_form_class()
    assert issubclass(form_class, PaymosSettingsForm)
    form = form_class(
        data={
            "api_key": "pk_live_db_key",
            "api_secret": "",
            "project_id": "prj_db",
            "webhook_secret": "",
            "default_currency": "USDC",
            "timeout_seconds": 20,
        },
        instance=record,
    )
    assert isinstance(form.fields["api_secret"].widget, forms.PasswordInput)
    assert isinstance(form.fields["webhook_secret"].widget, forms.PasswordInput)
    assert form.is_valid(), form.errors
    updated = form.save()
    assert updated.api_secret == "sk_stored_in_db"
    assert updated.webhook_secret == "whsec_db_secret"
    assert updated.default_currency == "USDC"


def test_paymos_payment_block_rendering_security_and_line_breaks() -> None:
    block = PaymosPaymentBlock()
    rf = RequestFactory()
    request = rf.get("/")

    # Validation checks on block.clean()
    with pytest.raises(StructBlockValidationError):
        block.clean(
            block.to_python(
                {
                    "amount": "0.00",
                    "currency": "USD",
                    "network": "",
                    "description": "Invalid Zero",
                    "order_id_prefix": "shop",
                    "button_label": "Buy",
                }
            )
        )

    # Fiat clean clears network automatically.
    cleaned_fiat = block.clean(
        block.to_python(
            {
                "amount": "29.00",
                "currency": "USD",
                "network": "TRC20",
                "description": "Line 1\r\nLine 2",
                "order_id_prefix": "cms",
                "button_label": "Pay $29",
            }
        )
    )
    assert cleaned_fiat["network"] == ""
    assert cleaned_fiat["description"] == "Line 1 Line 2"

    # Fail-closed when api_secret is missing: no form, disabled fallback button.
    html_missing = block.render(cleaned_fiat, context={"request": request})
    assert "<form" not in html_missing
    assert "disabled" in html_missing
    assert "paymos_sig" not in html_missing

    # Configured secret renders CSRF token, valid HMAC, no secret leak, normalized line breaks.
    secret = "sk_test_block_render_secret_xyz"
    raw_value = block.to_python(
        {
            "amount": "125.50",
            "currency": "USDT",
            "network": "TRC20",
            "description": "Annual\r\nMembership",
            "order_id_prefix": "member",
            "button_label": "Pay 125.50 USDT",
        }
    )
    with override_settings(
        PAYMOS_API_KEY="pk_test_key",
        PAYMOS_API_SECRET=secret,
        PAYMOS_PROJECT_ID="prj_test",
    ):
        html = block.render(raw_value, context={"request": request})

    assert secret not in html
    assert 'name="csrfmiddlewaretoken"' in html
    assert 'action="/paymos/checkout/"' in html
    assert 'name="amount" value="125.50"' in html
    assert 'name="currency" value="USDT"' in html
    assert 'name="network" value="TRC20"' in html
    assert 'name="description" value="Annual Membership"' in html
    assert 'name="order_id_prefix" value="member"' in html

    sig_match = re.search(r'name="paymos_sig" value="([a-f0-9]{64})"', html)
    assert sig_match is not None
    sig = sig_match.group(1)
    default_site = Site.objects.get(is_default_site=True)
    assert CheckoutSigner.verify(
        {
            "amount": "125.50",
            "currency": "USDT",
            "network": "TRC20",
            "description": "Annual Membership",
            "order_id_prefix": "member",
            "site_id": str(default_site.pk),
            "project_id": "prj_test",
        },
        sig,
        secret,
    )

    # Also verify rendering inside a real Wagtail StreamBlock container.
    stream_block = StreamBlock([("paymos_payment", PaymosPaymentBlock())])
    stream_val = stream_block.to_python(
        [
            {
                "type": "paymos_payment",
                "value": {
                    "amount": "19.95",
                    "currency": "EUR",
                    "network": "TRC20",
                    "description": "E-Book",
                    "order_id_prefix": "book",
                    "button_label": "Buy E-Book",
                },
            }
        ]
    )
    with override_settings(PAYMOS_API_SECRET=secret):
        stream_html = stream_block.render(stream_val, context={"request": request})
    assert secret not in stream_html
    assert 'name="amount" value="19.95"' in stream_html
    assert 'name="currency" value="EUR"' in stream_html
    assert 'name="network"' not in stream_html
    assert "Buy E-Book" in stream_html


def _extract_hidden_inputs(html: str) -> dict[str, str]:
    pairs = re.findall(r'<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"', html)
    return {name: value for name, value in pairs}


def test_checkout_view_e2e_tamper_valid_redirect_and_bad_payment_url(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "sk_test_e2e_checkout_secret"
    outbound_calls: list[dict[str, Any]] = []
    next_payment_url = {"value": "https://pay.paymos.io/i/inv_e2e_ok"}

    def mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        outbound_calls.append({"url": str(request.url), "body": body})
        return httpx.Response(
            201,
            json={
                "invoice_id": "inv_e2e_ok",
                "status": "awaiting_client",
                "payment_url": next_payment_url["value"],
            },
        )

    def patched_get_client(self: PaymosCheckoutView, request: Any, config: Any) -> PaymosClient:
        return PaymosClient(
            api_key=config.api_key,
            api_secret=config.api_secret,
            project_id=config.project_id,
            base_url=config.base_url,
            timeout_seconds=float(config.timeout_seconds),
            transport=httpx.MockTransport(mock_handler),
        )

    monkeypatch.setattr(PaymosCheckoutView, "get_client", patched_get_client)

    client = Client(enforce_csrf_checks=True)
    # Seed CSRF cookie via GET /cms/login/ (or any Wagtail endpoint)
    csrf_resp = client.get("/cms/login/")
    csrf_token = csrf_resp.cookies["csrftoken"].value

    # GET on checkout endpoint -> 405 Method Not Allowed
    resp_get = client.get("/paymos/checkout/")
    assert resp_get.status_code == 405
    assert resp_get["Allow"] == "POST"

    # Build a signed form payload via CheckoutSigner (including server-derived site_id & project_id)
    default_site = Site.objects.get(is_default_site=True)
    fields = {
        "amount": "49.00",
        "currency": "USD",
        "network": "",
        "description": "Consulting Pack",
        "order_id_prefix": "consult",
    }
    valid_sig = CheckoutSigner.sign(
        {
            **fields,
            "site_id": str(default_site.pk),
            "project_id": "prj_e2e",
        },
        secret,
    )
    post_data = {
        "csrfmiddlewaretoken": csrf_token,
        **fields,
        "paymos_sig": valid_sig,
    }

    with override_settings(
        PAYMOS_API_KEY="pk_test_e2e",
        PAYMOS_API_SECRET=secret,
        PAYMOS_PROJECT_ID="prj_e2e",
    ):
        # 1. Missing CSRF token -> 403
        resp_no_csrf = client.post("/paymos/checkout/", {**fields, "paymos_sig": valid_sig})
        assert resp_no_csrf.status_code == 403
        assert len(outbound_calls) == 0

        # 2. Tampered amount -> 403 BEFORE contacting Paymos API
        tampered = dict(post_data, amount="0.01")
        resp_tamper = client.post("/paymos/checkout/", tampered)
        assert resp_tamper.status_code == 403
        assert len(outbound_calls) == 0

        # 3. Valid signed submission -> 303 redirect to HTTPS payment_url
        resp_ok = client.post("/paymos/checkout/", post_data)
        assert resp_ok.status_code == 303
        assert resp_ok["Location"] == "https://pay.paymos.io/i/inv_e2e_ok"
        assert len(outbound_calls) == 1
        assert outbound_calls[0]["body"]["amount"] == "49.00"
        assert outbound_calls[0]["body"]["currency"] == "USD"
        assert "network" not in outbound_calls[0]["body"]
        assert outbound_calls[0]["body"]["external_order_id"].startswith("consult-")

        # 4. Non-HTTPS payment_url from upstream -> 502 Bad Gateway
        next_payment_url["value"] = "http://pay.paymos.io/i/inv_insecure"
        resp_bad_url = client.post("/paymos/checkout/", post_data)
        assert resp_bad_url.status_code == 502


def test_webhook_view_e2e_size_cap_auth_and_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    received_events: list[dict[str, Any]] = []

    def listener(sender: Any, event_id: Any, event_type: Any, payload: Any, request: Any, **kwargs: Any) -> None:
        received_events.append(
            {
                "sender": sender,
                "event_id": event_id,
                "event_type": event_type,
                "payload": payload,
                "path": request.path,
            }
        )

    paymos_webhook_verified.connect(listener)
    try:
        # Freeze clock in PaymosWebhookView to match canonical contract.json vector timestamp 1700000000
        monkeypatch.setattr(PaymosWebhookView, "now_seconds", 1700000000)

        client = Client(enforce_csrf_checks=True)

        # GET -> 405
        resp_get = client.get("/paymos/webhook/")
        assert resp_get.status_code == 405
        assert resp_get["Allow"] == "POST"

        canonical_body = (
            b'{"event_id":"evt_123","event_type":"invoice.paid","version":1,'
            b'"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
        )
        canonical_header = (
            "t=1700000000,"
            "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
            "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
        )

        # 1. Missing secret -> 401 without leaking internal config reason
        with override_settings(PAYMOS_WEBHOOK_SECRET=""):
            resp_no_secret = client.post(
                "/paymos/webhook/",
                data=canonical_body,
                content_type="application/json",
                HTTP_X_WEBHOOK_SIGNATURE=canonical_header,
            )
            assert resp_no_secret.status_code == 401
            assert resp_no_secret.json()["error"]["code"] == "invalid_signature"
            assert "empty_secret" not in resp_no_secret.content.decode("utf-8")
            assert len(received_events) == 0

        with override_settings(PAYMOS_WEBHOOK_SECRET="whsec_test_secret"):
            # 2. Oversized body (> 1 MiB) -> 413
            oversized = b"{" + b" " * (1_048_577) + b"}"
            resp_big = client.post(
                "/paymos/webhook/",
                data=oversized,
                content_type="application/json",
                HTTP_X_WEBHOOK_SIGNATURE=canonical_header,
            )
            assert resp_big.status_code == 413
            assert len(received_events) == 0

            # 3. Bad signature -> 401
            resp_bad = client.post(
                "/paymos/webhook/",
                data=canonical_body,
                content_type="application/json",
                HTTP_X_WEBHOOK_SIGNATURE="t=1700000000,v1=" + "0" * 64,
            )
            assert resp_bad.status_code == 401
            assert len(received_events) == 0

            # 4. Stale timestamp (> 300s old) -> 401
            stale_header = build_webhook_signature_header("whsec_test_secret", 1699999000, canonical_body)
            resp_stale = client.post(
                "/paymos/webhook/",
                data=canonical_body,
                content_type="application/json",
                HTTP_X_WEBHOOK_SIGNATURE=stale_header,
            )
            assert resp_stale.status_code == 401
            assert len(received_events) == 0

            # 5. Valid dual-v1 canonical webhook -> 200 {"received": true} + signal fired!
            resp_ok = client.post(
                "/paymos/webhook/",
                data=canonical_body,
                content_type="application/json",
                HTTP_X_WEBHOOK_SIGNATURE=canonical_header,
            )
            assert resp_ok.status_code == 200
            assert resp_ok.json() == {"received": True}
            assert len(received_events) == 1
            assert received_events[0]["event_id"] == "evt_123"
            assert received_events[0]["event_type"] == "invoice.paid"
            assert received_events[0]["payload"]["data"]["invoice_id"] == "inv_123"
            assert received_events[0]["path"] == "/paymos/webhook/"
    finally:
        paymos_webhook_verified.disconnect(listener)


def test_checkout_cross_site_replay_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """P1-1 regression: signed checkout button from Site A must not replay to Site B."""
    shared_secret = "sk_shared_multi_site_secret"
    outbound_calls: list[dict[str, Any]] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        outbound_calls.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            201,
            json={"invoice_id": "inv_site_a", "payment_url": "https://pay.paymos.io/i/inv_site_a"},
        )

    def patched_get_client(self: PaymosCheckoutView, request: Any, config: Any) -> PaymosClient:
        return PaymosClient(
            api_key=config.api_key,
            api_secret=config.api_secret,
            project_id=config.project_id,
            base_url=config.base_url,
            timeout_seconds=float(config.timeout_seconds),
            transport=httpx.MockTransport(mock_handler),
        )

    monkeypatch.setattr(PaymosCheckoutView, "get_client", patched_get_client)

    root_page = Page.objects.filter(depth=2).first() or Page.objects.first()
    assert root_page is not None

    site_a = Site.objects.get(is_default_site=True)
    site_a.hostname = "site-a.example.com"
    site_a.save()

    site_b = Site.objects.create(
        hostname="site-b.example.com",
        port=80,
        site_name="Site B",
        root_page=root_page,
        is_default_site=False,
    )

    PaymosSettings.objects.create(
        site=site_a,
        api_key="pk_live_site_a",
        api_secret="",
        project_id="prj_site_a",
    )
    settings_b = PaymosSettings.objects.create(
        site=site_b,
        api_key="pk_live_site_b",
        api_secret="",
        project_id="prj_site_b",
    )

    block = PaymosPaymentBlock()
    block_val = block.to_python(
        {
            "amount": "25.00",
            "currency": "USD",
            "network": "",
            "description": "Site A Item",
            "order_id_prefix": "sitea",
            "button_label": "Pay $25",
        }
    )

    rf = RequestFactory()
    req_a = rf.get("/", HTTP_HOST="site-a.example.com")

    with override_settings(PAYMOS_API_SECRET=shared_secret):
        html_a = block.render(block_val, context={"request": req_a})
        hidden_a = _extract_hidden_inputs(html_a)
        assert "paymos_sig" in hidden_a
        assert "site_id" not in hidden_a
        assert "project_id" not in hidden_a

        client_b = Client(enforce_csrf_checks=True)
        csrf_b = client_b.get("/cms/login/", HTTP_HOST="site-b.example.com").cookies["csrftoken"].value

        # Replay Site A button onto Site B (different site_id & project_id) -> 403!
        replay_payload = {
            **hidden_a,
            "csrfmiddlewaretoken": csrf_b,
        }
        resp_replay_b = client_b.post("/paymos/checkout/", replay_payload, HTTP_HOST="site-b.example.com")
        assert resp_replay_b.status_code == 403
        assert len(outbound_calls) == 0

        # Even if Site B shares the exact same project_id, site_id binding still blocks replay -> 403!
        settings_b.project_id = "prj_site_a"
        settings_b.save()
        resp_replay_same_project = client_b.post(
            "/paymos/checkout/",
            replay_payload,
            HTTP_HOST="site-b.example.com",
        )
        assert resp_replay_same_project.status_code == 403
        assert len(outbound_calls) == 0

        # Submitting to the original Site A succeeds with 303 redirect!
        client_a = Client(enforce_csrf_checks=True)
        csrf_a = client_a.get("/cms/login/", HTTP_HOST="site-a.example.com").cookies["csrftoken"].value
        resp_a = client_a.post(
            "/paymos/checkout/",
            {**hidden_a, "csrfmiddlewaretoken": csrf_a},
            HTTP_HOST="site-a.example.com",
        )
        assert resp_a.status_code == 303
        assert resp_a["Location"] == "https://pay.paymos.io/i/inv_site_a"
        assert len(outbound_calls) == 1
        assert outbound_calls[0]["project_id"] == "prj_site_a"


def test_payment_block_csrf_context_variants() -> None:
    """P1-3 regression: RequestContext works; missing CSRF fails closed; NOTPROVIDED is replaced."""
    block = PaymosPaymentBlock()
    value = block.to_python(
        {
            "amount": "15.00",
            "currency": "USD",
            "network": "",
            "description": "CSRF Variant Test",
            "order_id_prefix": "csrf",
            "button_label": "Pay $15",
        }
    )
    rf = RequestFactory()
    req = rf.get("/")

    with override_settings(
        PAYMOS_API_KEY="pk_test_csrf",
        PAYMOS_API_SECRET="sk_test_csrf_secret",
        PAYMOS_PROJECT_ID="prj_csrf",
    ):
        # 1. context=None -> fail closed (no <form>, disabled fallback)
        html_none = block.render(value, context=None)
        assert "<form" not in html_none
        assert "disabled" in html_none
        assert "paymos_sig" not in html_none

        # 2. context={} -> fail closed (no <form>, disabled fallback)
        html_empty = block.render(value, context={})
        assert "<form" not in html_empty
        assert "disabled" in html_empty
        assert "paymos_sig" not in html_empty

        # 3. context={"request": req, "csrf_token": "NOTPROVIDED"} -> replaced with real token
        html_notprovided = block.render(value, context={"request": req, "csrf_token": "NOTPROVIDED"})
        assert "<form" in html_notprovided
        assert "NOTPROVIDED" not in html_notprovided
        assert 'name="csrfmiddlewaretoken"' in html_notprovided

        # 4. Real Django RequestContext (not a collections.abc.Mapping!) -> works via render(), get_context(), and {% include_block %}
        req_context = RequestContext(req)
        ctx_dict = block.get_context(value, parent_context=req_context)
        assert ctx_dict["paymos_ready"] is True
        assert ctx_dict["csrf_token"] and str(ctx_dict["csrf_token"]) != "NOTPROVIDED"

        html_req_ctx = block.render(value, context=req_context)
        assert "<form" in html_req_ctx
        assert "NOTPROVIDED" not in html_req_ctx
        assert 'name="csrfmiddlewaretoken"' in html_req_ctx
        assert 'name="paymos_sig"' in html_req_ctx

        tpl = Template("{% load wagtailcore_tags %}{% include_block payment_block %}")
        html_include_block = tpl.render(RequestContext(req, {"payment_block": value}))
        assert "<form" in html_include_block
        assert "NOTPROVIDED" not in html_include_block
        assert 'name="csrfmiddlewaretoken"' in html_include_block
        assert 'name="paymos_sig"' in html_include_block


def test_webhook_bounded_stream_reading_without_content_length(monkeypatch: pytest.MonkeyPatch) -> None:
    """P2-1 regression: chunked streams without Content-Length stop reading once max_body_bytes is exceeded."""
    monkeypatch.setattr(PaymosWebhookView, "now_seconds", 1700000000)

    class BoundedProbeStream:
        def __init__(self, data: bytes) -> None:
            self._buf = io.BytesIO(data)
            self.bytes_read = 0

        def read(self, size: int = -1) -> bytes:
            chunk = self._buf.read(size)
            self.bytes_read += len(chunk)
            return chunk

    class StreamedRequest(HttpRequest):
        def __init__(self, stream: Any, sig_header: str) -> None:
            super().__init__()
            self.method = "POST"
            self.path = "/paymos/webhook/"
            self.META = {
                "REQUEST_METHOD": "POST",
                "CONTENT_TYPE": "application/json",
                "HTTP_X_WEBHOOK_SIGNATURE": sig_header,
            }
            self._stream = stream

        def read(self, *args: Any, **kwargs: Any) -> bytes:
            self._read_started = True
            return self._stream.read(*args, **kwargs)

    # 1. Oversized chunked body (1 MiB stream vs 1024-byte cap) must short-circuit with 413!
    huge_stream = BoundedProbeStream(b"x" * (1024 * 1024))
    req_huge = StreamedRequest(huge_stream, "t=1700000000,v1=" + "a" * 64)
    view_small_cap = PaymosWebhookView.as_view(webhook_secret="whsec_stream", max_body_bytes=1024)
    resp_413 = view_small_cap(req_huge)
    assert resp_413.status_code == 413
    assert huge_stream.bytes_read <= 1025

    # 2. Valid chunked stream <= max_bytes caches request._body so signal receivers can read request.body.
    valid_body = b'{"event_id":"evt_stream_1","event_type":"invoice.paid","data":{"invoice_id":"inv_s1"}}'
    sig = build_webhook_signature_header("whsec_stream", 1700000000, valid_body)
    valid_stream = BoundedProbeStream(valid_body)
    req_valid = StreamedRequest(valid_stream, sig)

    receiver_seen_body: list[bytes] = []

    def receiver(sender: Any, request: HttpRequest, **kwargs: Any) -> None:
        # Must not raise RawPostDataException!
        receiver_seen_body.append(request.body)

    paymos_webhook_verified.connect(receiver)
    try:
        resp_200 = view_small_cap(req_valid)
        assert resp_200.status_code == 200
        assert receiver_seen_body == [valid_body]
    finally:
        paymos_webhook_verified.disconnect(receiver)

    # 3. UnreadablePostError during chunked read returns HTTP 400 cleanly.
    class FailingStream:
        def read(self, size: int = -1) -> bytes:
            raise UnreadablePostError("Client disconnected mid-stream")

    req_err = StreamedRequest(FailingStream(), sig)
    resp_400 = view_small_cap(req_err)
    assert resp_400.status_code == 400


def test_webhook_401_does_not_leak_internal_config_reasons(monkeypatch: pytest.MonkeyPatch) -> None:
    """P2-2 regression: internal config failures map to generic 'invalid_signature' in HTTP 401."""
    monkeypatch.setattr(PaymosWebhookView, "now_seconds", 1700000000)
    rf = RequestFactory()
    body = b'{"event_id":"evt_cfg","event_type":"invoice.paid"}'
    sig = build_webhook_signature_header("whsec_any", 1700000000, body)

    for view_kwargs in [
        {"webhook_secret": ""},
        {"webhook_secret": "   "},
        {"webhook_secret": "whsec_any", "tolerance_seconds": -5},
    ]:
        req = rf.post(
            "/paymos/webhook/",
            data=body,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
        resp = PaymosWebhookView.as_view(**view_kwargs)(req)
        assert resp.status_code == 401
        data = json.loads(resp.content.decode("utf-8"))
        assert data["error"]["code"] == "invalid_signature"
        raw_text = resp.content.decode("utf-8")
        for forbidden in ("empty_secret", "invalid_secret", "invalid_tolerance", "invalid_timestamp"):
            assert forbidden not in raw_text


def test_conf_non_ascii_digit_falls_back_safely() -> None:
    """P2-4 regression: Unicode superscript/non-ASCII digits in settings never crash int()."""
    site = Site.objects.get(is_default_site=True)
    with override_settings(
        PAYMOS_TIMEOUT_SECONDS="²",
        PAYMOS_WEBHOOK_TOLERANCE_SECONDS="٣٠٠",
        PAYMOS_MAX_WEBHOOK_BODY_BYTES="²",
    ):
        cfg = resolve_paymos_config(site=site)
        assert cfg.timeout_seconds == 15
        assert cfg.webhook_tolerance_seconds == 300
        assert cfg.max_webhook_body_bytes == 1_048_576

