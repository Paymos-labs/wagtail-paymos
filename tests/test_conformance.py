"""Canonical Paymos SDK conformance tests (all 20 signing & dual-v1 webhook vectors)
plus CheckoutSigner tamper protection and line-break normalization tests.
"""

from __future__ import annotations

import json
import pathlib
import re

import pytest

from wagtail_paymos.constants import USER_AGENT
from wagtail_paymos.signing import (
    CheckoutSigner,
    WebhookPayloadError,
    WebhookVerificationError,
    WebhookVerifier,
    build_webhook_signature_header,
    canonicalize_query,
    parse_webhook_signature_header,
    sha256_hex,
    sign_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

# ---------------------------------------------------------------------------
# 1. Canonical API Request Signing Vectors (3 vectors from contract.json)
# ---------------------------------------------------------------------------


def test_user_agent_matches_contract_prefix() -> None:
    expected_prefix = "paymos-"
    contract_path = pathlib.Path(__file__).resolve().parents[2] / "sdk-conformance" / "contract.json"
    if contract_path.is_file():
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
        expected_prefix = contract["user_agent_prefix"]
    assert USER_AGENT.startswith(expected_prefix)
    assert re.fullmatch(r"paymos-wagtail/\d+\.\d+\.\d+", USER_AGENT)


def test_vector_01_post_signing() -> None:
    signed = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="POST",
        path="/v1/invoices",
        query="",
        body='{"amount":"10.00"}',
    )
    assert signed.body_hash == "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.headers["Authorization"] == signed.authorization
    assert signed.headers["X-Request-Timestamp"] == "1700000000"


def test_vector_02_post_empty_body_signing() -> None:
    assert sha256_hex("") == ""
    assert sha256_hex(b"") == ""
    assert sha256_hex(None) == ""
    signed = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="POST",
        path="/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
        query="",
        body="",
    )
    assert signed.body_hash == ""
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="


def test_vector_03_get_query_signing() -> None:
    canonical = canonicalize_query(
        {"status": ["paid_over", "paid"], "project_id": "prj/a", "limit": 50}
    )
    assert canonical == "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
    signed = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="GET",
        path="/v1/invoices",
        query=canonical,
        body="",
    )
    assert signed.body_hash == ""
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="


# ---------------------------------------------------------------------------
# 2. Canonical Dual-v1 Webhook Vector (Vector #4 from contract.json)
# ---------------------------------------------------------------------------


def test_vector_04_dual_v1_webhook_rotation() -> None:
    raw_body = (
        '{"event_id":"evt_123","event_type":"invoice.paid","version":1,'
        '"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    )
    header = (
        "t=1700000000,"
        "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
        "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    )
    assert WebhookVerifier.verify(
        raw_body.encode("utf-8"),
        header,
        "whsec_test_secret",
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    event = WebhookVerifier.construct_event(
        raw_body.encode("utf-8"),
        header,
        "whsec_test_secret",
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"
    assert event["data"]["invoice_id"] == "inv_123"

    detailed = verify_webhook_signature_detailed(
        raw_body.encode("utf-8"),
        header,
        "whsec_test_secret",
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    assert detailed.valid is True
    assert detailed.matched_index == 1
    assert detailed.signature_count == 2


# ---------------------------------------------------------------------------
# 3. All 16 Canonical TON Schema-1/2 Webhook Vectors (Vectors #5..#20)
# ---------------------------------------------------------------------------

TON_WEBHOOK_VECTORS: list[tuple[str, str, str, str, int, list[tuple[tuple[str, ...], object]]]] = [
    (
        "invoice_raw",
        "evt_invoice_raw",
        "invoice.paid",
        "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
        1,
        [
            (("payment", "address"), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("payment", "contract_address"), "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (("payment", "expected"), "10.50"),
            (("payment", "network"), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "withdrawal_raw",
        "evt_withdrawal_raw",
        "withdrawal.completed",
        "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
        1,
        [
            (("destination_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("amount",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "refund_raw",
        "evt_refund_raw",
        "withdrawal.completed",
        "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
        1,
        [
            (("destination_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("first_sender",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("amount",), "10.50"),
            (("invoice_id",), "inv_1"),
            (("mode",), "overpayment"),
            (("is_final",), True),
        ],
    ),
    (
        "channel_deposit_raw",
        "evt_channel_deposit_raw",
        "payment_channel.deposit.confirmed",
        "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
        1,
        [
            (("contract_address",), "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (("source_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("gross",), "10.50"),
            (("network",), "TON"),
        ],
    ),
    (
        "invoice_friendly",
        "evt_invoice_friendly",
        "invoice.paid",
        "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
        1,
        [
            (("payment", "address"), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("payment", "contract_address"), "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (("payment", "expected"), "10.50"),
        ],
    ),
    (
        "withdrawal_friendly",
        "evt_withdrawal_friendly",
        "withdrawal.completed",
        "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
        1,
        [
            (("destination_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("amount",), "10.50"),
        ],
    ),
    (
        "refund_friendly",
        "evt_refund_friendly",
        "withdrawal.completed",
        "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
        1,
        [
            (("destination_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("type",), "refund"),
            (("project_id",), "prj_1"),
        ],
    ),
    (
        "channel_deposit_friendly",
        "evt_channel_deposit_friendly",
        "payment_channel.deposit.confirmed",
        "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
        1,
        [
            (("contract_address",), "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (("source_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
        ],
    ),
    (
        "invoice_v1",
        "evt_invoice_v1",
        "invoice.paid",
        "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
        1,
        [(("payment", "address"), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e")],
    ),
    (
        "withdrawal_v1",
        "evt_withdrawal_v1",
        "withdrawal.completed",
        "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
        1,
        [(("destination_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e")],
    ),
    (
        "refund_v1",
        "evt_refund_v1",
        "withdrawal.completed",
        "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
        1,
        [(("type",), "refund"), (("invoice_id",), "inv_1")],
    ),
    (
        "channel_deposit_v1",
        "evt_channel_deposit_v1",
        "payment_channel.deposit.confirmed",
        "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
        1,
        [(("gross",), "10.50"), (("network",), "TON")],
    ),
    (
        "invoice_v2",
        "evt_invoice_v2",
        "invoice.paid",
        "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
        2,
        [(("payment", "address"), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA")],
    ),
    (
        "withdrawal_v2",
        "evt_withdrawal_v2",
        "withdrawal.completed",
        "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
        2,
        [(("destination_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA")],
    ),
    (
        "refund_v2",
        "evt_refund_v2",
        "withdrawal.completed",
        "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
        2,
        [(("type",), "refund"), (("invoice_id",), "inv_1")],
    ),
    (
        "channel_deposit_v2",
        "evt_channel_deposit_v2",
        "payment_channel.deposit.confirmed",
        "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
        2,
        [(("contract_address",), "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs")],
    ),
]

TON_WEBHOOK_RAW_BODIES: dict[str, str] = {
    "invoice_raw": '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    "withdrawal_raw": '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    "refund_raw": '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
    "channel_deposit_raw": '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    "invoice_friendly": '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
    "withdrawal_friendly": '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    "refund_friendly": '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
    "channel_deposit_friendly": '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    "invoice_v1": '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    "withdrawal_v1": '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    "refund_v1": '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    "channel_deposit_v1": '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    "invoice_v2": '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
    "withdrawal_v2": '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    "refund_v2": '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    "channel_deposit_v2": '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
}


@pytest.mark.parametrize(
    ("name", "event_id", "event_type", "header", "version", "assertions"),
    TON_WEBHOOK_VECTORS,
    ids=[v[0] for v in TON_WEBHOOK_VECTORS],
)
def test_ton_webhook_vectors(
    name: str,
    event_id: str,
    event_type: str,
    header: str,
    version: int,
    assertions: list[tuple[tuple[str, ...], object]],
) -> None:
    raw_body = TON_WEBHOOK_RAW_BODIES[name].encode("utf-8")
    event = WebhookVerifier.construct_event(
        raw_body,
        header,
        "whsec_sdk_fixture",
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    assert event["event_id"] == event_id
    assert event["event_type"] == event_type
    assert event["version"] == version
    for path, expected in assertions:
        cur = event["data"]
        for segment in path:
            cur = cur[segment]
        assert cur == expected


# ---------------------------------------------------------------------------
# 4. Webhook Fail-Closed Edge Cases
# ---------------------------------------------------------------------------


def test_webhook_rejects_duplicate_t_and_negative_tolerance() -> None:
    body = b'{"event_id":"evt_1","event_type":"invoice.paid"}'
    sig = build_webhook_signature_header("whsec_live", 1700000000, body)
    dup_header = f"t=1700000000,{sig}"

    assert parse_webhook_signature_header(dup_header) is None
    assert not verify_webhook_signature(body, dup_header, "whsec_live", now_seconds=1700000000)
    assert not verify_webhook_signature(body, sig, "whsec_live", tolerance_seconds=-1, now_seconds=1700000000)
    assert not verify_webhook_signature(body, sig, "", now_seconds=1700000000)
    assert not verify_webhook_signature(body, sig, "   ", now_seconds=1700000000)
    assert not verify_webhook_signature(body, sig, "whsec_live", tolerance_seconds=300, now_seconds=1700000301)
    assert verify_webhook_signature(body, sig, "whsec_live", tolerance_seconds=300, now_seconds=1700000300)


def test_webhook_construct_event_rejects_invalid_payload_after_valid_sig() -> None:
    non_object_body = b"[1,2,3]"
    sig = build_webhook_signature_header("whsec_live", 1700000000, non_object_body)
    with pytest.raises(WebhookPayloadError):
        WebhookVerifier.construct_event(non_object_body, sig, "whsec_live", now_seconds=1700000000)

    with pytest.raises(WebhookVerificationError):
        WebhookVerifier.construct_event(non_object_body, "t=1700000000,v1=bad", "whsec_live", now_seconds=1700000000)


# ---------------------------------------------------------------------------
# 5. CheckoutSigner Domain Separation, Line-Break Normalization & Tamper Tests
# ---------------------------------------------------------------------------


def test_checkout_signer_roundtrip_and_line_break_normalization() -> None:
    fields_lf = {
        "amount": "49.99",
        "currency": "USD",
        "network": "",
        "description": "Pro Plan\nAnnual License",
        "order_id_prefix": "shop",
    }
    sig = CheckoutSigner.sign(fields_lf, "sk_test_checkout_secret")
    assert len(sig) == 64

    # Browser form submission converts \n -> \r\n; verification must still pass.
    fields_crlf = dict(fields_lf, description="Pro Plan\r\nAnnual License")
    fields_cr = dict(fields_lf, description="Pro Plan\rAnnual License")
    assert CheckoutSigner.verify(fields_lf, sig, "sk_test_checkout_secret") is True
    assert CheckoutSigner.verify(fields_crlf, sig, "sk_test_checkout_secret") is True
    assert CheckoutSigner.verify(fields_cr, sig, "sk_test_checkout_secret") is True


def test_checkout_signer_tamper_and_fail_closed() -> None:
    base = {
        "amount": "100.00",
        "currency": "USDT",
        "network": "TRC20",
        "description": "VIP Pass",
        "order_id_prefix": "vip",
        "site_id": "1",
        "project_id": "prj_site_a",
    }
    sig = CheckoutSigner.sign(base, "sk_test_checkout_secret")

    # Tampering with any field (including server-derived site_id/project_id) fails closed.
    for key, tampered in [
        ("amount", "0.01"),
        ("currency", "USDC"),
        ("network", "ERC20"),
        ("description", "VIP Pass Free"),
        ("order_id_prefix", "other"),
        ("site_id", "2"),
        ("project_id", "prj_site_b"),
    ]:
        mutated = dict(base)
        mutated[key] = tampered
        assert CheckoutSigner.verify(mutated, sig, "sk_test_checkout_secret") is False

    # Empty secret, wrong secret, malformed signature fail closed.
    assert CheckoutSigner.verify(base, sig, "") is False
    assert CheckoutSigner.verify(base, sig, "   ") is False
    assert CheckoutSigner.verify(base, sig, None) is False
    assert CheckoutSigner.verify(base, sig, "sk_wrong_secret") is False
    assert CheckoutSigner.verify(base, "not-a-hex-sig", "sk_test_checkout_secret") is False
    assert CheckoutSigner.verify(base, None, "sk_test_checkout_secret") is False

    with pytest.raises(ValueError):
        CheckoutSigner.sign(base, "")
    with pytest.raises(ValueError):
        CheckoutSigner.sign(base, "   ")
