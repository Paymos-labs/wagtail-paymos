"""Django signals emitted by wagtail-paymos."""

from __future__ import annotations

from django.dispatch import Signal

# Sent after X-Webhook-Signature verification and JSON object parsing succeed.
# Keyword arguments:
#   event_id: str | None
#   event_type: str | None
#   payload: dict[str, Any]
#   request: django.http.HttpRequest
#   raw_body: bytes
paymos_webhook_verified = Signal()
