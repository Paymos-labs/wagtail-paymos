"""URL patterns for wagtail-paymos checkout and webhook endpoints."""

from __future__ import annotations

from django.urls import path

from .views import PaymosCheckoutView, PaymosWebhookView

app_name = "wagtail_paymos"

urlpatterns = [
    path("checkout/", PaymosCheckoutView.as_view(), name="checkout"),
    path("webhook/", PaymosWebhookView.as_view(), name="webhook"),
]
