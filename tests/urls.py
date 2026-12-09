"""URL configuration for wagtail-paymos tests."""

from __future__ import annotations

from django.urls import include, path
from wagtail import urls as wagtail_urls
from wagtail.admin import urls as wagtailadmin_urls

urlpatterns = [
    path("cms/", include(wagtailadmin_urls)),
    path("paymos/", include("wagtail_paymos.urls")),
    path("", include(wagtail_urls)),
]
