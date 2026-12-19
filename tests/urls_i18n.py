from django.conf.urls.i18n import i18n_patterns
from django.contrib import admin
from django.contrib.admin import AdminSite
from django.urls import path

from .urls import public

ops_site = AdminSite(name="ops")

urlpatterns = [
    path("public/", public),
    path("ops/", ops_site.urls),
    *i18n_patterns(path("secret-admin/", admin.site.urls), prefix_default_language=False),
]
