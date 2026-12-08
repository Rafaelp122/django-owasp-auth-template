from django.contrib import admin
from django.urls import path
from ninja import NinjaAPI

from apps.accounts.api import admin_router, auth_router, csrf_router
from apps.accounts.auth import session_auth
from apps.items.api import items_router
from config.errors import register_exception_handlers

api = NinjaAPI(
    title="Django OWASP Auth Template",
    version="0.1.0",
    auth=session_auth,
)
register_exception_handlers(api)

api.add_router("/csrf", csrf_router)
api.add_router("/auth", auth_router)
api.add_router("/admin", admin_router)
api.add_router("/items", items_router)

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/v1/", api.urls),
]
