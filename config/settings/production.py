from __future__ import annotations

import os

from .base import *

DEBUG = False
SECRET_KEY = os.getenv("SECRET_KEY", "")
COOKIE_SECURE = env_bool("COOKIE_SECURE", default=True)
SESSION_COOKIE_SECURE = COOKIE_SECURE
CSRF_COOKIE_SECURE = COOKIE_SECURE

ALLOWED_HOSTS = [host.strip() for host in os.getenv("ALLOWED_HOSTS", "").split(",") if host.strip()]

validate_production_settings(
    environment="production",
    secret_key=SECRET_KEY,
    cookie_secure=COOKIE_SECURE,
    allowed_hosts=ALLOWED_HOSTS,
)

SECURE_SSL_REDIRECT = env_bool("SECURE_SSL_REDIRECT", default=True)
SECURE_HSTS_SECONDS = int(os.getenv("SECURE_HSTS_SECONDS", "31536000"))
SECURE_HSTS_INCLUDE_SUBDOMAINS = env_bool("SECURE_HSTS_INCLUDE_SUBDOMAINS", default=True)
SECURE_HSTS_PRELOAD = env_bool("SECURE_HSTS_PRELOAD", default=True)
