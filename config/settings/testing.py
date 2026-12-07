from __future__ import annotations

import os

from .base import *

# Keep error handlers close to production while keeping local test client over HTTP.
DEBUG = False
SECRET_KEY = os.getenv(
    "SECRET_KEY",
    "test-only-insecure-secret-key-change-me-at-least-50-bytes-long",
)
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]

COOKIE_SECURE = False
SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False

SECURE_SSL_REDIRECT = False
SECURE_HSTS_SECONDS = 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = False
SECURE_HSTS_PRELOAD = False

# Disable persistent DB connections across pytest transaction rollbacks.
DATABASES["default"]["CONN_MAX_AGE"] = 0
