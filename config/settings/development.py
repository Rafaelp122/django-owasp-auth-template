from __future__ import annotations

import os

from .base import *

DEBUG = env_bool("DEBUG", default=True)
SECRET_KEY = os.getenv(
    "SECRET_KEY",
    "dev-only-insecure-secret-key-change-me-at-least-50-bytes-long",
)
ALLOWED_HOSTS = [
    host.strip()
    for host in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1,testserver").split(",")
    if host.strip()
]

COOKIE_SECURE = env_bool("COOKIE_SECURE", default=False)
SESSION_COOKIE_SECURE = COOKIE_SECURE
CSRF_COOKIE_SECURE = COOKIE_SECURE

SECURE_SSL_REDIRECT = False
SECURE_HSTS_SECONDS = 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = False
SECURE_HSTS_PRELOAD = False
