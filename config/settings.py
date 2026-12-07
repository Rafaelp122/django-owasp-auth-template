from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def _env_bool(name: str, *, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    msg = f"Invalid boolean value {raw!r} for environment variable '{name}'; expected true/false."
    raise ValueError(msg)


def validate_production_settings(
    *,
    environment: str,
    secret_key: str,
    cookie_secure: bool,
) -> None:
    """Fail fast on insecure settings outside local development."""
    if environment == "development":
        return
    secret_bytes = len(secret_key.encode("utf-8"))
    if secret_bytes < 32:
        msg = (
            f"SECRET_KEY has {secret_bytes} bytes in environment '{environment}'; "
            "expected at least 32 UTF-8 bytes outside development."
        )
        raise ValueError(msg)
    if not cookie_secure:
        msg = (
            f"COOKIE_SECURE={cookie_secure!r} in environment '{environment}'; "
            "expected True outside development."
        )
        raise ValueError(msg)


def _parse_database_url(url: str) -> dict[str, object]:
    parsed = urlparse(url)
    if parsed.scheme not in {"postgres", "postgresql"}:
        msg = f"Unsupported DATABASE_URL scheme {parsed.scheme!r}; expected 'postgresql'."
        raise ValueError(msg)
    return {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": parsed.path.lstrip("/") or "auth_db",
        "USER": parsed.username or "auth_user",
        "PASSWORD": parsed.password or "auth_pass",
        "HOST": parsed.hostname or "localhost",
        "PORT": str(parsed.port or 5435),
        "CONN_MAX_AGE": int(os.getenv("DB_CONN_MAX_AGE", "60")),
        "CONN_HEALTH_CHECKS": True,
    }


_load_dotenv(BASE_DIR / ".env")

ENVIRONMENT = (os.getenv("DJANGO_ENV") or os.getenv("ENVIRONMENT") or "development").strip().lower()
_IS_DEV = ENVIRONMENT == "development"

DEBUG = _env_bool("DEBUG", default=_IS_DEV) if _IS_DEV else False
SECRET_KEY = os.getenv(
    "SECRET_KEY",
    "dev-only-insecure-secret-key-change-me-at-least-50-bytes-long",
)
COOKIE_SECURE = _env_bool("COOKIE_SECURE", default=not _IS_DEV)

validate_production_settings(
    environment=ENVIRONMENT,
    secret_key=SECRET_KEY,
    cookie_secure=COOKIE_SECURE,
)

_default_hosts = "localhost,127.0.0.1,testserver" if _IS_DEV else ""
ALLOWED_HOSTS = [
    host.strip() for host in os.getenv("ALLOWED_HOSTS", _default_hosts).split(",") if host.strip()
]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "apps.accounts",
    "apps.items",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "config.middleware.RequestLoggingMiddleware",
    "config.middleware.AuthNoStoreMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://auth_user:auth_pass@localhost:5435/auth_db",
)
DATABASES = {"default": _parse_database_url(DATABASE_URL)}

VALKEY_URL = os.getenv("VALKEY_URL", "redis://localhost:6382/0")
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": VALKEY_URL,
    }
}

AUTH_USER_MODEL = "accounts.User"

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "apps.accounts.validators.Utf8ByteLengthPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

SESSION_ENGINE = "django.contrib.sessions.backends.cache"
SESSION_CACHE_ALIAS = "default"
SESSION_COOKIE_NAME = os.getenv("SESSION_COOKIE_NAME", "sessionid")
SESSION_COOKIE_AGE = int(os.getenv("SESSION_TTL_SECONDS", "3600"))
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = COOKIE_SECURE

CSRF_COOKIE_SECURE = COOKIE_SECURE
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_FAILURE_VIEW = "config.errors.csrf_failure_view"

SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
SECURE_REFERRER_POLICY = "no-referrer"
SECURE_SSL_REDIRECT = _env_bool("SECURE_SSL_REDIRECT", default=not _IS_DEV)
SECURE_HSTS_SECONDS = int(os.getenv("SECURE_HSTS_SECONDS", "31536000" if not _IS_DEV else "0"))
SECURE_HSTS_INCLUDE_SUBDOMAINS = not _IS_DEV
SECURE_HSTS_PRELOAD = not _IS_DEV

AUTH_RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
AUTH_RATE_LIMIT_IP_MAX = int(os.getenv("RATE_LIMIT_IP_MAX", "20"))
AUTH_RATE_LIMIT_LOGIN_MAX = int(os.getenv("RATE_LIMIT_LOGIN_MAX", "10"))
AUTH_LOCKOUT_THRESHOLD = int(os.getenv("LOCKOUT_THRESHOLD", "5"))
AUTH_LOCKOUT_DURATION_SECONDS = int(os.getenv("LOCKOUT_DURATION_SECONDS", "900"))
TRUST_PROXY_HEADERS = _env_bool("TRUST_PROXY_HEADERS", default=False)

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
DJANGO_LOG_LEVEL = os.getenv("DJANGO_LOG_LEVEL", "WARNING").upper()

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "json": {
            "()": "config.logging.JsonFormatter",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "json",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": LOG_LEVEL,
    },
    "loggers": {
        "django": {
            "level": DJANGO_LOG_LEVEL,
        },
        "django.request": {
            "level": DJANGO_LOG_LEVEL,
        },
        "apps": {
            "level": LOG_LEVEL,
        },
        "config": {
            "level": LOG_LEVEL,
        },
    },
}
