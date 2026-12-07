from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from django.conf import settings
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.hashers import make_password
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError, transaction
from django.middleware.csrf import get_token

from apps.accounts.domain import (
    MAX_PASSWORD_BYTES,
    hash_identifier,
    normalize_email,
    validate_password_policy,
)
from apps.accounts.models import Role, User
from apps.accounts.ratelimit import (
    check_account_lockout,
    check_rate_limit,
    clear_login_failures,
    extract_client_ip,
    get_valkey_client,
    record_login_failure,
)
from config.errors import AuthError, ValidationDomainError

if TYPE_CHECKING:
    from django.http import HttpRequest

logger = logging.getLogger(__name__)

_SAFE_PASSWORD_ERROR_CODES = frozenset(
    {
        "password_length_bounds",
        "password_too_short",
        "password_too_common",
        "password_entirely_numeric",
        "password_too_similar",
    }
)


def _validate_django_password(raw_password: str, *, user: User | None = None) -> None:
    try:
        validate_password(raw_password, user=user)
    except DjangoValidationError as exc:
        error_codes = [err.code or "invalid" for err in exc.error_list]
        public_messages = [
            str(err.message) for err in exc.error_list if err.code in _SAFE_PASSWORD_ERROR_CODES
        ]
        public_detail = (
            " ".join(public_messages)
            if public_messages
            else "Password does not meet security requirements."
        )
        logger.warning(
            "Password rejected by Django validators",
            extra={
                "event": "auth.password_validation_failed",
                "user_id": str(user.id) if user is not None else None,
                "error_codes": error_codes,
            },
        )
        msg = f"Password rejected by Django validators ({error_codes}): {exc.messages!r}."
        raise ValidationDomainError(msg, public_detail=public_detail) from exc


def register_user(request: HttpRequest, *, email: str, password: str) -> None:
    """Register a user with IP rate limiting, Argon2id pre-hash, and anti-enumeration."""
    valkey = get_valkey_client()
    client_ip = extract_client_ip(request)
    check_rate_limit(
        valkey,
        f"auth:rl:register:{client_ip}",
        limit=settings.AUTH_RATE_LIMIT_IP_MAX,
        window_seconds=settings.AUTH_RATE_LIMIT_WINDOW_SECONDS,
    )

    normalized_email = normalize_email(email)
    email_hash = hash_identifier(normalized_email)
    validate_password_policy(password)
    _validate_django_password(password)

    # Pre-hash with Argon2id before DB write so duplicate-email signups match timing.
    pw_hash = make_password(password)
    try:
        with transaction.atomic():
            user = User.objects.create(email=normalized_email, password=pw_hash, role=Role.USER)
    except IntegrityError:
        logger.info(
            "Duplicate user registration accepted",
            extra={
                "event": "auth.register.accepted",
                "email_hash": email_hash,
                "duplicate": True,
            },
        )
        return

    logger.info(
        "User registration accepted",
        extra={
            "event": "auth.register.accepted",
            "user_id": str(user.id),
            "email_hash": email_hash,
            "duplicate": False,
        },
    )


def login_user(request: HttpRequest, *, email: str, password: str) -> User:
    """Authenticate credentials with rate limiting, lockout, timing safety, and session rotation."""
    valkey = get_valkey_client()
    client_ip = extract_client_ip(request)

    check_rate_limit(
        valkey,
        f"auth:rl:login:ip:{client_ip}",
        limit=settings.AUTH_RATE_LIMIT_IP_MAX,
        window_seconds=settings.AUTH_RATE_LIMIT_WINDOW_SECONDS,
    )

    normalized_email = normalize_email(email)
    email_hash = hash_identifier(normalized_email)

    check_rate_limit(
        valkey,
        f"auth:rl:login:{client_ip}:{email_hash}",
        limit=settings.AUTH_RATE_LIMIT_LOGIN_MAX,
        window_seconds=settings.AUTH_RATE_LIMIT_WINDOW_SECONDS,
    )

    check_account_lockout(valkey, email_hash)

    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        # Reject oversized passwords before Argon2id to prevent CPU DoS.
        logger.warning(
            "Login failed: password exceeded maximum UTF-8 byte length",
            extra={
                "event": "auth.login.failed",
                "email_hash": email_hash,
                "reason": "password_exceeds_max_bytes",
            },
        )
        msg = f"Login password exceeded {MAX_PASSWORD_BYTES} bytes for account '{email_hash}'."
        raise AuthError(msg)

    user = authenticate(request, username=normalized_email, password=password)
    if not isinstance(user, User) or not user.is_active:
        record_login_failure(
            valkey,
            email_hash,
            threshold=settings.AUTH_LOCKOUT_THRESHOLD,
            duration_seconds=settings.AUTH_LOCKOUT_DURATION_SECONDS,
        )
        logger.warning(
            "Login failed: invalid credentials",
            extra={
                "event": "auth.login.failed",
                "email_hash": email_hash,
                "reason": "invalid_credentials",
            },
        )
        msg = f"Invalid credentials for account '{email_hash}'."
        raise AuthError(msg)

    clear_login_failures(valkey, email_hash)
    login(request, user)
    request.session.cycle_key()
    request.session["session_version"] = user.session_version
    get_token(request)
    logger.info(
        "User login succeeded",
        extra={
            "event": "auth.login.succeeded",
            "user_id": str(user.id),
            "email_hash": email_hash,
        },
    )
    return user


def logout_user(request: HttpRequest) -> None:
    """Revoke only the caller's current Django session."""
    user = getattr(request, "user", None)
    user_id = str(user.id) if isinstance(user, User) and user.is_authenticated else None
    logout(request)
    logger.info(
        "User logged out",
        extra={
            "event": "auth.logout",
            "user_id": user_id,
        },
    )


def logout_all_sessions(request: HttpRequest, *, user: User) -> None:
    """Bump session_version and revoke current session to invalidate all sessions."""
    new_version = user.bump_session_version()
    logout(request)
    logger.info(
        "All user sessions revoked",
        extra={
            "event": "auth.logout_all",
            "user_id": str(user.id),
            "session_version": new_version,
        },
    )


def change_password(
    request: HttpRequest,
    *,
    user: User,
    current_password: str,
    new_password: str,
) -> None:
    """Rate-limit password checks, verify current password, and invalidate other sessions."""
    valkey = get_valkey_client()
    client_ip = extract_client_ip(request)
    check_rate_limit(
        valkey,
        f"auth:rl:pwd:{user.id}:{client_ip}",
        limit=settings.AUTH_RATE_LIMIT_LOGIN_MAX,
        window_seconds=settings.AUTH_RATE_LIMIT_WINDOW_SECONDS,
    )

    if len(current_password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        logger.warning(
            "Password change failed: current password exceeded maximum UTF-8 byte length",
            extra={
                "event": "auth.password_change_failed",
                "user_id": str(user.id),
            },
        )
        msg = f"Current password exceeded {MAX_PASSWORD_BYTES} bytes for user {user.id}."
        raise AuthError(msg, public_detail="Current password is incorrect.")

    if not user.check_password(current_password):
        logger.warning(
            "Password change failed: incorrect current password",
            extra={
                "event": "auth.password_change_failed",
                "user_id": str(user.id),
            },
        )
        msg = f"Incorrect current password for user {user.id}."
        raise AuthError(msg, public_detail="Current password is incorrect.")

    validate_password_policy(new_password)
    _validate_django_password(new_password, user=user)

    with transaction.atomic():
        user.set_password(new_password)
        user.session_version += 1
        user.save(update_fields=["password", "session_version", "updated_at"])

    update_session_auth_hash(request, user)
    request.session["session_version"] = user.session_version
    request.session.cycle_key()
    logger.info(
        "User password changed",
        extra={
            "event": "auth.password_changed",
            "user_id": str(user.id),
            "session_version": user.session_version,
        },
    )


def list_users(*, limit: int = 20, offset: int = 0) -> list[User]:
    """List users with bounded pagination ordered by creation timestamp (admin only)."""
    return list(User.objects.order_by("created_at")[offset : offset + limit])
