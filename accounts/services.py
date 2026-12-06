from __future__ import annotations

from typing import TYPE_CHECKING

from django.conf import settings
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.hashers import make_password
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError, transaction
from django.middleware.csrf import get_token

from accounts.domain import (
    MAX_PASSWORD_BYTES,
    hash_identifier,
    normalize_email,
    validate_password_policy,
)
from accounts.models import Role, User
from accounts.ratelimit import (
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


def _validate_django_password(raw_password: str, *, user: User | None = None) -> None:
    try:
        validate_password(raw_password, user=user)
    except DjangoValidationError as exc:
        msg = f"Password rejected by Django validators: {exc.messages!r}."
        raise ValidationDomainError(msg, public_detail=" ".join(exc.messages)) from exc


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
    validate_password_policy(password)
    _validate_django_password(password)

    # Pre-hash with Argon2id before DB write so duplicate-email signups match timing.
    pw_hash = make_password(password)
    try:
        with transaction.atomic():
            User.objects.create(email=normalized_email, password=pw_hash, role=Role.USER)
    except IntegrityError:
        pass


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
        msg = f"Invalid credentials for account '{email_hash}'."
        raise AuthError(msg)

    clear_login_failures(valkey, email_hash)
    login(request, user)
    request.session.cycle_key()
    request.session["session_version"] = user.session_version
    get_token(request)
    return user


def logout_user(request: HttpRequest) -> None:
    """Revoke only the caller's current Django session."""
    logout(request)


def logout_all_sessions(request: HttpRequest, *, user: User) -> None:
    """Bump session_version and revoke current session to invalidate all sessions."""
    user.bump_session_version()
    logout(request)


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
        msg = f"Current password exceeded {MAX_PASSWORD_BYTES} bytes for user {user.id}."
        raise AuthError(msg, public_detail="Current password is incorrect.")

    if not user.check_password(current_password):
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


def list_users(*, limit: int = 20, offset: int = 0) -> list[User]:
    """List users with bounded pagination ordered by creation timestamp (admin only)."""
    return list(User.objects.order_by("created_at")[offset : offset + limit])
