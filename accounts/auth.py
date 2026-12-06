from __future__ import annotations

from typing import TYPE_CHECKING

from ninja.security import SessionAuth

from accounts.models import User
from config.errors import AuthError, ForbiddenError

if TYPE_CHECKING:
    from django.http import HttpRequest


class SessionVersionAuth(SessionAuth):
    """Django session + CSRF auth verifying active user and matching session_version."""

    def __init__(self) -> None:
        super().__init__(csrf=True)

    def authenticate(self, request: HttpRequest, key: str | None) -> User | None:
        _ = key
        user = request.user
        if not isinstance(user, User) or not user.is_authenticated or not user.is_active:
            return None
        session_version = request.session.get("session_version")
        if session_version != user.session_version:
            request.session.flush()
            return None
        return user


session_auth = SessionVersionAuth()


def current_user(request: HttpRequest) -> User:
    """Return the authenticated User attached by SessionVersionAuth."""
    user = getattr(request, "auth", None)
    if isinstance(user, User) and user.is_authenticated and user.is_active:
        return user
    raise AuthError(
        "Authenticated user missing on request.",
        public_detail="Authentication required.",
    )


def require_admin(request: HttpRequest) -> User:
    """Ensure the authenticated user holds ADMIN privileges (OWASP API5 BFLA)."""
    user = current_user(request)
    if not user.is_admin:
        msg = f"User {user.id} with role '{user.role}' attempted admin operation; expected 'admin'."
        raise ForbiddenError(msg)
    return user
