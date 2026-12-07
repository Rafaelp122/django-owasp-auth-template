from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ninja.security import SessionAuth

from apps.accounts.models import User
from config.errors import AuthError, ForbiddenError

if TYPE_CHECKING:
    from django.http import HttpRequest

logger = logging.getLogger(__name__)


class SessionVersionAuth(SessionAuth):
    """Django session + CSRF auth verifying active user, session_version, and admin role."""

    def __init__(self, *, require_admin: bool = False) -> None:
        super().__init__(csrf=True)
        self.require_admin = require_admin

    def authenticate(self, request: HttpRequest, key: str | None) -> User | None:
        _ = key
        user = request.user
        if not isinstance(user, User) or not user.is_authenticated or not user.is_active:
            return None
        session_version = request.session.get("session_version")
        if session_version != user.session_version:
            logger.warning(
                "Session rejected due to mismatched session_version",
                extra={
                    "event": "auth.session_stale",
                    "user_id": str(user.id),
                },
            )
            request.session.flush()
            return None
        if self.require_admin and not user.is_admin:
            logger.warning(
                "Admin authorization denied",
                extra={
                    "event": "authz.admin_forbidden",
                    "user_id": str(user.id),
                    "role": user.role,
                },
            )
            msg = (
                f"User {user.id} with role '{user.role}' "
                "attempted admin operation; expected 'admin'."
            )
            raise ForbiddenError(msg)
        return user


session_auth = SessionVersionAuth()
admin_session_auth = SessionVersionAuth(require_admin=True)


def current_user(request: HttpRequest) -> User:
    """Return the authenticated User attached by SessionVersionAuth."""
    user = getattr(request, "auth", None)
    if isinstance(user, User) and user.is_authenticated and user.is_active:
        return user
    raise AuthError(
        "Authenticated user missing on request.",
        public_detail="Authentication required.",
    )
