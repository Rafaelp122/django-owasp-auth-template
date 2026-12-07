from __future__ import annotations

from uuid import UUID

from django.http import HttpRequest
from django.middleware.csrf import get_token
from ninja import P, QueryEx, Router, Schema, Status
from pydantic import ConfigDict

from apps.accounts import services
from apps.accounts.auth import current_user, require_admin, session_auth


class RegisterIn(Schema):
    model_config = ConfigDict(extra="forbid")

    email: str
    password: str


class LoginIn(Schema):
    model_config = ConfigDict(extra="forbid")

    email: str
    password: str


class ChangePasswordIn(Schema):
    model_config = ConfigDict(extra="forbid")

    current_password: str
    new_password: str


class UserOut(Schema):
    id: UUID
    email: str
    role: str
    is_active: bool


class MessageOut(Schema):
    detail: str


class CsrfOut(Schema):
    csrf_token: str


auth_router = Router(tags=["auth"])
csrf_router = Router(tags=["csrf"])
admin_router = Router(tags=["admin"])


@csrf_router.get("", auth=None, response=CsrfOut)
def get_csrf_cookie(request: HttpRequest) -> CsrfOut:
    return CsrfOut(csrf_token=get_token(request))


@auth_router.post("/register", auth=None, response={202: MessageOut})
def register(request: HttpRequest, payload: RegisterIn) -> Status[MessageOut]:
    services.register_user(request, email=payload.email, password=payload.password)
    return Status(202, MessageOut(detail="If the account can be created, it is ready to sign in."))


@auth_router.post("/login", auth=None, response=UserOut)
def login_endpoint(request: HttpRequest, payload: LoginIn) -> UserOut:
    user = services.login_user(request, email=payload.email, password=payload.password)
    return UserOut.model_validate(user)


@auth_router.post("/logout", auth=session_auth, response=MessageOut)
def logout_endpoint(request: HttpRequest) -> MessageOut:
    services.logout_user(request)
    return MessageOut(detail="Logged out.")


@auth_router.post("/logout-all", auth=session_auth, response=MessageOut)
def logout_all_endpoint(request: HttpRequest) -> MessageOut:
    user = current_user(request)
    services.logout_all_sessions(request, user=user)
    return MessageOut(detail="All sessions revoked.")


@auth_router.post("/password", auth=session_auth, response=MessageOut)
def change_password_endpoint(request: HttpRequest, payload: ChangePasswordIn) -> MessageOut:
    user = current_user(request)
    services.change_password(
        request,
        user=user,
        current_password=payload.current_password,
        new_password=payload.new_password,
    )
    return MessageOut(detail="Password updated.")


@auth_router.get("/me", auth=session_auth, response=UserOut)
def me(request: HttpRequest) -> UserOut:
    user = current_user(request)
    get_token(request)
    return UserOut.model_validate(user)


@admin_router.get("/users", auth=session_auth, response=list[UserOut])
def get_users(
    request: HttpRequest,
    limit: QueryEx[int, P(ge=1, le=100)] = 20,
    offset: QueryEx[int, P(ge=0)] = 0,
) -> list[UserOut]:
    _ = require_admin(request)
    users = services.list_users(limit=limit, offset=offset)
    return [UserOut.model_validate(user) for user in users]
