from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from django.core.exceptions import ValidationError as DjangoValidationError
from django.http import HttpRequest
from django.test import Client, RequestFactory
from ninja import NinjaAPI
from ninja.errors import HttpError
from ninja.testing import TestClient as NinjaTestClient

from apps.accounts.models import Role, User
from apps.accounts.services import _validate_django_password
from config.errors import csrf_failure_view, register_exception_handlers
from config.logging import JsonFormatter, bind_request_id, normalize_request_id, reset_request_id


class _SensitiveInternalValidator:
    """Test-only validator emitting an error code outside the public allowlist."""

    def validate(self, password: str, user: object | None = None) -> None:
        _ = password, user
        raise DjangoValidationError(
            "postgres policy table lookup failed for session_version",
            code="internal_policy_error",
        )

    def get_help_text(self) -> str:
        return "Internal policy check."


def _parse_json_logs(records: list[logging.LogRecord]) -> list[dict[str, Any]]:
    formatter = JsonFormatter()
    return [json.loads(formatter.format(record)) for record in records]


def _register_login_and_csrf(client: Client, email: str, password: str) -> dict[str, str]:
    reg = client.post(
        "/api/v1/auth/register",
        data={"email": email, "password": password},
        content_type="application/json",
    )
    assert reg.status_code == 202
    login_resp = client.post(
        "/api/v1/auth/login",
        data={"email": email, "password": password},
        content_type="application/json",
    )
    assert login_resp.status_code == 200
    csrf_resp = client.get("/api/v1/csrf")
    assert csrf_resp.status_code == 200
    csrf_cookie = client.cookies.get("csrftoken")
    assert csrf_cookie is not None
    return {"X-CSRFToken": csrf_cookie.value}


def test_json_formatter_includes_request_id_and_redacts_secrets() -> None:
    formatter = JsonFormatter()
    token = bind_request_id("req-unit-42")
    try:
        record = logging.LogRecord(
            name="apps.accounts.services",
            level=logging.INFO,
            pathname=__file__,
            lineno=10,
            msg="Security check",
            args=(),
            exc_info=None,
        )
        record.event = "auth.test"
        record.password = "super-secret-password"
        record.csrf_token = "csrf-secret-value"
        record.nested = {
            "authorization": "Bearer abc",
            "sessionid": "sess-123",
            "safe": "visible",
        }

        raw_line = formatter.format(record)
        parsed = json.loads(raw_line)
    finally:
        reset_request_id(token)

    assert "\n" not in raw_line
    assert parsed["level"] == "INFO"
    assert parsed["logger"] == "apps.accounts.services"
    assert parsed["message"] == "Security check"
    assert parsed["request_id"] == "req-unit-42"
    assert parsed["event"] == "auth.test"
    assert parsed["password"] == "[REDACTED]"
    assert parsed["csrf_token"] == "[REDACTED]"
    assert parsed["nested"] == {
        "authorization": "[REDACTED]",
        "sessionid": "[REDACTED]",
        "safe": "visible",
    }
    assert "super-secret-password" not in raw_line
    assert "csrf-secret-value" not in raw_line
    assert "Bearer abc" not in raw_line
    assert "sess-123" not in raw_line


def test_normalize_request_id_rejects_malformed_values() -> None:
    assert normalize_request_id("req-123_abc.1") == "req-123_abc.1"
    assert normalize_request_id("bad\r\nid") is None
    assert normalize_request_id("a" * 65) is None
    assert normalize_request_id("   ") is None


@pytest.mark.integration
def test_request_id_propagation_and_access_logging(
    csrf_client: Client,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    resp = csrf_client.get("/api/v1/csrf", headers={"X-Request-ID": "trace-abc-99"})
    assert resp.status_code == 200
    assert resp.headers["X-Request-ID"] == "trace-abc-99"

    logs = _parse_json_logs(caplog.records)
    completed = [entry for entry in logs if entry.get("event") == "http.request.completed"]
    assert len(completed) == 1
    assert completed[0]["request_id"] == "trace-abc-99"
    assert completed[0]["method"] == "GET"
    assert completed[0]["path"] == "/api/v1/csrf"
    assert completed[0]["status_code"] == 200
    assert isinstance(completed[0]["duration_ms"], float)

    # Malformed incoming X-Request-ID must be replaced with a generated ID.
    caplog.clear()
    bad_id_resp = csrf_client.get("/api/v1/csrf", headers={"X-Request-ID": "evil value\ninjected"})
    assert bad_id_resp.status_code == 200
    generated_id = bad_id_resp.headers["X-Request-ID"]
    assert generated_id != "evil value\ninjected"
    assert len(generated_id) == 32


@pytest.mark.integration
def test_security_event_logs_and_no_secret_leakage(
    db: None,
    caplog: pytest.LogCaptureFixture,
    settings: Any,
) -> None:
    _ = db
    settings.AUTH_RATE_LIMIT_WINDOW_SECONDS = 60
    settings.AUTH_RATE_LIMIT_IP_MAX = 50
    settings.AUTH_RATE_LIMIT_LOGIN_MAX = 50
    settings.AUTH_LOCKOUT_THRESHOLD = 2
    settings.AUTH_LOCKOUT_DURATION_SECONDS = 120

    caplog.set_level(logging.INFO)
    client_user = Client(enforce_csrf_checks=True)
    client_other = Client(enforce_csrf_checks=True)
    secret_pw = "very-secret-password-987"

    headers_user = _register_login_and_csrf(client_user, "sec-events@example.com", secret_pw)
    session_cookie = client_user.cookies["sessionid"].value

    # Change password, then logout-all.
    pwd_resp = client_user.post(
        "/api/v1/auth/password",
        data={"current_password": secret_pw, "new_password": "new-secret-password-654"},
        content_type="application/json",
        headers=headers_user,
    )
    assert pwd_resp.status_code == 200
    assert pwd_resp.headers.get("cache-control") == "no-store"

    # Refresh CSRF token after password change rotates session.
    headers_user = _register_login_and_csrf(
        client_user, "sec-events2@example.com", "another-secret-pw-111"
    )

    # BFLA forbidden + IDOR not found.
    _register_login_and_csrf(client_other, "owner-item@example.com", "owner-secret-pw-222")
    headers_other = {
        "X-CSRFToken": client_other.cookies["csrftoken"].value,
    }
    created = client_other.post(
        "/api/v1/items",
        data={"title": "Private"},
        content_type="application/json",
        headers=headers_other,
    )
    assert created.status_code == 201
    item_id = created.json()["id"]

    assert client_user.get("/api/v1/admin/users").status_code == 403
    assert client_user.get(f"/api/v1/items/{item_id}").status_code == 404

    # Logout and logout-all.
    assert client_user.post("/api/v1/auth/logout", headers=headers_user).status_code == 200
    headers_other = {"X-CSRFToken": client_other.cookies["csrftoken"].value}
    assert client_other.post("/api/v1/auth/logout-all", headers=headers_other).status_code == 200

    # Trigger login failure + lockout.
    for _ in range(2):
        client_user.post(
            "/api/v1/auth/login",
            data={"email": "sec-events@example.com", "password": "wrong-guess-password"},
            content_type="application/json",
        )

    logs = _parse_json_logs(caplog.records)
    events = {entry.get("event") for entry in logs if entry.get("event")}
    assert {
        "auth.register.accepted",
        "auth.login.succeeded",
        "auth.password_changed",
        "authz.admin_forbidden",
        "authz.idor_not_found",
        "auth.logout",
        "auth.logout_all",
        "auth.login.failed",
        "auth.login.locked",
    }.issubset(events)

    serialized = "\n".join(json.dumps(entry) for entry in logs)
    assert secret_pw not in serialized
    assert "new-secret-password-654" not in serialized
    assert "another-secret-pw-111" not in serialized
    assert "wrong-guess-password" not in serialized
    assert session_cookie not in serialized


@pytest.mark.integration
def test_error_responses_sanitize_internal_details_while_logging_them(
    csrf_client: Client,
    caplog: pytest.LogCaptureFixture,
    settings: Any,
) -> None:
    settings.AUTH_RATE_LIMIT_WINDOW_SECONDS = 60
    settings.AUTH_RATE_LIMIT_IP_MAX = 2
    settings.AUTH_RATE_LIMIT_LOGIN_MAX = 2

    caplog.set_level(logging.WARNING)

    # 1) 401 unauthenticated
    unauth = csrf_client.get("/api/v1/auth/me")
    assert unauth.status_code == 401
    assert unauth.headers["content-type"].startswith("application/problem+json")

    # 2) 403 BFLA
    _register_login_and_csrf(csrf_client, "nonadmin@example.com", "strong-password-123")
    User.objects.filter(email="nonadmin@example.com").update(role=Role.USER)
    forbidden = csrf_client.get("/api/v1/admin/users")
    assert forbidden.status_code == 403
    assert forbidden.headers["content-type"].startswith("application/problem+json")
    assert forbidden.json()["detail"] == "You do not have permission to perform this action."
    assert "attempted admin operation" not in forbidden.content.decode()

    # 3) 404 IDOR
    not_found = csrf_client.get("/api/v1/items/00000000-0000-0000-0000-000000000000")
    assert not_found.status_code == 404
    assert not_found.headers["content-type"].startswith("application/problem+json")
    assert not_found.json()["detail"] == "Resource not found."
    assert "not found for owner" not in not_found.content.decode()

    # 4) 422 ValidationError with password input redacted in logs
    bad_payload = csrf_client.post(
        "/api/v1/auth/register",
        data={
            "email": "val@example.com",
            "password": "secret-val-password-123",
            "unexpected": "x",
        },
        content_type="application/json",
    )
    assert bad_payload.status_code == 422
    assert bad_payload.headers["content-type"].startswith("application/problem+json")
    assert bad_payload.json()["detail"] == "Request validation failed."
    assert "unexpected" not in bad_payload.content.decode()

    # 5) 429 RateLimitError
    for _ in range(2):
        csrf_client.post(
            "/api/v1/auth/login",
            data={"email": "rl-sanitize@example.com", "password": "wrong-password-123"},
            content_type="application/json",
        )
    throttled = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "rl-sanitize@example.com", "password": "wrong-password-123"},
        content_type="application/json",
    )
    assert throttled.status_code == 429
    assert throttled.headers["content-type"].startswith("application/problem+json")

    for resp in (unauth, forbidden, not_found, bad_payload, throttled):
        body = resp.content.decode()
        for forbidden_leak in ("postgres", "valkey", "auth:rl:", "session_version"):
            assert forbidden_leak not in body.lower()

    logs = _parse_json_logs(caplog.records)
    log_text = "\n".join(json.dumps(entry) for entry in logs)
    assert "secret-val-password-123" not in log_text
    assert "auth:rl:" in log_text
    assert "attempted admin operation" in log_text
    assert "not found for owner" in log_text


@pytest.mark.integration
def test_csrf_failure_view_returns_problem_json_and_logs_reason(
    csrf_client: Client,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    # Trigger CSRF check on /api/v1/items without a CSRF token -> sanitized 403 problem+json.
    resp = csrf_client.post(
        "/api/v1/items",
        data={"title": "csrf-blocked"},
        content_type="application/json",
    )
    assert resp.status_code == 403
    assert resp.headers["content-type"].startswith("application/problem+json")
    assert resp.json()["type"] == "urn:problem:forbidden"
    assert resp.json()["status"] == 403
    assert "CSRF cookie not set" not in resp.content.decode()

    # Non-API routes (like /admin/login/) keep Django's native HTML CSRF fallback.
    admin_resp = csrf_client.post("/admin/login/", data={"username": "x", "password": "y"})
    assert admin_resp.status_code == 403
    assert admin_resp.headers["content-type"].startswith("text/html")

    logs = _parse_json_logs(caplog.records)
    csrf_logs = [entry for entry in logs if entry.get("event") == "auth.csrf_failed"]
    assert len(csrf_logs) >= 1
    assert csrf_logs[-1]["reason"]

    # Direct unit verification with explicit internal reason.
    caplog.clear()
    req: HttpRequest = RequestFactory().post("/api/v1/items")
    direct_resp = csrf_failure_view(req, reason="Referer checking failed - no Referer.")
    assert direct_resp.status_code == 403
    assert json.loads(direct_resp.content)["detail"] == "CSRF verification failed."
    direct_logs = _parse_json_logs(caplog.records)
    assert direct_logs[-1]["reason"] == "Referer checking failed - no Referer."


def test_http_error_and_unexpected_error_are_sanitized(caplog: pytest.LogCaptureFixture) -> None:
    test_api = NinjaAPI(urls_namespace="test_errors_ns")
    register_exception_handlers(test_api)

    @test_api.get("/http-400")
    def err_400(request: HttpRequest) -> dict[str, str]:
        _ = request
        raise HttpError(400, "valkey key auth:rl:127.0.0.1 failed")

    @test_api.get("/http-403")
    def err_403(request: HttpRequest) -> dict[str, str]:
        _ = request
        raise HttpError(403, "internal session_version mismatch")

    @test_api.get("/http-500")
    def err_500(request: HttpRequest) -> dict[str, str]:
        _ = request
        raise HttpError(500, "postgres connection refused on 5435")

    @test_api.get("/boom")
    def err_boom(request: HttpRequest) -> dict[str, str]:
        _ = request
        msg = "postgres crash with auth:rl:secret and session_version=2"
        raise RuntimeError(msg)

    caplog.set_level(logging.WARNING)
    client = NinjaTestClient(test_api)

    r400 = client.get("/http-400")
    assert r400.status_code == 400
    assert r400.json()["detail"] == "Bad request."

    r403 = client.get("/http-403")
    assert r403.status_code == 403
    assert r403.json()["detail"] == "You do not have permission to perform this action."

    r500 = client.get("/http-500")
    assert r500.status_code == 500
    assert r500.json()["detail"] == "An unexpected error occurred."

    rboom = client.get("/boom")
    assert rboom.status_code == 500
    assert rboom.json()["detail"] == "An unexpected error occurred."

    for resp in (r400, r403, r500, rboom):
        body = resp.content.decode().lower()
        for forbidden_leak in ("postgres", "valkey", "auth:rl:", "session_version"):
            assert forbidden_leak not in body

    logs = _parse_json_logs(caplog.records)
    combined = "\n".join(json.dumps(entry) for entry in logs)
    assert "valkey key auth:rl:127.0.0.1 failed" in combined
    assert "internal session_version mismatch" in combined
    assert "postgres connection refused on 5435" in combined
    assert "postgres crash with auth:rl:secret" in combined


def test_validate_django_password_masks_unknown_validator_details(
    settings: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings.AUTH_PASSWORD_VALIDATORS = [
        {"NAME": "tests.test_logging_and_errors._SensitiveInternalValidator"}
    ]
    caplog.set_level(logging.WARNING)

    with pytest.raises(Exception) as exc_info:
        _validate_django_password("MyStrongPassword123!")

    err = exc_info.value
    assert getattr(err, "public_detail", "") == "Password does not meet security requirements."
    assert "postgres policy table lookup failed" in getattr(err, "internal_message", "")
    logs = _parse_json_logs(caplog.records)
    assert any(
        entry.get("event") == "auth.password_validation_failed"
        and "internal_policy_error" in entry.get("error_codes", [])
        for entry in logs
    )
