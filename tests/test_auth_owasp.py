from __future__ import annotations

from typing import TYPE_CHECKING, cast

import pytest
from django.test import Client

from apps.accounts.models import User

pytestmark = pytest.mark.integration

if TYPE_CHECKING:
    from django.conf import LazySettings
    from redis import Redis


def _csrf_headers(client: Client) -> dict[str, str]:
    resp = client.get("/api/v1/csrf")
    assert resp.status_code == 200
    csrf_cookie = client.cookies.get("csrftoken")
    assert csrf_cookie is not None
    return {"X-CSRFToken": csrf_cookie.value}


def _register_and_login(client: Client, email: str, password: str) -> None:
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


def test_register_hashes_argon2id_and_never_leaks_hash(csrf_client: Client) -> None:
    reg_resp = csrf_client.post(
        "/api/v1/auth/register",
        data={"email": "Alice@Example.com", "password": "strong-password-123"},
        content_type="application/json",
    )
    assert reg_resp.status_code == 202
    reg_body = reg_resp.json()
    assert reg_body == {"detail": "If the account can be created, it is ready to sign in."}
    assert "password" not in reg_body

    user = User.objects.get(email="alice@example.com")
    assert user.password.startswith("argon2$argon2id$")
    assert "strong-password-123" not in user.password

    login_resp = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "alice@example.com", "password": "strong-password-123"},
        content_type="application/json",
    )
    assert login_resp.status_code == 200
    assert login_resp.headers.get("cache-control") == "no-store"
    assert login_resp.headers.get("x-content-type-options") == "nosniff"
    assert login_resp.headers.get("x-frame-options") == "DENY"
    assert login_resp.headers.get("referrer-policy") == "no-referrer"

    me_resp = csrf_client.get("/api/v1/auth/me")
    assert me_resp.status_code == 200
    assert "password" not in me_resp.json()


def test_cookie_flags_and_csrf_protection(csrf_client: Client) -> None:
    _register_and_login(csrf_client, "csrf@example.com", "strong-password-123")

    session_cookie = csrf_client.cookies.get("sessionid")
    assert session_cookie is not None
    assert session_cookie["httponly"] is True
    assert session_cookie["samesite"] == "Lax"
    assert session_cookie["path"] == "/"

    # Authenticated POST without X-CSRFToken must be rejected with 403 problem+json.
    blocked = csrf_client.post(
        "/api/v1/items",
        data={"title": "blocked"},
        content_type="application/json",
    )
    assert blocked.status_code == 403
    assert blocked.headers["content-type"].startswith("application/problem+json")

    headers = _csrf_headers(csrf_client)
    allowed = csrf_client.post(
        "/api/v1/items",
        data={"title": "allowed"},
        content_type="application/json",
        headers=headers,
    )
    assert allowed.status_code == 201


def test_production_cookie_sets_secure_flag(db: None, settings: LazySettings) -> None:
    _ = db
    settings.SESSION_COOKIE_SECURE = True
    settings.CSRF_COOKIE_SECURE = True
    settings.SECURE_SSL_REDIRECT = False

    client = Client(enforce_csrf_checks=True)
    _register_and_login(client, "sec@example.com", "strong-password-123")

    session_cookie = client.cookies.get("sessionid")
    csrf_cookie = client.cookies.get("csrftoken")
    assert session_cookie is not None
    assert session_cookie["secure"] is True
    assert session_cookie["httponly"] is True
    assert csrf_cookie is not None
    assert csrf_cookie["secure"] is True


def test_session_stored_in_valkey_and_rotated_on_relogin(
    csrf_client: Client,
    valkey_client: Redis,
) -> None:
    _register_and_login(csrf_client, "rotate@example.com", "strong-password-123")
    first_cookie = csrf_client.cookies.get("sessionid")
    assert first_cookie is not None
    first_key = first_cookie.value

    valkey_keys_before = cast(
        "list[bytes]",
        valkey_client.keys("*django.contrib.sessions.cache*"),
    )
    assert len(valkey_keys_before) == 1
    assert first_key.encode("utf-8") in valkey_keys_before[0]

    relogin = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "rotate@example.com", "password": "strong-password-123"},
        content_type="application/json",
    )
    assert relogin.status_code == 200
    second_cookie = csrf_client.cookies.get("sessionid")
    assert second_cookie is not None
    second_key = second_cookie.value
    assert second_key != first_key

    # Old session key must no longer exist in Valkey or authenticate.
    assert valkey_client.keys(f"*{first_key}*") == []
    csrf_client.cookies["sessionid"] = first_key
    stale = csrf_client.get("/api/v1/auth/me")
    assert stale.status_code == 401
    assert stale.headers["content-type"].startswith("application/problem+json")


def test_logout_and_logout_all_invalidate_sessions(db: None) -> None:
    _ = db
    client1 = Client(enforce_csrf_checks=True)
    client2 = Client(enforce_csrf_checks=True)

    _register_and_login(client1, "multi@example.com", "strong-password-123")
    token1 = client1.cookies["sessionid"].value

    login2 = client2.post(
        "/api/v1/auth/login",
        data={"email": "multi@example.com", "password": "strong-password-123"},
        content_type="application/json",
    )
    assert login2.status_code == 200
    assert client2.get("/api/v1/auth/me").status_code == 200

    # Logout on client1 revokes only client1's session.
    out1 = client1.post("/api/v1/auth/logout", headers=_csrf_headers(client1))
    assert out1.status_code == 200
    client1.cookies["sessionid"] = token1
    assert client1.get("/api/v1/auth/me").status_code == 401
    assert client2.get("/api/v1/auth/me").status_code == 200

    # Re-login client1, then logout-all bumps session_version and revokes BOTH sessions.
    _register_and_login(client1, "multi@example.com", "strong-password-123")
    out_all = client1.post("/api/v1/auth/logout-all", headers=_csrf_headers(client1))
    assert out_all.status_code == 200
    assert client1.get("/api/v1/auth/me").status_code == 401
    assert client2.get("/api/v1/auth/me").status_code == 401


def test_change_password_bumps_session_version(db: None) -> None:
    _ = db
    client1 = Client(enforce_csrf_checks=True)
    client2 = Client(enforce_csrf_checks=True)

    _register_and_login(client1, "pw@example.com", "old-password-1234")
    login2 = client2.post(
        "/api/v1/auth/login",
        data={"email": "pw@example.com", "password": "old-password-1234"},
        content_type="application/json",
    )
    assert login2.status_code == 200

    resp = client1.post(
        "/api/v1/auth/password",
        data={
            "current_password": "old-password-1234",
            "new_password": "new-password-5678",
        },
        content_type="application/json",
        headers=_csrf_headers(client1),
    )
    assert resp.status_code == 200

    # client1 retains rotated session; client2's stale session is invalidated.
    assert client1.get("/api/v1/auth/me").status_code == 200
    assert client2.get("/api/v1/auth/me").status_code == 401

    old_login = client2.post(
        "/api/v1/auth/login",
        data={"email": "pw@example.com", "password": "old-password-1234"},
        content_type="application/json",
    )
    assert old_login.status_code == 401

    new_login = client2.post(
        "/api/v1/auth/login",
        data={"email": "pw@example.com", "password": "new-password-5678"},
        content_type="application/json",
    )
    assert new_login.status_code == 200


def test_anti_enumeration_identical_login_errors(csrf_client: Client) -> None:
    csrf_client.post(
        "/api/v1/auth/register",
        data={"email": "real@example.com", "password": "strong-password-123"},
        content_type="application/json",
    )

    missing_email = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "nobody@example.com", "password": "wrong-password-123"},
        content_type="application/json",
    )
    wrong_pw = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "real@example.com", "password": "wrong-password-123"},
        content_type="application/json",
    )
    assert missing_email.status_code == 401
    assert wrong_pw.status_code == 401
    assert missing_email.headers["content-type"] == wrong_pw.headers["content-type"]
    assert missing_email.json() == wrong_pw.json()
    assert missing_email.json()["detail"] == "Invalid credentials."


def test_lockout_after_failed_attempts_and_reset_on_success(
    csrf_client: Client,
    settings: LazySettings,
) -> None:
    settings.AUTH_RATE_LIMIT_IP_MAX = 50
    settings.AUTH_RATE_LIMIT_LOGIN_MAX = 50
    settings.AUTH_LOCKOUT_THRESHOLD = 5
    settings.AUTH_LOCKOUT_DURATION_SECONDS = 120

    csrf_client.post(
        "/api/v1/auth/register",
        data={"email": "lock@example.com", "password": "strong-password-123"},
        content_type="application/json",
    )

    # 2 failures followed by valid login must reset failure counter.
    for _ in range(2):
        fail = csrf_client.post(
            "/api/v1/auth/login",
            data={"email": "lock@example.com", "password": "wrong-password-123"},
            content_type="application/json",
        )
        assert fail.status_code == 401

    ok = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "lock@example.com", "password": "strong-password-123"},
        content_type="application/json",
    )
    assert ok.status_code == 200

    # 4 failed attempts stay 401; 5th triggers 429 lockout with Retry-After.
    for _ in range(4):
        fail = csrf_client.post(
            "/api/v1/auth/login",
            data={"email": "lock@example.com", "password": "wrong-password-123"},
            content_type="application/json",
        )
        assert fail.status_code == 401

    locked = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "lock@example.com", "password": "wrong-password-123"},
        content_type="application/json",
    )
    assert locked.status_code == 429
    assert int(locked.headers["retry-after"]) > 0
    assert locked.headers["content-type"].startswith("application/problem+json")

    blocked_valid = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "lock@example.com", "password": "strong-password-123"},
        content_type="application/json",
    )
    assert blocked_valid.status_code == 429


def test_rate_limit_returns_429_and_retry_after(
    csrf_client: Client,
    settings: LazySettings,
) -> None:
    settings.AUTH_RATE_LIMIT_WINDOW_SECONDS = 60
    settings.AUTH_RATE_LIMIT_IP_MAX = 3
    settings.AUTH_RATE_LIMIT_LOGIN_MAX = 3
    settings.AUTH_LOCKOUT_THRESHOLD = 10

    for _ in range(3):
        resp = csrf_client.post(
            "/api/v1/auth/login",
            data={"email": "rl@example.com", "password": "wrong-password-123"},
            content_type="application/json",
        )
        assert resp.status_code == 401

    throttled = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "rl@example.com", "password": "wrong-password-123"},
        content_type="application/json",
    )
    assert throttled.status_code == 429
    assert int(throttled.headers["retry-after"]) > 0
    assert throttled.headers["content-type"].startswith("application/problem+json")


def test_register_anti_enumeration_and_rate_limit(
    csrf_client: Client,
    settings: LazySettings,
) -> None:
    settings.AUTH_RATE_LIMIT_WINDOW_SECONDS = 60
    settings.AUTH_RATE_LIMIT_IP_MAX = 3

    first = csrf_client.post(
        "/api/v1/auth/register",
        data={"email": "dup@example.com", "password": "original-password-123"},
        content_type="application/json",
    )
    duplicate = csrf_client.post(
        "/api/v1/auth/register",
        data={"email": "DUP@example.com", "password": "attacker-password-123"},
        content_type="application/json",
    )
    assert first.status_code == 202
    assert duplicate.status_code == 202
    assert first.json() == duplicate.json()

    third = csrf_client.post(
        "/api/v1/auth/register",
        data={"email": "other@example.com", "password": "strong-password-123"},
        content_type="application/json",
    )
    assert third.status_code == 202

    throttled = csrf_client.post(
        "/api/v1/auth/register",
        data={"email": "fourth@example.com", "password": "strong-password-123"},
        content_type="application/json",
    )
    assert throttled.status_code == 429
    assert int(throttled.headers["retry-after"]) > 0
    assert throttled.headers["content-type"].startswith("application/problem+json")

    attacker_login = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "dup@example.com", "password": "attacker-password-123"},
        content_type="application/json",
    )
    assert attacker_login.status_code == 401

    owner_login = csrf_client.post(
        "/api/v1/auth/login",
        data={"email": "dup@example.com", "password": "original-password-123"},
        content_type="application/json",
    )
    assert owner_login.status_code == 200


def test_change_password_is_rate_limited(
    csrf_client: Client,
    settings: LazySettings,
) -> None:
    settings.AUTH_RATE_LIMIT_WINDOW_SECONDS = 60
    settings.AUTH_RATE_LIMIT_IP_MAX = 50
    settings.AUTH_RATE_LIMIT_LOGIN_MAX = 2

    _register_and_login(csrf_client, "pwrl@example.com", "strong-password-123")
    headers = _csrf_headers(csrf_client)

    for _ in range(2):
        bad = csrf_client.post(
            "/api/v1/auth/password",
            data={
                "current_password": "wrong-password-123",
                "new_password": "new-password-5678",
            },
            content_type="application/json",
            headers=headers,
        )
        assert bad.status_code == 401

    throttled = csrf_client.post(
        "/api/v1/auth/password",
        data={
            "current_password": "strong-password-123",
            "new_password": "new-password-5678",
        },
        content_type="application/json",
        headers=headers,
    )
    assert throttled.status_code == 429
    assert int(throttled.headers["retry-after"]) > 0
    assert throttled.headers["content-type"].startswith("application/problem+json")
