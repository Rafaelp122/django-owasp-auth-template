from __future__ import annotations

import pytest
from django.test import Client

from apps.accounts.models import Role, User

pytestmark = pytest.mark.integration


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


def test_bola_idor_item_isolation_between_users(db: None) -> None:
    _ = db
    anon_client = Client(enforce_csrf_checks=True)
    assert anon_client.get("/api/v1/items").status_code == 401
    assert anon_client.get("/api/v1/admin/users").status_code == 401

    client_a = Client(enforce_csrf_checks=True)
    client_b = Client(enforce_csrf_checks=True)

    headers_a = _register_login_and_csrf(client_a, "usera@example.com", "strong-password-123")
    headers_b = _register_login_and_csrf(client_b, "userb@example.com", "strong-password-123")

    created = client_a.post(
        "/api/v1/items",
        data={"title": "User A secret note"},
        content_type="application/json",
        headers=headers_a,
    )
    assert created.status_code == 201
    item_id = created.json()["id"]

    # User B cannot list, read, or delete User A's item (OWASP API1 BOLA/IDOR).
    assert client_b.get("/api/v1/items").json() == []

    read_other = client_b.get(f"/api/v1/items/{item_id}")
    assert read_other.status_code == 404
    assert read_other.headers["content-type"].startswith("application/problem+json")

    del_other = client_b.delete(f"/api/v1/items/{item_id}", headers=headers_b)
    assert del_other.status_code == 404

    # Item remains intact for User A and can be read and deleted by owner.
    read_own = client_a.get(f"/api/v1/items/{item_id}")
    assert read_own.status_code == 200
    assert read_own.json()["title"] == "User A secret note"

    del_own = client_a.delete(f"/api/v1/items/{item_id}", headers=headers_a)
    assert del_own.status_code == 204


def test_bfla_admin_endpoint_requires_admin_role(db: None) -> None:
    _ = db
    user_client = Client(enforce_csrf_checks=True)
    admin_client = Client(enforce_csrf_checks=True)

    headers_user = _register_login_and_csrf(
        user_client,
        "regular@example.com",
        "strong-password-123",
    )
    _register_login_and_csrf(admin_client, "admin@example.com", "strong-password-123")

    User.objects.filter(email="admin@example.com").update(role=Role.ADMIN)

    # Regular USER receives 403 Forbidden (OWASP API5 BFLA).
    forbidden = user_client.get("/api/v1/admin/users")
    assert forbidden.status_code == 403
    assert forbidden.headers["content-type"].startswith("application/problem+json")

    # ADMIN receives 200 and user list without password hashes.
    allowed = admin_client.get("/api/v1/admin/users")
    assert allowed.status_code == 200
    users = allowed.json()
    assert len(users) == 2
    assert all("password" not in u for u in users)

    # Bounded pagination is enforced on both admin users and items lists (OWASP API4).
    paged_users = admin_client.get("/api/v1/admin/users?limit=1&offset=1")
    assert paged_users.status_code == 200
    assert len(paged_users.json()) == 1

    bad_users_limit = admin_client.get("/api/v1/admin/users?limit=101")
    assert bad_users_limit.status_code == 422
    assert bad_users_limit.headers["content-type"].startswith("application/problem+json")

    for idx in range(3):
        created = user_client.post(
            "/api/v1/items",
            data={"title": f"Item {idx}"},
            content_type="application/json",
            headers=headers_user,
        )
        assert created.status_code == 201

    paged_items = user_client.get("/api/v1/items?limit=2&offset=1")
    assert paged_items.status_code == 200
    assert [item["title"] for item in paged_items.json()] == ["Item 1", "Item 2"]

    bad_items_limit = user_client.get("/api/v1/items?limit=0")
    assert bad_items_limit.status_code == 422
    assert bad_items_limit.headers["content-type"].startswith("application/problem+json")

    for invalid_title in ("", "   ", "x" * 201):
        bad_item = user_client.post(
            "/api/v1/items",
            data={"title": invalid_title},
            content_type="application/json",
            headers=headers_user,
        )
        assert bad_item.status_code == 422
        assert bad_item.headers["content-type"].startswith("application/problem+json")
