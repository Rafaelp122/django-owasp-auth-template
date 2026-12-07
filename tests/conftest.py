from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from django.test import Client

from apps.accounts.ratelimit import get_valkey_client

if TYPE_CHECKING:
    from collections.abc import Iterator

    from redis import Redis


@pytest.fixture
def valkey_client() -> Redis:
    """Return real Valkey client connected to test/dev Valkey container."""
    return get_valkey_client()


@pytest.fixture(autouse=True)
def clean_valkey(request: pytest.FixtureRequest) -> Iterator[None]:
    """Flush Valkey only for tests that request DB/Valkey fixtures, keeping unit tests in-memory."""
    if not any(name in request.fixturenames for name in ("db", "csrf_client", "valkey_client")):
        yield
        return
    valkey = get_valkey_client()
    valkey.flushdb()
    yield
    valkey.flushdb()


@pytest.fixture
def csrf_client(db: None) -> Client:
    """Django test client enforcing real CSRF checks against Postgres + Valkey."""
    _ = db
    return Client(enforce_csrf_checks=True)
