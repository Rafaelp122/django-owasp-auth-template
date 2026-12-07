from __future__ import annotations

import logging
import time
import uuid
from typing import TYPE_CHECKING

from config.logging import bind_request_id, normalize_request_id, reset_request_id

if TYPE_CHECKING:
    from collections.abc import Callable

    from django.http import HttpRequest, HttpResponse

logger = logging.getLogger(__name__)


class RequestLoggingMiddleware:
    """Propagate X-Request-ID, bind request_id context, and emit structured access logs."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        request_id = normalize_request_id(request.headers.get("X-Request-ID")) or uuid.uuid4().hex
        token = bind_request_id(request_id)
        started = time.perf_counter()
        status_code = 500
        try:
            response = self.get_response(request)
            status_code = response.status_code
            response["X-Request-ID"] = request_id
            return response
        finally:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.info(
                "HTTP request completed",
                extra={
                    "event": "http.request.completed",
                    "method": request.method or "UNKNOWN",
                    "path": request.path,
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                },
            )
            reset_request_id(token)


class AuthNoStoreMiddleware:
    """Attach Cache-Control: no-store to all /api/v1/auth/* responses."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        response = self.get_response(request)
        if request.path.startswith("/api/v1/auth"):
            response["Cache-Control"] = "no-store"
        return response
