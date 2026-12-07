from __future__ import annotations

import logging
from http import HTTPStatus
from typing import TYPE_CHECKING

from django.http import Http404, HttpRequest, HttpResponse, JsonResponse
from django.views.csrf import csrf_failure as django_csrf_failure
from ninja.errors import AuthenticationError, AuthorizationError, HttpError, ValidationError

from config.logging import sanitize_log_value

if TYPE_CHECKING:
    from ninja import NinjaAPI

logger = logging.getLogger(__name__)


class DomainError(Exception):
    """Base domain exception separating internal context from safe client messages."""

    status_code: int = 500
    problem_type: str = "urn:problem:domain-error"
    title: str = "Internal Server Error"
    default_public_detail: str = "An unexpected error occurred."

    def __init__(
        self,
        internal_message: str,
        *,
        public_detail: str | None = None,
    ) -> None:
        super().__init__(internal_message)
        self.internal_message = internal_message
        self.public_detail = public_detail or self.default_public_detail


class ValidationDomainError(DomainError):
    """Raised when domain input validation fails."""

    status_code = 400
    problem_type = "urn:problem:validation-error"
    title = "Bad Request"
    default_public_detail = "Invalid input."


class AuthError(DomainError):
    """Raised on authentication failure without leaking account existence."""

    status_code = 401
    problem_type = "urn:problem:authentication-error"
    title = "Unauthorized"
    default_public_detail = "Invalid credentials."


class ForbiddenError(DomainError):
    """Raised when an authenticated caller lacks permission."""

    status_code = 403
    problem_type = "urn:problem:forbidden"
    title = "Forbidden"
    default_public_detail = "You do not have permission to perform this action."


class NotFoundError(DomainError):
    """Raised when a requested resource does not exist or is not visible to the caller."""

    status_code = 404
    problem_type = "urn:problem:not-found"
    title = "Not Found"
    default_public_detail = "Resource not found."


class ConflictError(DomainError):
    """Raised on uniqueness or state conflicts."""

    status_code = 409
    problem_type = "urn:problem:conflict"
    title = "Conflict"
    default_public_detail = "Resource conflict."


class RateLimitError(DomainError):
    """Raised when rate limit or temporary account lockout is triggered."""

    status_code = 429
    problem_type = "urn:problem:rate-limit"
    title = "Too Many Requests"
    default_public_detail = "Too many requests. Try again later."

    def __init__(
        self,
        internal_message: str,
        *,
        retry_after: int,
        public_detail: str | None = None,
    ) -> None:
        super().__init__(internal_message, public_detail=public_detail)
        self.retry_after = max(1, retry_after)


def problem_response(
    *,
    status: int,
    title: str,
    detail: str,
    problem_type: str,
    headers: dict[str, str] | None = None,
) -> JsonResponse:
    """Build an RFC 7807 / RFC 9457 application/problem+json response."""
    response = JsonResponse(
        {
            "type": problem_type,
            "title": title,
            "status": status,
            "detail": detail,
        },
        status=status,
        content_type="application/problem+json",
    )
    if headers:
        for key, value in headers.items():
            response[key] = value
    return response


def _safe_http_phrase(status_code: int) -> str:
    try:
        return HTTPStatus(status_code).phrase
    except ValueError:
        return "Request Error"


def csrf_failure_view(request: HttpRequest, reason: str = "") -> HttpResponse:
    """Log internal CSRF failure reason and return RFC 7807 JSON for /api/* routes."""
    logger.warning(
        "CSRF verification failed on %s: %s",
        request.path,
        reason or "unknown reason",
        extra={
            "event": "auth.csrf_failed",
            "method": request.method or "UNKNOWN",
            "path": request.path,
            "status_code": 403,
            "reason": reason or "unknown",
        },
    )
    if not request.path.startswith("/api/"):
        return django_csrf_failure(request, reason=reason)
    return problem_response(
        status=403,
        title="Forbidden",
        detail="CSRF verification failed.",
        problem_type="urn:problem:forbidden",
    )


def register_exception_handlers(api: NinjaAPI) -> None:
    """Attach RFC 7807 problem+json handlers to the NinjaAPI instance."""

    @api.exception_handler(DomainError)
    def handle_domain_error(request: HttpRequest, exc: DomainError) -> JsonResponse:
        headers = {"Retry-After": str(exc.retry_after)} if isinstance(exc, RateLimitError) else None
        extra = {
            "event": "domain.error",
            "method": request.method or "UNKNOWN",
            "path": request.path,
            "status_code": exc.status_code,
            "error_type": type(exc).__name__,
        }
        if exc.status_code >= 500:
            logger.error(
                "Internal domain error on %s: %s",
                request.path,
                exc.internal_message,
                extra=extra,
            )
        else:
            logger.warning(
                "Domain error on %s: %s",
                request.path,
                exc.internal_message,
                extra=extra,
            )
        return problem_response(
            status=exc.status_code,
            title=exc.title,
            detail=exc.public_detail,
            problem_type=exc.problem_type,
            headers=headers,
        )

    @api.exception_handler(AuthenticationError)
    def handle_auth_error(request: HttpRequest, exc: AuthenticationError) -> JsonResponse:
        logger.warning(
            "Authentication required on %s",
            request.path,
            extra={
                "event": "auth.unauthenticated",
                "method": request.method or "UNKNOWN",
                "path": request.path,
                "status_code": 401,
                "error_type": type(exc).__name__,
            },
        )
        return problem_response(
            status=401,
            title="Unauthorized",
            detail="Authentication required.",
            problem_type="urn:problem:authentication-error",
        )

    @api.exception_handler(AuthorizationError)
    def handle_authorization_error(request: HttpRequest, exc: AuthorizationError) -> JsonResponse:
        logger.warning(
            "Authorization failed on %s",
            request.path,
            extra={
                "event": "authz.forbidden",
                "method": request.method or "UNKNOWN",
                "path": request.path,
                "status_code": 403,
                "error_type": type(exc).__name__,
            },
        )
        return problem_response(
            status=403,
            title="Forbidden",
            detail="You do not have permission to perform this action.",
            problem_type="urn:problem:forbidden",
        )

    @api.exception_handler(HttpError)
    def handle_http_error(request: HttpRequest, exc: HttpError) -> JsonResponse:
        extra = {
            "event": "http.error",
            "method": request.method or "UNKNOWN",
            "path": request.path,
            "status_code": exc.status_code,
            "error_type": type(exc).__name__,
        }
        if exc.status_code >= 500:
            logger.error(
                "HTTP error %s on %s: %s",
                exc.status_code,
                request.path,
                exc.message,
                extra=extra,
            )
            return problem_response(
                status=exc.status_code,
                title="Internal Server Error",
                detail="An unexpected error occurred.",
                problem_type="urn:problem:internal-error",
            )

        logger.warning(
            "HTTP error %s on %s: %s",
            exc.status_code,
            request.path,
            exc.message,
            extra=extra,
        )
        if exc.status_code == 403:
            return problem_response(
                status=403,
                title="Forbidden",
                detail="You do not have permission to perform this action.",
                problem_type="urn:problem:forbidden",
            )

        phrase = _safe_http_phrase(exc.status_code)
        safe_details = {
            400: "Bad request.",
            401: "Authentication required.",
            404: "Resource not found.",
            405: "Method not allowed.",
        }
        return problem_response(
            status=exc.status_code,
            title=phrase,
            detail=safe_details.get(exc.status_code, f"{phrase}."),
            problem_type="urn:problem:http-error",
        )

    @api.exception_handler(ValidationError)
    def handle_validation_error(request: HttpRequest, exc: ValidationError) -> JsonResponse:
        sanitized_errors = sanitize_log_value(exc.errors)
        logger.warning(
            "Request validation failed on %s",
            request.path,
            extra={
                "event": "request.validation_failed",
                "method": request.method or "UNKNOWN",
                "path": request.path,
                "status_code": 422,
                "error_type": type(exc).__name__,
                "errors": sanitized_errors,
            },
        )
        return problem_response(
            status=422,
            title="Unprocessable Entity",
            detail="Request validation failed.",
            problem_type="urn:problem:validation-error",
        )

    @api.exception_handler(Http404)
    def handle_not_found(request: HttpRequest, exc: Http404) -> JsonResponse:
        logger.warning(
            "Resource not found on %s",
            request.path,
            extra={
                "event": "http.not_found",
                "method": request.method or "UNKNOWN",
                "path": request.path,
                "status_code": 404,
                "error_type": type(exc).__name__,
            },
        )
        return problem_response(
            status=404,
            title="Not Found",
            detail="Resource not found.",
            problem_type="urn:problem:not-found",
        )

    @api.exception_handler(Exception)
    def handle_unexpected_error(request: HttpRequest, exc: Exception) -> JsonResponse:
        logger.exception(
            "Unhandled error on %s",
            request.path,
            exc_info=exc,
            extra={
                "event": "http.unexpected_error",
                "method": request.method or "UNKNOWN",
                "path": request.path,
                "status_code": 500,
                "error_type": type(exc).__name__,
            },
        )
        return problem_response(
            status=500,
            title="Internal Server Error",
            detail="An unexpected error occurred.",
            problem_type="urn:problem:internal-error",
        )
