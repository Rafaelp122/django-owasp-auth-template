from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from django.http import Http404, HttpRequest, JsonResponse
from ninja.errors import AuthenticationError, AuthorizationError, HttpError, ValidationError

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


def register_exception_handlers(api: NinjaAPI) -> None:
    """Attach RFC 7807 problem+json handlers to the NinjaAPI instance."""

    @api.exception_handler(DomainError)
    def handle_domain_error(request: HttpRequest, exc: DomainError) -> JsonResponse:
        headers = {"Retry-After": str(exc.retry_after)} if isinstance(exc, RateLimitError) else None
        if exc.status_code >= 500:
            logger.error("Internal domain error on %s: %s", request.path, exc.internal_message)
        return problem_response(
            status=exc.status_code,
            title=exc.title,
            detail=exc.public_detail,
            problem_type=exc.problem_type,
            headers=headers,
        )

    @api.exception_handler(AuthenticationError)
    def handle_auth_error(_request: HttpRequest, _exc: AuthenticationError) -> JsonResponse:
        return problem_response(
            status=401,
            title="Unauthorized",
            detail="Authentication required.",
            problem_type="urn:problem:authentication-error",
        )

    @api.exception_handler(AuthorizationError)
    def handle_authorization_error(_request: HttpRequest, _exc: AuthorizationError) -> JsonResponse:
        return problem_response(
            status=403,
            title="Forbidden",
            detail="You do not have permission to perform this action.",
            problem_type="urn:problem:forbidden",
        )

    @api.exception_handler(HttpError)
    def handle_http_error(_request: HttpRequest, exc: HttpError) -> JsonResponse:
        title = "Forbidden" if exc.status_code == 403 else "Request Error"
        problem_type = (
            "urn:problem:forbidden" if exc.status_code == 403 else "urn:problem:http-error"
        )
        return problem_response(
            status=exc.status_code,
            title=title,
            detail=str(exc.message),
            problem_type=problem_type,
        )

    @api.exception_handler(ValidationError)
    def handle_validation_error(_request: HttpRequest, _exc: ValidationError) -> JsonResponse:
        return problem_response(
            status=422,
            title="Unprocessable Entity",
            detail="Request validation failed.",
            problem_type="urn:problem:validation-error",
        )

    @api.exception_handler(Http404)
    def handle_not_found(_request: HttpRequest, _exc: Http404) -> JsonResponse:
        return problem_response(
            status=404,
            title="Not Found",
            detail="Resource not found.",
            problem_type="urn:problem:not-found",
        )

    @api.exception_handler(Exception)
    def handle_unexpected_error(request: HttpRequest, exc: Exception) -> JsonResponse:
        logger.exception("Unhandled error on %s", request.path, exc_info=exc)
        return problem_response(
            status=500,
            title="Internal Server Error",
            detail="An unexpected error occurred.",
            problem_type="urn:problem:internal-error",
        )
