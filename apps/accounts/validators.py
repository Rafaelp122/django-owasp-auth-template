from __future__ import annotations

from django.core.exceptions import ValidationError

from apps.accounts.domain import MAX_PASSWORD_BYTES, MIN_PASSWORD_CHARS, validate_password_policy
from config.errors import ValidationDomainError


class Utf8ByteLengthPasswordValidator:
    """Enforce 12+ characters and <= 128 UTF-8 bytes to prevent Argon2id CPU DoS."""

    def validate(self, password: str, user: object | None = None) -> None:
        _ = user
        try:
            validate_password_policy(password)
        except ValidationDomainError as exc:
            raise ValidationError(exc.public_detail, code="password_length_bounds") from exc

    def get_help_text(self) -> str:
        return (
            f"Your password must be at least {MIN_PASSWORD_CHARS} characters "
            f"and at most {MAX_PASSWORD_BYTES} UTF-8 bytes."
        )
