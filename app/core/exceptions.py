from typing import Any


class AppError(Exception):
    """Доменное исключение: превращается в ответ единого формата."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details
        self.headers = headers


def not_found(code: str, message: str) -> AppError:
    return AppError(404, code, message)


def conflict(code: str, message: str, details: dict[str, Any] | None = None) -> AppError:
    return AppError(409, code, message, details)


def forbidden_role() -> AppError:
    return AppError(403, "AUTHZ_ROLE_FORBIDDEN", "Недостаточно прав для этой операции")
