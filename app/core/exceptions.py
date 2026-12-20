from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse


class AppError(Exception):
    """Domain/application error with explicit HTTP status code."""

    def __init__(self, status_code: int, message: str, code: str = "app_error") -> None:
        self.status_code = status_code
        self.message = message
        self.code = code
        super().__init__(message)


async def app_error_handler(_: Request, exc: AppError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"message": exc.message, "code": exc.code},
    )
