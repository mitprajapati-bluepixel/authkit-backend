from __future__ import annotations

from typing import Any

from fastapi import Depends
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import AppError
from app.core.security import verify_jwt
from app.db.session import get_db
from app.models.entities import Project

bearer_scheme = HTTPBearer(
    auto_error=False,
    scheme_name="BearerAuth",
    description="JWT token (Portal Developer token for `/portal/*`, End-User Access token for `/auth/*`).",
)
api_key_scheme = APIKeyHeader(
    name="X-AuthKit-Key",
    auto_error=False,
    scheme_name="ApiKeyAuth",
    description="Project API key (`ak_free_...` or `ak_pro_...`) from the Developer Portal.",
)


def get_current_developer(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any]:
    if not creds:
        raise AppError(401, "Missing or invalid developer session", "unauthorized")
    claims = verify_jwt(creds.credentials, expected_scope="portal")
    if not claims:
        raise AppError(401, "Missing or invalid developer session", "unauthorized")
    return claims


def get_current_project(
    api_key: str | None = Depends(api_key_scheme),
    db: Session = Depends(get_db),
) -> Project:
    if not api_key:
        raise AppError(401, "Invalid or missing X-AuthKit-Key", "invalid_api_key")
    project = db.scalar(select(Project).where(Project.api_key == api_key.strip()))
    if not project:
        raise AppError(401, "Invalid or missing X-AuthKit-Key", "invalid_api_key")
    if not getattr(project, "is_active", 1):
        raise AppError(403, "This project has been deactivated by its owner.", "project_deactivated")
    return project


def get_optional_bearer_token(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> str | None:
    return creds.credentials if creds else None
