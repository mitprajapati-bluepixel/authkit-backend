from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from app.api.deps import get_current_developer
from app.core.config import get_settings
from app.core.jwks import ensure_active_signing_key, get_jwks_document
from app.db.session import get_db

router = APIRouter(tags=["JWKS"])


@router.get("/.well-known/jwks.json", summary="Public JSON Web Key Set (JWKS)")
def jwks_endpoint(response: Response, db: Session = Depends(get_db)) -> dict[str, list[dict[str, str]]]:
    response.headers["Cache-Control"] = "public, max-age=3600"
    return get_jwks_document(db)


@router.get("/portal/jwks-info", summary="Developer Backend Verification Config")
def portal_jwks_info(
    _: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    settings = get_settings()
    key = ensure_active_signing_key(db)
    return {
        "algorithm": "RS256",
        "issuer": settings.jwt_issuer,
        "jwks_path": "/.well-known/jwks.json",
        "kid": key.kid,
        "public_key_pem": key.public_pem,
    }
