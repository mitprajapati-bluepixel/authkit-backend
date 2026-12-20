from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Any

import jwt

from app.core.config import get_settings

PBKDF2_ITERATIONS = 120_000


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random 16-byte hex salt."""
    used_salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        used_salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    )
    return dk.hex(), used_salt


def verify_password(password: str, expected_hash: str, salt: str) -> bool:
    """Verify a password using constant-time comparison."""
    candidate_hash, _ = hash_password(password, salt)
    return hmac.compare_digest(candidate_hash, expected_hash)


def sign_jwt(claims: dict[str, Any], ttl_seconds: int) -> str:
    """Sign an HS256 JWT with standard iat, exp, iss, and jti claims."""
    settings = get_settings()
    now = int(time.time())
    payload = {
        **claims,
        "iss": settings.jwt_issuer,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def verify_jwt(token: str, expected_scope: str | None = None) -> dict[str, Any] | None:
    """Verify HS256 signature, issuer, expiration, and optional scope."""
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "iat", "iss", "sub"]},
        )
    except jwt.PyJWTError:
        return None

    if expected_scope is not None and payload.get("scope") != expected_scope:
        return None
    return payload


def generate_api_key(plan: str) -> str:
    prefix = "ak_pro_" if plan == "premium" else "ak_free_"
    return prefix + secrets.token_hex(16)


def generate_otp() -> str:
    return f"{secrets.randbelow(900_000) + 100_000}"


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
