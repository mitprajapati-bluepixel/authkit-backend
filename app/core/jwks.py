from __future__ import annotations

import base64
import secrets
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import SigningKey


def _int_to_b64url(value: int) -> str:
    byte_length = (value.bit_length() + 7) // 8
    raw = value.to_bytes(byte_length, byteorder="big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def ensure_active_signing_key(db: Session) -> SigningKey:
    """Return the active RSA signing key, generating and persisting one if absent."""
    active = db.scalar(
        select(SigningKey).where(SigningKey.is_active == 1).order_by(SigningKey.created_at.desc())
    )
    if active:
        return active

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )

    key = SigningKey(
        kid=f"ak_key_{secrets.token_hex(8)}",
        private_pem=private_pem,
        public_pem=public_pem,
        is_active=1,
        created_at=int(time.time()),
    )
    db.add(key)
    db.commit()
    db.refresh(key)
    return key


def sign_rs256_jwt(db: Session, claims: dict[str, Any], ttl_seconds: int) -> str:
    """Sign an end-user Access JWT using RS256 and the active RSA private key."""
    settings = get_settings()
    key = ensure_active_signing_key(db)
    now = int(time.time())
    payload = {
        **claims,
        "iss": settings.jwt_issuer,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(
        payload,
        key.private_pem,
        algorithm="RS256",
        headers={"kid": key.kid},
    )


def verify_rs256_jwt(
    db: Session, token: str, expected_scope: str | None = None
) -> dict[str, Any] | None:
    """Verify an RS256 Access JWT against persisted public keys by `kid`."""
    settings = get_settings()
    try:
        unverified_header = jwt.get_unverified_header(token)
        kid = unverified_header.get("kid")
        if kid:
            key = db.scalar(select(SigningKey).where(SigningKey.kid == kid))
        else:
            key = db.scalar(select(SigningKey).where(SigningKey.is_active == 1))
        if not key:
            return None

        payload = jwt.decode(
            token,
            key.public_pem,
            algorithms=["RS256"],
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "iat", "iss", "sub"], "verify_aud": False},
        )
    except jwt.PyJWTError:
        return None

    if expected_scope is not None and payload.get("scope") != expected_scope:
        return None
    return payload


def get_jwks_document(db: Session) -> dict[str, list[dict[str, str]]]:
    """Build standard RFC 7517 JWKS JSON for all active signing keys."""
    ensure_active_signing_key(db)
    keys = db.scalars(
        select(SigningKey).where(SigningKey.is_active == 1).order_by(SigningKey.created_at.desc())
    ).all()

    jwk_list: list[dict[str, str]] = []
    for k in keys:
        pub = serialization.load_pem_public_key(k.public_pem.encode("utf-8"))
        if not isinstance(pub, rsa.RSAPublicKey):
            continue
        numbers = pub.public_numbers()
        jwk_list.append(
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": k.kid,
                "n": _int_to_b64url(numbers.n),
                "e": _int_to_b64url(numbers.e),
            }
        )
    return {"keys": jwk_list}
