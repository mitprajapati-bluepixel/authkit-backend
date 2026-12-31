from __future__ import annotations

from typing import Optional

from sqlalchemy import ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class Developer(Base):
    __tablename__ = "developers"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    salt: Mapped[str] = mapped_column(String(64), nullable=False)
    plan: Mapped[str] = mapped_column(String(16), nullable=False, default="free")
    created_at: Mapped[int] = mapped_column(Integer, nullable=False)


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    developer_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("developers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False)
    plan: Mapped[str] = mapped_column(String(16), nullable=False)
    is_active: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    api_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    access_token_ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=900)
    refresh_token_ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=2_592_000)
    otp_ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    dev_otp_code: Mapped[Optional[str]] = mapped_column(String(16), nullable=True, default="123456")

    # Auth Policy & Security Controls
    require_verified_email: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    allow_signup: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    allow_forgot_password: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    min_password_length: Mapped[int] = mapped_column(Integer, nullable=False, default=6)
    max_failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    lockout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=900)
    max_concurrent_sessions: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    refresh_reuse_detection: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    allowed_sha256: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    terms_url: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    privacy_url: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    custom_roles_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    default_role: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)

    created_at: Mapped[int] = mapped_column(Integer, nullable=False)


class EndUser(Base):
    __tablename__ = "end_users"
    __table_args__ = (UniqueConstraint("project_id", "identifier", name="uq_project_identifier"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    identifier: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    password_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    salt: Mapped[str] = mapped_column(String(64), nullable=False)
    verified: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="user")
    custom_claims_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    totp_secret: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    totp_enabled: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    totp_backup_codes_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    disabled: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[int] = mapped_column(Integer, nullable=False)


class OtpCode(Base):
    __tablename__ = "otp_codes"

    project_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    identifier: Mapped[str] = mapped_column(String(255), primary_key=True)
    purpose: Mapped[str] = mapped_column(String(32), primary_key=True)
    code: Mapped[str] = mapped_column(String(16), nullable=False)
    expires_at: Mapped[int] = mapped_column(Integer, nullable=False)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    token: Mapped[str] = mapped_column(String(128), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("end_users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    expires_at: Mapped[int] = mapped_column(Integer, nullable=False)
    revoked: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    device_name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    last_active_at: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class SigningKey(Base):
    __tablename__ = "signing_keys"

    kid: Mapped[str] = mapped_column(String(32), primary_key=True)
    private_pem: Mapped[str] = mapped_column(String(4096), nullable=False)
    public_pem: Mapped[str] = mapped_column(String(2048), nullable=False)
    is_active: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[int] = mapped_column(Integer, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    detail: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[int] = mapped_column(Integer, nullable=False)


class UiPreset(Base):
    __tablename__ = "ui_presets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    is_active: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    config_json: Mapped[str] = mapped_column(String(8192), nullable=False)
    updated_at: Mapped[int] = mapped_column(Integer, nullable=False)


class WebhookEndpoint(Base):
    __tablename__ = "webhook_endpoints"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url: Mapped[str] = mapped_column(String(512), nullable=False)
    secret: Mapped[str] = mapped_column(String(64), nullable=False)
    events_json: Mapped[str] = mapped_column(Text, nullable=False, default='["*"]')
    enabled: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[int] = mapped_column(Integer, nullable=False)


class WebhookDelivery(Base):
    __tablename__ = "webhook_deliveries"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    webhook_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("webhook_endpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    success: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    response_preview: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[int] = mapped_column(Integer, nullable=False)
