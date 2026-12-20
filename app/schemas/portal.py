from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, EmailStr, Field


class PortalSignupRequest(BaseModel):
    email: EmailStr = Field(examples=["dev@company.com"])
    name: str = Field(default="", max_length=120, examples=["Aarav Patel"])
    password: str = Field(min_length=6, max_length=128, examples=["Password123!"])


class PortalLoginRequest(BaseModel):
    email: EmailStr = Field(examples=["dev@company.com"])
    password: str = Field(min_length=1, max_length=128, examples=["Password123!"])


class DeveloperOut(BaseModel):
    id: str
    email: str
    name: str


class PortalAuthResponse(BaseModel):
    token: str
    developer: DeveloperOut


class CreateProjectRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120, examples=["FitPulse Android"])
    packageName: str = Field(
        min_length=3,
        max_length=255,
        pattern=r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$",
        examples=["com.company.fitpulse"],
    )
    plan: Literal["free", "premium"] = "free"


class ProjectOut(BaseModel):
    id: str
    name: str
    package_name: str
    plan: Literal["free", "premium"]
    api_key: str
    access_token_ttl_seconds: int = 900
    refresh_token_ttl_seconds: int = 2_592_000
    otp_ttl_seconds: int = 300
    dev_otp_code: str | None = "123456"
    require_verified_email: bool = True
    allow_signup: bool = True
    allow_forgot_password: bool = True
    min_password_length: int = 6
    max_failed_login_attempts: int = 5
    lockout_seconds: int = 900
    max_concurrent_sessions: int = 5
    refresh_reuse_detection: bool = True
    allowed_sha256: str | None = None
    terms_url: str | None = None
    privacy_url: str | None = None
    created_at: int
    user_count: int = 0


class UpdateProjectSettingsRequest(BaseModel):
    projectId: str = Field(min_length=1)
    access_token_ttl_seconds: int = Field(ge=60, le=86_400)
    refresh_token_ttl_seconds: int = Field(ge=300, le=31_536_000)
    otp_ttl_seconds: int = Field(ge=60, le=3_600)
    dev_otp_code: str | None = Field(default="123456", max_length=12)
    require_verified_email: bool = True
    allow_signup: bool = True
    allow_forgot_password: bool = True
    min_password_length: int = Field(default=6, ge=6, le=32)
    max_failed_login_attempts: int = Field(default=5, ge=0, le=20)
    lockout_seconds: int = Field(default=900, ge=60, le=86_400)
    max_concurrent_sessions: int = Field(default=5, ge=0, le=20)
    refresh_reuse_detection: bool = True
    allowed_sha256: str | None = Field(default=None, max_length=512)
    terms_url: str | None = Field(default=None, max_length=512)
    privacy_url: str | None = Field(default=None, max_length=512)


class UpdateProjectSettingsResponse(BaseModel):
    project: ProjectOut


class UpdateProjectPlanRequest(BaseModel):
    projectId: str = Field(min_length=1)
    plan: Literal["free", "premium"]


class CreateProjectResponse(BaseModel):
    project: ProjectOut


class ProjectListResponse(BaseModel):
    projects: list[ProjectOut]


class RotateKeyRequest(BaseModel):
    projectId: str = Field(min_length=1, examples=["proj_abc123"])


class RotateKeyResponse(BaseModel):
    api_key: str


class RevokeAllSessionsRequest(BaseModel):
    projectId: str = Field(min_length=1)


class RevokeAllSessionsResponse(BaseModel):
    revoked_count: int


class ProjectUserOut(BaseModel):
    id: str
    identifier: str
    display_name: str | None = None
    verified: int
    role: str = "user"
    disabled: bool = False
    failed_login_attempts: int = 0
    locked_until: int = 0
    created_at: int


class ProjectUsersResponse(BaseModel):
    users: list[ProjectUserOut]


class UpdateProjectUserRequest(BaseModel):
    projectId: str = Field(min_length=1)
    userId: str = Field(min_length=1)
    verified: bool | None = None
    disabled: bool | None = None
    role: str | None = Field(default=None, min_length=1, max_length=32)


class UserActionRequest(BaseModel):
    projectId: str = Field(min_length=1)
    userId: str = Field(min_length=1)


class AuditLogOut(BaseModel):
    id: str
    event_type: str
    actor: str
    status: str
    detail: str
    created_at: int


class AuditLogsResponse(BaseModel):
    logs: list[AuditLogOut]


class DebugTokenRequest(BaseModel):
    token: str = Field(min_length=10)


class DebugTokenResponse(BaseModel):
    valid: bool
    header: dict[str, Any] = Field(default_factory=dict)
    claims: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class UiPresetConfig(BaseModel):
    isDark: bool = False
    primaryColor: str = Field(default="#111827", pattern=r"^#[0-9a-fA-F]{6}$")
    backgroundColor: str = Field(default="#FFFFFF", pattern=r"^#[0-9a-fA-F]{6}$")
    surfaceColor: str = Field(default="#F9FAFB", pattern=r"^#[0-9a-fA-F]{6}$")
    textColor: str = Field(default="#111827", pattern=r"^#[0-9a-fA-F]{6}$")
    secondaryTextColor: str = Field(default="#6B7280", pattern=r"^#[0-9a-fA-F]{6}$")
    borderColor: str = Field(default="#E5E7EB", pattern=r"^#[0-9a-fA-F]{6}$")
    cornerRadiusDp: int = Field(default=12, ge=0, le=32)
    title: str = Field(default="", max_length=80)
    subtitle: str = Field(default="", max_length=160)
    logoText: str = Field(default="", max_length=8)
    loginButtonText: str = Field(default="Sign in", max_length=40)
    signUpButtonText: str = Field(default="Create account", max_length=40)
    identifierLabel: str = Field(default="Email", max_length=40)
    showLogo: bool = True
    showPasswordStrength: bool = True
    showTerms: bool = True
    showSocialButtons: bool = False
    headerAlignment: Literal["center", "start"] = "center"
    screenGradientEnabled: bool = False
    screenGradientEnd: str = Field(default="#E2E8F0", pattern=r"^#[0-9a-fA-F]{6}$")
    screenPadding: int = Field(default=18, ge=8, le=40)
    canvasWidgets: list[dict[str, Any]] = Field(default_factory=list)
    screens: dict[str, Any] = Field(default_factory=dict)
    flow: dict[str, Any] = Field(default_factory=dict)
    createdAt: int | None = None


class UiPresetOut(BaseModel):
    id: str
    name: str
    is_active: bool
    config: UiPresetConfig
    updated_at: int


class UiPresetsResponse(BaseModel):
    presets: list[UiPresetOut]


class SaveUiPresetRequest(BaseModel):
    projectId: str = Field(min_length=1)
    presetId: str | None = None
    name: str = Field(min_length=1, max_length=80)
    config: UiPresetConfig
    activate: bool = False


class SaveUiPresetResponse(BaseModel):
    preset: UiPresetOut


class ActivateUiPresetRequest(BaseModel):
    projectId: str = Field(min_length=1)
    presetId: str = Field(min_length=1)
