from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class AuthSignupRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=255, examples=["user@fitpulse.com"])
    password: str = Field(min_length=6, max_length=128, examples=["UserPass1!"])
    fullName: str | None = Field(default=None, max_length=120, examples=["Alex Rivera"])
    channel: Literal["email", "phone"] = "email"
    customClaims: dict[str, Any] = Field(default_factory=dict)
    customFields: dict[str, str] = Field(default_factory=dict)


class AuthUserOut(BaseModel):
    id: str
    identifier: str
    displayName: str | None = None
    role: str = "user"
    customClaims: dict[str, Any] = Field(default_factory=dict)
    totpEnabled: bool = False


class AuthSignupResponse(BaseModel):
    status: str = Field(examples=["otp_required"])
    debugOtp: str | None = Field(
        default=None,
        description="Returned only when AUTHKIT_DEBUG_OTP=true in development.",
    )
    accessToken: str | None = None
    refreshToken: str | None = None
    expiresInSeconds: int | None = None
    user: AuthUserOut | None = None


class AuthLoginRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=255, examples=["user@fitpulse.com"])
    password: str = Field(min_length=1, max_length=128, examples=["UserPass1!"])


class SessionResponse(BaseModel):
    accessToken: str
    refreshToken: str
    expiresInSeconds: int
    user: AuthUserOut


class VerifyOtpRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=255)
    otp: str = Field(min_length=4, max_length=12)
    purpose: Literal["signup", "forgotpassword", "2fa"] = "signup"


class VerifyOtpResponse(BaseModel):
    verified: bool = True
    resetToken: str | None = Field(
        default=None,
        description="Short-lived token required to call /auth/reset-password when purpose='forgotpassword'.",
    )


class ResendOtpRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=255)
    purpose: Literal["signup", "forgotpassword", "2fa"] = "signup"


class OtpSentResponse(BaseModel):
    sent: bool = True
    debugOtp: str | None = None


class ForgotPasswordRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=255)


class ResetPasswordRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=255)
    newPassword: str = Field(min_length=6, max_length=128)
    resetToken: str = Field(
        min_length=10,
        description="Token issued by /auth/otp/verify with purpose='forgotpassword'.",
    )


class ResetPasswordResponse(BaseModel):
    reset: bool = True
    accessToken: str | None = None
    refreshToken: str | None = None
    expiresInSeconds: int | None = None
    user: AuthUserOut | None = None


class RefreshTokenRequest(BaseModel):
    refreshToken: str = Field(min_length=1)


class LogoutResponse(BaseModel):
    loggedOut: bool = True


class VerifyTokenResponse(BaseModel):
    valid: bool
    claims: dict[str, Any]


class RemoteSdkConfigResponse(BaseModel):
    projectId: str
    plan: str
    allowSignUp: bool
    allowForgotPassword: bool
    requireVerifiedEmail: bool
    minPasswordLength: int
    termsUrl: str | None = None
    privacyUrl: str | None = None
    activePresetName: str = "Default"
    activeUiPreset: dict[str, Any] = Field(default_factory=dict)


class SdkUserSummary(BaseModel):
    id: str
    identifier: str
    displayName: str | None = None
    role: str = "user"
    customClaims: dict[str, Any] = Field(default_factory=dict)
    verified: bool = False
    disabled: bool = False
    totpEnabled: bool = False
    createdAt: int


class SdkUsersResponse(BaseModel):
    users: list[SdkUserSummary]


class ActiveSessionOut(BaseModel):
    id: str
    deviceName: str | None = None
    ipAddress: str | None = None
    lastActiveAt: int
    expiresAt: int


class ActiveSessionsResponse(BaseModel):
    sessions: list[ActiveSessionOut]


class RevokeSessionRequest(BaseModel):
    sessionId: str = Field(min_length=1)


class TotpSetupResponse(BaseModel):
    secret: str
    otpauthUri: str
    backupCodes: list[str]


class TotpVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class TotpStatusResponse(BaseModel):
    totpEnabled: bool
