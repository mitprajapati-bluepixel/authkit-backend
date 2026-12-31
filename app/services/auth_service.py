from __future__ import annotations

import re
import secrets
import time

from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AppError
from app.core.jwks import sign_rs256_jwt, verify_rs256_jwt
from app.core.security import (
    constant_time_equals,
    generate_otp,
    hash_password,
    sign_jwt,
    verify_jwt,
    verify_password,
)
from app.models.entities import EndUser, OtpCode, Project, RefreshToken
from app.schemas.auth import (
    AuthLoginRequest,
    AuthSignupRequest,
    AuthSignupResponse,
    AuthUserOut,
    ForgotPasswordRequest,
    LogoutResponse,
    OtpSentResponse,
    RefreshTokenRequest,
    RemoteSdkConfigResponse,
    ResendOtpRequest,
    ResetPasswordRequest,
    ResetPasswordResponse,
    SessionResponse,
    VerifyOtpRequest,
    VerifyOtpResponse,
)
from app.services.audit_service import record_audit_event
from app.services.ui_preset_service import get_active_preset_for_project


def _enforce_concurrent_session_limit(db: Session, user: EndUser, project: Project) -> None:
    limit = project.max_concurrent_sessions
    if limit <= 0:
        return
    now = int(time.time())
    active_tokens = db.scalars(
        select(RefreshToken)
        .where(
            RefreshToken.user_id == user.id,
            RefreshToken.project_id == project.id,
            RefreshToken.revoked == 0,
            RefreshToken.expires_at >= now,
        )
        .order_by(RefreshToken.expires_at.asc())
    ).all()
    excess = len(active_tokens) - (limit - 1)
    if excess > 0:
        for old_rt in active_tokens[:excess]:
            old_rt.revoked = 1


def _issue_session(db: Session, user: EndUser, project: Project) -> SessionResponse:
    now = int(time.time())
    access_ttl = project.access_token_ttl_seconds
    refresh_ttl = project.refresh_token_ttl_seconds
    _enforce_concurrent_session_limit(db, user, project)

    access_token = sign_rs256_jwt(
        db,
        {
            "sub": user.id,
            "identifier": user.identifier,
            "projectId": project.id,
            "aud": project.id,
            "plan": project.plan,
            "role": user.role,
            "scope": "user",
        },
        ttl_seconds=access_ttl,
    )
    refresh_token = "rt_" + secrets.token_hex(24)
    db.add(
        RefreshToken(
            token=refresh_token,
            user_id=user.id,
            project_id=project.id,
            expires_at=now + refresh_ttl,
            revoked=0,
        )
    )
    db.commit()
    return SessionResponse(
        accessToken=access_token,
        refreshToken=refresh_token,
        expiresInSeconds=access_ttl,
        user=AuthUserOut(
            id=user.id,
            identifier=user.identifier,
            displayName=user.display_name,
            role=user.role,
        ),
    )


def _upsert_otp(db: Session, project: Project, identifier: str, purpose: str) -> str:
    settings = get_settings()
    now = int(time.time())
    code = (
        project.dev_otp_code
        if settings.debug_otp and project.dev_otp_code
        else generate_otp()
    )
    existing = db.scalar(
        select(OtpCode).where(
            OtpCode.project_id == project.id,
            OtpCode.identifier == identifier,
            OtpCode.purpose == purpose,
        )
    )
    if existing:
        existing.code = code
        existing.expires_at = now + project.otp_ttl_seconds
    else:
        db.add(
            OtpCode(
                project_id=project.id,
                identifier=identifier,
                purpose=purpose,
                code=code,
                expires_at=now + project.otp_ttl_seconds,
            )
        )
    return code


def _resolved_flow_flags(
    db: Session, project: Project, preset_cfg: dict | None = None
) -> tuple[bool, bool]:
    if preset_cfg is None:
        _, preset_cfg = get_active_preset_for_project(db, project.id)
    flow_cfg = preset_cfg.get("flow") if isinstance(preset_cfg, dict) else None
    allow_signup = (
        bool(flow_cfg["allowSignUp"])
        if isinstance(flow_cfg, dict) and "allowSignUp" in flow_cfg
        else bool(project.allow_signup)
    )
    allow_forgot = (
        bool(flow_cfg["allowForgotPassword"])
        if isinstance(flow_cfg, dict) and "allowForgotPassword" in flow_cfg
        else bool(project.allow_forgot_password)
    )
    return allow_signup, allow_forgot


def get_remote_sdk_config(db: Session, project: Project) -> RemoteSdkConfigResponse:
    preset_name, preset_cfg = get_active_preset_for_project(db, project.id)
    allow_signup, allow_forgot = _resolved_flow_flags(db, project, preset_cfg)
    return RemoteSdkConfigResponse(
        projectId=project.id,
        plan=project.plan,
        allowSignUp=allow_signup,
        allowForgotPassword=allow_forgot,
        requireVerifiedEmail=bool(project.require_verified_email),
        minPasswordLength=project.min_password_length,
        termsUrl=project.terms_url,
        privacyUrl=project.privacy_url,
        activePresetName=preset_name,
        activeUiPreset=preset_cfg,
    )


def _flatten_widgets(widgets: list[dict]) -> list[dict]:
    out: list[dict] = []
    for w in widgets:
        if not isinstance(w, dict):
            continue
        out.append(w)
        children = w.get("children")
        if isinstance(children, list) and children:
            out.extend(_flatten_widgets(children))
    return out


_PRESET_REGEXES: dict[str, tuple[str, str]] = {
    "email": (r"^[^\s@]+@[^\s@]+\.[^\s@]+$", "Enter a valid email address."),
    "phone_e164": (r"^\+?[1-9]\d{7,14}$", "Enter a valid phone number (8-15 digits)."),
    "medium_password": (r"^(?=.*[A-Z])(?=.*\d).{8,}$", "Password needs 8+ chars, an uppercase letter, and a number."),
    "strong_password": (r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$", "Use 8+ chars with upper, lower, number, and symbol."),
    "digits_6": (r"^\d{6}$", "Enter the 6-digit code."),
}


def _validate_signup_widgets(preset_cfg: dict, payload: AuthSignupRequest) -> None:
    screens = preset_cfg.get("screens") if isinstance(preset_cfg, dict) else None
    signup_screen = screens.get("signup") if isinstance(screens, dict) else None
    if not isinstance(signup_screen, dict) or signup_screen.get("enabled") is False:
        return
    widgets = _flatten_widgets(signup_screen.get("widgets") or [])
    for w in widgets:
        wtype = w.get("type", "")
        role = w.get("fieldRole", "")
        if wtype not in (
            "identifier_input",
            "password_input",
            "full_name_input",
            "phone_input",
            "custom_input",
        ):
            continue
        if role == "confirm_password":
            continue

        if wtype == "identifier_input" or role == "identifier":
            val = payload.identifier or ""
        elif wtype == "password_input" or role == "password":
            val = payload.password or ""
        elif wtype == "full_name_input" or role == "full_name":
            val = payload.fullName or ""
        elif wtype == "phone_input" or role == "phone":
            val = (
                payload.identifier
                if payload.channel == "phone"
                else payload.customFields.get("phone", "")
            )
        else:
            key = (w.get("fieldKey") or w.get("id") or "").strip()
            val = payload.customFields.get(key, "") if key else ""

        label = w.get("text") or w.get("placeholder") or "Field"
        if w.get("required") and not val.strip():
            msg = (w.get("requiredErrorMessage") or "").strip() or f"{label} is required."
            raise AppError(400, msg, "field_required")

        if not val.strip():
            continue

        preset = w.get("validationPreset") or "none"
        if preset == "none" or preset == "match_field":
            continue
        if preset == "min_length":
            min_len = int(w.get("validationMinLength") or 6)
            if len(val) < min_len:
                msg = (w.get("validationErrorMessage") or "").strip() or f"{label} must be at least {min_len} characters."
                raise AppError(400, msg, "field_invalid")
            continue

        pattern = (
            (w.get("validationRegex") or "")
            if preset == "custom_regex"
            else _PRESET_REGEXES.get(preset, ("", ""))[0]
        )
        default_err = _PRESET_REGEXES.get(preset, ("", "Invalid value."))[1]
        if pattern:
            try:
                if not re.search(pattern, val):
                    msg = (w.get("validationErrorMessage") or "").strip() or default_err
                    raise AppError(400, msg, "field_invalid")
            except re.error:
                pass


def signup_user(db: Session, project: Project, payload: AuthSignupRequest) -> AuthSignupResponse:
    settings = get_settings()
    allow_signup, _ = _resolved_flow_flags(db, project)
    if not allow_signup:
        raise AppError(403, "Sign up is currently disabled for this project.", "signup_disabled")

    identifier = payload.identifier.strip()
    if len(payload.password) < project.min_password_length:
        raise AppError(
            400,
            f"Password must be at least {project.min_password_length} characters.",
            "password_too_short",
        )

    if payload.channel == "phone" and project.plan != "premium":
        raise AppError(
            403,
            "Phone/SMS authentication requires a Premium AuthKit key.",
            "premium_required",
        )

    if project.plan == "free":
        user_count = db.scalar(
            select(func.count(EndUser.id)).where(EndUser.project_id == project.id)
        ) or 0
        if user_count >= settings.free_plan_max_users:
            raise AppError(
                402,
                "Free tier user limit reached. Upgrade to Premium.",
                "plan_limit_reached",
            )

    _, preset_cfg = get_active_preset_for_project(db, project.id)
    _validate_signup_widgets(preset_cfg, payload)
    flow_cfg = preset_cfg.get("flow") if isinstance(preset_cfg, dict) else None
    sign_up_mode = flow_cfg.get("signUpMode", "otp") if isinstance(flow_cfg, dict) else "otp"
    is_direct_signup = sign_up_mode == "direct"

    pw_hash, salt = hash_password(payload.password)
    user = EndUser(
        id=f"usr_{secrets.token_hex(6)}",
        project_id=project.id,
        identifier=identifier,
        display_name=payload.fullName.strip() if payload.fullName else None,
        password_hash=pw_hash,
        salt=salt,
        verified=1 if is_direct_signup else 0,
        role="user",
        created_at=int(time.time()),
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(
            409,
            "An account with this identifier already exists.",
            "user_exists",
        ) from exc

    if is_direct_signup:
        session = _issue_session(db, project, user)
        record_audit_event(db, project.id, "signup", identifier, "success", f"Channel: {payload.channel} (direct)")
        db.commit()
        return AuthSignupResponse(
            status="authenticated",
            accessToken=session.accessToken,
            refreshToken=session.refreshToken,
            expiresInSeconds=session.expiresInSeconds,
            user=session.user,
        )

    otp = _upsert_otp(db, project, identifier, "signup")
    record_audit_event(db, project.id, "signup", identifier, "success", f"Channel: {payload.channel}")
    db.commit()

    return AuthSignupResponse(
        status="otp_required",
        debugOtp=otp if settings.debug_otp else None,
    )


def login_user(db: Session, project: Project, payload: AuthLoginRequest) -> SessionResponse:
    identifier = payload.identifier.strip()
    now = int(time.time())
    user = db.scalar(
        select(EndUser).where(
            EndUser.project_id == project.id,
            EndUser.identifier == identifier,
        )
    )
    if not user:
        record_audit_event(db, project.id, "login_failed", identifier, "failed", "Unknown user")
        db.commit()
        raise AppError(401, "Invalid credentials", "invalid_credentials")

    if user.disabled:
        record_audit_event(db, project.id, "login_blocked", identifier, "failed", "User disabled")
        db.commit()
        raise AppError(403, "This account has been disabled.", "account_disabled")

    if user.locked_until > now:
        remaining = user.locked_until - now
        record_audit_event(db, project.id, "login_blocked", identifier, "failed", "Account locked")
        db.commit()
        raise AppError(
            423,
            f"Account temporarily locked due to failed logins. Try again in {remaining}s.",
            "account_locked",
        )

    if not verify_password(payload.password, user.password_hash, user.salt):
        user.failed_login_attempts += 1
        max_attempts = project.max_failed_login_attempts
        if max_attempts > 0 and user.failed_login_attempts >= max_attempts:
            user.locked_until = now + project.lockout_seconds
            record_audit_event(
                db, project.id, "account_locked", identifier, "failed", f"Locked for {project.lockout_seconds}s"
            )
        else:
            record_audit_event(db, project.id, "login_failed", identifier, "failed", "Invalid password")
        db.commit()
        raise AppError(401, "Invalid credentials", "invalid_credentials")

    if project.require_verified_email and user.verified != 1:
        _upsert_otp(db, project, identifier, "signup")
        record_audit_event(
            db, project.id, "login_unverified", identifier, "failed", "Redirected to OTP verification"
        )
        db.commit()
        raise AppError(403, "Account is not verified. Complete OTP verification first.", "account_not_verified")

    user.failed_login_attempts = 0
    user.locked_until = 0

    _, preset_cfg = get_active_preset_for_project(db, project.id)
    flow_cfg = preset_cfg.get("flow") if isinstance(preset_cfg, dict) else None
    if isinstance(flow_cfg, dict) and flow_cfg.get("requireTwoFactor") is True:
        _upsert_otp(db, project, identifier, "2fa")
        record_audit_event(
            db, project.id, "login_2fa_required", identifier, "success", "2FA challenge issued"
        )
        db.commit()
        raise AppError(403, "Two-factor verification required.", "two_factor_required")

    record_audit_event(db, project.id, "login_success", identifier, "success", f"Role: {user.role}")
    return _issue_session(db, user, project)


def verify_otp(
    db: Session, project: Project, payload: VerifyOtpRequest
) -> SessionResponse | VerifyOtpResponse:
    settings = get_settings()
    identifier = payload.identifier.strip()
    now = int(time.time())

    row = db.scalar(
        select(OtpCode).where(
            OtpCode.project_id == project.id,
            OtpCode.identifier == identifier,
            OtpCode.purpose == payload.purpose,
        )
    )
    if not row or row.expires_at < now or not constant_time_equals(row.code, payload.otp.strip()):
        record_audit_event(db, project.id, "otp_failed", identifier, "failed", payload.purpose)
        db.commit()
        raise AppError(400, "Invalid or expired verification code", "invalid_otp")

    db.execute(
        delete(OtpCode).where(
            OtpCode.project_id == project.id,
            OtpCode.identifier == identifier,
            OtpCode.purpose == payload.purpose,
        )
    )

    if payload.purpose in ("signup", "2fa"):
        user = db.scalar(
            select(EndUser).where(
                EndUser.project_id == project.id,
                EndUser.identifier == identifier,
            )
        )
        if not user:
            db.commit()
            raise AppError(404, "Account not found", "user_not_found")
        if payload.purpose == "signup":
            user.verified = 1
        record_audit_event(db, project.id, "otp_verified", identifier, "success", payload.purpose)
        return _issue_session(db, user, project)

    record_audit_event(db, project.id, "otp_verified", identifier, "success", "forgotpassword")
    db.commit()
    reset_token = sign_jwt(
        {
            "sub": identifier,
            "identifier": identifier,
            "projectId": project.id,
            "scope": "password_reset",
        },
        ttl_seconds=settings.reset_token_ttl_seconds,
    )
    return VerifyOtpResponse(verified=True, resetToken=reset_token)


def resend_otp(db: Session, project: Project, payload: ResendOtpRequest) -> OtpSentResponse:
    settings = get_settings()
    otp = _upsert_otp(db, project, payload.identifier.strip(), payload.purpose)
    db.commit()
    return OtpSentResponse(sent=True, debugOtp=otp if settings.debug_otp else None)


def forgot_password(
    db: Session, project: Project, payload: ForgotPasswordRequest
) -> OtpSentResponse:
    _, allow_forgot = _resolved_flow_flags(db, project)
    if not allow_forgot:
        raise AppError(403, "Password reset is disabled for this project.", "forgot_password_disabled")

    settings = get_settings()
    identifier = payload.identifier.strip()
    user = db.scalar(
        select(EndUser).where(
            EndUser.project_id == project.id,
            EndUser.identifier == identifier,
        )
    )
    if not user:
        return OtpSentResponse(sent=True, debugOtp=None)

    otp = _upsert_otp(db, project, identifier, "forgotpassword")
    db.commit()
    return OtpSentResponse(sent=True, debugOtp=otp if settings.debug_otp else None)


def reset_password(
    db: Session, project: Project, payload: ResetPasswordRequest
) -> ResetPasswordResponse:
    if not project.allow_forgot_password:
        raise AppError(403, "Password reset is disabled for this project.", "forgot_password_disabled")

    if len(payload.newPassword) < project.min_password_length:
        raise AppError(
            400,
            f"Password must be at least {project.min_password_length} characters.",
            "password_too_short",
        )

    identifier = payload.identifier.strip()
    claims = verify_jwt(payload.resetToken, expected_scope="password_reset")
    if (
        not claims
        or claims.get("projectId") != project.id
        or claims.get("identifier") != identifier
    ):
        raise AppError(401, "Invalid or expired password reset token", "invalid_reset_token")

    user = db.scalar(
        select(EndUser).where(
            EndUser.project_id == project.id,
            EndUser.identifier == identifier,
        )
    )
    if not user:
        raise AppError(404, "Account not found", "user_not_found")

    pw_hash, salt = hash_password(payload.newPassword)
    user.password_hash = pw_hash
    user.salt = salt
    user.failed_login_attempts = 0
    user.locked_until = 0

    db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user.id, RefreshToken.project_id == project.id)
        .values(revoked=1)
    )
    record_audit_event(db, project.id, "password_reset", identifier, "success", "Password updated")
    db.commit()
    return ResetPasswordResponse(reset=True)


def refresh_session(
    db: Session, project: Project, payload: RefreshTokenRequest
) -> SessionResponse:
    now = int(time.time())
    rt = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token == payload.refreshToken.strip(),
            RefreshToken.project_id == project.id,
        )
    )
    if not rt:
        raise AppError(401, "Invalid or expired refresh token", "invalid_refresh_token")

    if rt.revoked == 1:
        if project.refresh_reuse_detection:
            db.execute(
                update(RefreshToken)
                .where(RefreshToken.user_id == rt.user_id, RefreshToken.project_id == project.id)
                .values(revoked=1)
            )
            record_audit_event(
                db, project.id, "refresh_reuse_detected", rt.user_id, "failed", "Revoked all user sessions"
            )
            db.commit()
        raise AppError(401, "Invalid or expired refresh token", "invalid_refresh_token")

    if rt.expires_at < now:
        raise AppError(401, "Invalid or expired refresh token", "invalid_refresh_token")

    user = db.scalar(select(EndUser).where(EndUser.id == rt.user_id))
    if not user or user.disabled:
        raise AppError(401, "User not found or disabled", "user_not_found")

    rt.revoked = 1
    record_audit_event(db, project.id, "token_refreshed", user.identifier, "success", "Rotated refresh token")
    return _issue_session(db, user, project)


def logout_user(db: Session, project: Project, bearer_token: str | None) -> LogoutResponse:
    if bearer_token:
        claims = verify_rs256_jwt(db, bearer_token, expected_scope="user")
        if claims and claims.get("projectId") == project.id:
            db.execute(
                update(RefreshToken)
                .where(
                    RefreshToken.user_id == claims["sub"],
                    RefreshToken.project_id == project.id,
                )
                .values(revoked=1)
            )
            record_audit_event(
                db, project.id, "logout", str(claims.get("identifier", claims["sub"])), "success", "User signed out"
            )
            db.commit()
    return LogoutResponse(loggedOut=True)
