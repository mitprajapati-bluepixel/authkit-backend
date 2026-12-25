from __future__ import annotations

from typing import Union

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_project, get_optional_bearer_token
from app.core.exceptions import AppError
from app.core.jwks import verify_rs256_jwt
from app.core.rate_limit import enforce_auth_rate_limit
from app.db.session import get_db
from app.models.entities import Project
from app.schemas.auth import (
    AuthLoginRequest,
    AuthSignupRequest,
    AuthSignupResponse,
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
    VerifyTokenResponse,
)
from app.schemas.common import ErrorResponse
from app.services import auth_service

router = APIRouter(prefix="/auth", tags=["End-User SDK Auth"])


@router.get(
    "/config",
    response_model=RemoteSdkConfigResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Fetch Remote Auth Policy & SDK Config",
)
def auth_remote_config(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> RemoteSdkConfigResponse:
    return auth_service.get_remote_sdk_config(db, project)


@router.post(
    "/signup",
    response_model=AuthSignupResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        401: {"model": ErrorResponse},
        402: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    },
    summary="End-User Sign Up",
    dependencies=[Depends(enforce_auth_rate_limit)],
)
def auth_signup(
    payload: AuthSignupRequest,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> AuthSignupResponse:
    return auth_service.signup_user(db, project, payload)


@router.get(
    "/config",
    response_model=RemoteSdkConfigResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Fetch Remote Auth Policy & SDK Config",
)
def auth_remote_config(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> RemoteSdkConfigResponse:
    return auth_service.get_remote_sdk_config(db, project)


@router.post(
    "/login",
    response_model=SessionResponse,
    responses={
        401: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    },
    summary="End-User Sign In",
    dependencies=[Depends(enforce_auth_rate_limit)],
)
def auth_login(
    payload: AuthLoginRequest,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> SessionResponse:
    return auth_service.login_user(db, project, payload)


@router.get(
    "/config",
    response_model=RemoteSdkConfigResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Fetch Remote Auth Policy & SDK Config",
)
def auth_remote_config(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> RemoteSdkConfigResponse:
    return auth_service.get_remote_sdk_config(db, project)


@router.post(
    "/otp/verify",
    response_model=Union[SessionResponse, VerifyOtpResponse],
    responses={400: {"model": ErrorResponse}, 401: {"model": ErrorResponse}, 429: {"model": ErrorResponse}},
    summary="Verify OTP Code",
    dependencies=[Depends(enforce_auth_rate_limit)],
)
def auth_verify_otp(
    payload: VerifyOtpRequest,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> SessionResponse | VerifyOtpResponse:
    return auth_service.verify_otp(db, project, payload)


@router.get(
    "/config",
    response_model=RemoteSdkConfigResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Fetch Remote Auth Policy & SDK Config",
)
def auth_remote_config(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> RemoteSdkConfigResponse:
    return auth_service.get_remote_sdk_config(db, project)


@router.post(
    "/otp/resend",
    response_model=OtpSentResponse,
    responses={401: {"model": ErrorResponse}, 429: {"model": ErrorResponse}},
    summary="Resend OTP Code",
    dependencies=[Depends(enforce_auth_rate_limit)],
)
def auth_resend_otp(
    payload: ResendOtpRequest,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> OtpSentResponse:
    return auth_service.resend_otp(db, project, payload)


@router.get(
    "/config",
    response_model=RemoteSdkConfigResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Fetch Remote Auth Policy & SDK Config",
)
def auth_remote_config(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> RemoteSdkConfigResponse:
    return auth_service.get_remote_sdk_config(db, project)


@router.post(
    "/forgot-password",
    response_model=OtpSentResponse,
    responses={401: {"model": ErrorResponse}, 429: {"model": ErrorResponse}},
    summary="Request Password Reset OTP",
    dependencies=[Depends(enforce_auth_rate_limit)],
)
def auth_forgot_password(
    payload: ForgotPasswordRequest,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> OtpSentResponse:
    return auth_service.forgot_password(db, project, payload)


@router.get(
    "/config",
    response_model=RemoteSdkConfigResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Fetch Remote Auth Policy & SDK Config",
)
def auth_remote_config(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> RemoteSdkConfigResponse:
    return auth_service.get_remote_sdk_config(db, project)


@router.post(
    "/reset-password",
    response_model=ResetPasswordResponse,
    responses={
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    },
    summary="Reset Password with Verified Reset Token",
    dependencies=[Depends(enforce_auth_rate_limit)],
)
def auth_reset_password(
    payload: ResetPasswordRequest,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> ResetPasswordResponse:
    return auth_service.reset_password(db, project, payload)


@router.get(
    "/config",
    response_model=RemoteSdkConfigResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Fetch Remote Auth Policy & SDK Config",
)
def auth_remote_config(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> RemoteSdkConfigResponse:
    return auth_service.get_remote_sdk_config(db, project)


@router.post(
    "/refresh",
    response_model=SessionResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Rotate Refresh Token & Issue New Session",
)
def auth_refresh(
    payload: RefreshTokenRequest,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> SessionResponse:
    return auth_service.refresh_session(db, project, payload)


@router.get(
    "/config",
    response_model=RemoteSdkConfigResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Fetch Remote Auth Policy & SDK Config",
)
def auth_remote_config(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
) -> RemoteSdkConfigResponse:
    return auth_service.get_remote_sdk_config(db, project)


@router.post(
    "/logout",
    response_model=LogoutResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Revoke User Refresh Tokens",
)
def auth_logout(
    project: Project = Depends(get_current_project),
    bearer_token: str | None = Depends(get_optional_bearer_token),
    db: Session = Depends(get_db),
) -> LogoutResponse:
    return auth_service.logout_user(db, project, bearer_token)


@router.get(
    "/verify-token",
    response_model=VerifyTokenResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Verify End-User Access JWT",
)
def auth_verify_token(
    bearer_token: str | None = Depends(get_optional_bearer_token),
    db: Session = Depends(get_db),
) -> VerifyTokenResponse:
    if not bearer_token:
        raise AppError(401, "Missing Bearer token", "missing_token")
    claims = verify_rs256_jwt(db, bearer_token, expected_scope="user")
    if not claims:
        raise AppError(401, "Invalid or expired token", "invalid_token")
    return VerifyTokenResponse(valid=True, claims=claims)
