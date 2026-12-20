from __future__ import annotations

import secrets
import time

import jwt as pyjwt
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AppError
from app.core.jwks import verify_rs256_jwt
from app.core.security import generate_api_key, hash_password, sign_jwt, verify_password
from app.models.entities import AuditLog, Developer, EndUser, Project, RefreshToken
from app.schemas.portal import (
    AuditLogOut,
    AuditLogsResponse,
    CreateProjectRequest,
    CreateProjectResponse,
    DebugTokenResponse,
    DeveloperOut,
    PortalAuthResponse,
    PortalLoginRequest,
    PortalSignupRequest,
    ProjectListResponse,
    ProjectOut,
    ProjectUserOut,
    ProjectUsersResponse,
    RevokeAllSessionsResponse,
    RotateKeyResponse,
    UpdateProjectPlanRequest,
    UpdateProjectSettingsRequest,
    UpdateProjectSettingsResponse,
    UpdateProjectUserRequest,
)
from app.services.audit_service import record_audit_event


def _to_project_out(proj: Project, user_count: int) -> ProjectOut:
    return ProjectOut(
        id=proj.id,
        name=proj.name,
        package_name=proj.package_name,
        plan=proj.plan,  # type: ignore[arg-type]
        api_key=proj.api_key,
        access_token_ttl_seconds=proj.access_token_ttl_seconds,
        refresh_token_ttl_seconds=proj.refresh_token_ttl_seconds,
        otp_ttl_seconds=proj.otp_ttl_seconds,
        dev_otp_code=proj.dev_otp_code,
        require_verified_email=bool(proj.require_verified_email),
        allow_signup=bool(proj.allow_signup),
        allow_forgot_password=bool(proj.allow_forgot_password),
        min_password_length=proj.min_password_length,
        max_failed_login_attempts=proj.max_failed_login_attempts,
        lockout_seconds=proj.lockout_seconds,
        max_concurrent_sessions=proj.max_concurrent_sessions,
        refresh_reuse_detection=bool(proj.refresh_reuse_detection),
        allowed_sha256=proj.allowed_sha256,
        terms_url=proj.terms_url,
        privacy_url=proj.privacy_url,
        created_at=proj.created_at,
        user_count=user_count,
    )


def _to_user_out(u: EndUser) -> ProjectUserOut:
    return ProjectUserOut(
        id=u.id,
        identifier=u.identifier,
        display_name=u.display_name,
        verified=u.verified,
        role=u.role,
        disabled=bool(u.disabled),
        failed_login_attempts=u.failed_login_attempts,
        locked_until=u.locked_until,
        created_at=u.created_at,
    )


def _require_owned_project(db: Session, developer_id: str, project_id: str) -> Project:
    project = db.scalar(
        select(Project).where(Project.id == project_id, Project.developer_id == developer_id)
    )
    if not project:
        raise AppError(404, "Project not found", "project_not_found")
    return project


def signup_developer(db: Session, payload: PortalSignupRequest) -> PortalAuthResponse:
    settings = get_settings()
    email = payload.email.strip().lower()
    name = payload.name.strip() or email.split("@")[0]
    pw_hash, salt = hash_password(payload.password)
    dev_id = f"dev_{secrets.token_hex(6)}"
    now = int(time.time())

    dev = Developer(
        id=dev_id,
        email=email,
        name=name,
        password_hash=pw_hash,
        salt=salt,
        created_at=now,
    )
    db.add(dev)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(409, "Developer account already exists", "developer_exists") from exc

    token = sign_jwt(
        {"sub": dev_id, "email": email, "name": name, "scope": "portal"},
        ttl_seconds=settings.portal_token_ttl_seconds,
    )
    return PortalAuthResponse(token=token, developer=DeveloperOut(id=dev_id, email=email, name=name))


def login_developer(db: Session, payload: PortalLoginRequest) -> PortalAuthResponse:
    settings = get_settings()
    email = payload.email.strip().lower()
    dev = db.scalar(select(Developer).where(Developer.email == email))
    if not dev or not verify_password(payload.password, dev.password_hash, dev.salt):
        raise AppError(401, "Invalid email or password", "invalid_credentials")

    token = sign_jwt(
        {"sub": dev.id, "email": dev.email, "name": dev.name, "scope": "portal"},
        ttl_seconds=settings.portal_token_ttl_seconds,
    )
    return PortalAuthResponse(
        token=token,
        developer=DeveloperOut(id=dev.id, email=dev.email, name=dev.name),
    )


def list_projects(db: Session, developer_id: str) -> ProjectListResponse:
    user_count_sq = (
        select(EndUser.project_id, func.count(EndUser.id).label("cnt"))
        .group_by(EndUser.project_id)
        .subquery()
    )
    stmt = (
        select(Project, func.coalesce(user_count_sq.c.cnt, 0))
        .outerjoin(user_count_sq, Project.id == user_count_sq.c.project_id)
        .where(Project.developer_id == developer_id)
        .order_by(Project.created_at.desc())
    )
    rows = db.execute(stmt).all()
    return ProjectListResponse(projects=[_to_project_out(proj, count) for proj, count in rows])


def create_project(
    db: Session, developer_id: str, payload: CreateProjectRequest
) -> CreateProjectResponse:
    settings = get_settings()
    project_id = f"proj_{secrets.token_hex(6)}"
    api_key = generate_api_key(payload.plan)
    now = int(time.time())

    project = Project(
        id=project_id,
        developer_id=developer_id,
        name=payload.name.strip(),
        package_name=payload.packageName.strip(),
        plan=payload.plan,
        api_key=api_key,
        access_token_ttl_seconds=settings.access_token_ttl_seconds,
        refresh_token_ttl_seconds=settings.refresh_token_ttl_seconds,
        otp_ttl_seconds=settings.otp_ttl_seconds,
        dev_otp_code="123456" if settings.debug_otp else None,
        created_at=now,
    )
    db.add(project)
    record_audit_event(db, project_id, "project_created", developer_id, "success", f"Plan: {payload.plan}")
    db.commit()
    db.refresh(project)
    return CreateProjectResponse(project=_to_project_out(project, 0))


def delete_project(db: Session, developer_id: str, project_id: str) -> dict[str, bool]:
    project = _require_owned_project(db, developer_id, project_id)
    db.delete(project)
    db.commit()
    return {"deleted": True}


def update_project_plan(
    db: Session, developer_id: str, payload: UpdateProjectPlanRequest
) -> UpdateProjectSettingsResponse:
    project = _require_owned_project(db, developer_id, payload.projectId)
    project.plan = payload.plan
    record_audit_event(db, project.id, "plan_changed", developer_id, "success", f"Plan set to {payload.plan}")
    db.commit()
    db.refresh(project)
    user_count = db.scalar(select(func.count(EndUser.id)).where(EndUser.project_id == project.id)) or 0
    return UpdateProjectSettingsResponse(project=_to_project_out(project, user_count))


def rotate_project_key(db: Session, developer_id: str, project_id: str) -> RotateKeyResponse:
    project = _require_owned_project(db, developer_id, project_id)
    new_key = generate_api_key(project.plan)
    project.api_key = new_key
    record_audit_event(db, project.id, "key_rotated", developer_id, "success", "API key rotated")
    db.commit()
    return RotateKeyResponse(api_key=new_key)


def revoke_all_project_sessions(
    db: Session, developer_id: str, project_id: str
) -> RevokeAllSessionsResponse:
    project = _require_owned_project(db, developer_id, project_id)
    res = db.execute(
        update(RefreshToken)
        .where(RefreshToken.project_id == project.id, RefreshToken.revoked == 0)
        .values(revoked=1)
    )
    record_audit_event(
        db, project.id, "sessions_revoked", developer_id, "success", f"Revoked {res.rowcount or 0} active tokens"
    )
    db.commit()
    return RevokeAllSessionsResponse(revoked_count=res.rowcount or 0)


def update_project_settings(
    db: Session, developer_id: str, payload: UpdateProjectSettingsRequest
) -> UpdateProjectSettingsResponse:
    project = _require_owned_project(db, developer_id, payload.projectId)
    project.access_token_ttl_seconds = payload.access_token_ttl_seconds
    project.refresh_token_ttl_seconds = payload.refresh_token_ttl_seconds
    project.otp_ttl_seconds = payload.otp_ttl_seconds
    project.dev_otp_code = payload.dev_otp_code.strip() if payload.dev_otp_code else None
    project.require_verified_email = 1 if payload.require_verified_email else 0
    project.allow_signup = 1 if payload.allow_signup else 0
    project.allow_forgot_password = 1 if payload.allow_forgot_password else 0
    project.min_password_length = payload.min_password_length
    project.max_failed_login_attempts = payload.max_failed_login_attempts
    project.lockout_seconds = payload.lockout_seconds
    project.max_concurrent_sessions = payload.max_concurrent_sessions
    project.refresh_reuse_detection = 1 if payload.refresh_reuse_detection else 0
    project.allowed_sha256 = payload.allowed_sha256.strip() if payload.allowed_sha256 else None
    project.terms_url = payload.terms_url.strip() if payload.terms_url else None
    project.privacy_url = payload.privacy_url.strip() if payload.privacy_url else None

    record_audit_event(db, project.id, "settings_updated", developer_id, "success", "Updated auth & token policy")
    db.commit()
    db.refresh(project)
    user_count = db.scalar(select(func.count(EndUser.id)).where(EndUser.project_id == project.id)) or 0
    return UpdateProjectSettingsResponse(project=_to_project_out(project, user_count))


def list_project_users(db: Session, developer_id: str, project_id: str) -> ProjectUsersResponse:
    _require_owned_project(db, developer_id, project_id)
    users = db.scalars(
        select(EndUser)
        .where(EndUser.project_id == project_id)
        .order_by(EndUser.created_at.desc())
    ).all()
    return ProjectUsersResponse(users=[_to_user_out(u) for u in users])


def update_project_user(
    db: Session, developer_id: str, payload: UpdateProjectUserRequest
) -> ProjectUserOut:
    _require_owned_project(db, developer_id, payload.projectId)
    user = db.scalar(
        select(EndUser).where(EndUser.id == payload.userId, EndUser.project_id == payload.projectId)
    )
    if not user:
        raise AppError(404, "User not found", "user_not_found")

    if payload.verified is not None:
        user.verified = 1 if payload.verified else 0
    if payload.disabled is not None:
        user.disabled = 1 if payload.disabled else 0
        if not payload.disabled:
            user.failed_login_attempts = 0
            user.locked_until = 0
    if payload.role is not None:
        user.role = payload.role.strip()

    record_audit_event(db, payload.projectId, "user_updated", user.identifier, "success", f"Role={user.role}, disabled={bool(user.disabled)}")
    db.commit()
    db.refresh(user)
    return _to_user_out(user)


def revoke_user_sessions(db: Session, developer_id: str, project_id: str, user_id: str) -> dict[str, bool]:
    _require_owned_project(db, developer_id, project_id)
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.project_id == project_id, RefreshToken.user_id == user_id)
        .values(revoked=1)
    )
    record_audit_event(db, project_id, "user_sessions_revoked", user_id, "success", "All user sessions revoked")
    db.commit()
    return {"revoked": True}


def delete_project_user(db: Session, developer_id: str, project_id: str, user_id: str) -> dict[str, bool]:
    _require_owned_project(db, developer_id, project_id)
    user = db.scalar(select(EndUser).where(EndUser.id == user_id, EndUser.project_id == project_id))
    if not user:
        raise AppError(404, "User not found", "user_not_found")
    ident = user.identifier
    db.execute(delete(RefreshToken).where(RefreshToken.user_id == user_id))
    db.delete(user)
    record_audit_event(db, project_id, "user_deleted", ident, "success", "User removed by developer")
    db.commit()
    return {"deleted": True}


def list_project_logs(db: Session, developer_id: str, project_id: str) -> AuditLogsResponse:
    _require_owned_project(db, developer_id, project_id)
    logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.project_id == project_id)
        .order_by(AuditLog.created_at.desc())
        .limit(100)
    ).all()
    return AuditLogsResponse(
        logs=[
            AuditLogOut(
                id=l.id,
                event_type=l.event_type,
                actor=l.actor,
                status=l.status,
                detail=l.detail,
                created_at=l.created_at,
            )
            for l in logs
        ]
    )


def debug_access_token(db: Session, token: str) -> DebugTokenResponse:
    try:
        header = pyjwt.get_unverified_header(token)
    except Exception as exc:
        return DebugTokenResponse(valid=False, error=f"Malformed JWT header: {exc}")

    claims = verify_rs256_jwt(db, token, expected_scope="user")
    if not claims:
        try:
            unverified = pyjwt.decode(token, options={"verify_signature": False})
        except Exception:
            unverified = {}
        return DebugTokenResponse(
            valid=False,
            header=header,
            claims=unverified,
            error="Signature invalid, wrong issuer/scope, or token expired",
        )
    return DebugTokenResponse(valid=True, header=header, claims=claims)
