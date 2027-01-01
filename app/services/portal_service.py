from __future__ import annotations

import json
import secrets
import time

import jwt as pyjwt
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from datetime import datetime, timezone

from app.core.config import get_settings
from app.core.exceptions import AppError
from app.core.jwks import verify_rs256_jwt
from app.core.security import generate_api_key, hash_password, sign_jwt, verify_password
from app.models.entities import (
    AuditLog,
    Developer,
    EndUser,
    Project,
    RefreshToken,
    WebhookDelivery,
    WebhookEndpoint,
)
from app.schemas.portal import (
    AuditLogOut,
    AuditLogsResponse,
    CreateProjectRequest,
    CreateProjectResponse,
    CreateProjectUserRequest,
    CreateWebhookRequest,
    DailyMetricPoint,
    DebugTokenResponse,
    DeleteProjectRoleRequest,
    DeleteProjectRoleResponse,
    DeveloperOut,
    PortalAuthResponse,
    PortalLoginRequest,
    PortalSignupRequest,
    ProjectAnalyticsResponse,
    ProjectListResponse,
    ProjectOut,
    ProjectUserOut,
    ProjectUsersResponse,
    RevokeAllSessionsResponse,
    RoleUsageResponse,
    RotateKeyResponse,
    UpdateProjectPlanRequest,
    UpdateProjectRolesRequest,
    UpdateProjectSettingsRequest,
    UpdateProjectSettingsResponse,
    UpdateProjectUserRequest,
    UserSessionOut,
    UserSessionsResponse,
    WebhookDeliveriesResponse,
    WebhookDeliveryOut,
    WebhookEndpointOut,
    WebhooksResponse,
)
from app.services.audit_service import record_audit_event
from app.services.webhook_service import dispatch_webhook_event

DEFAULT_ROLES = ["user", "pro", "admin"]


def _parse_custom_roles(raw: str | None) -> list[str]:
    if not raw:
        return list(DEFAULT_ROLES)
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            cleaned = [str(r).strip() for r in data if str(r).strip()]
            if cleaned:
                return list(dict.fromkeys(cleaned))
    except Exception:
        pass
    return list(DEFAULT_ROLES)


def _resolve_default_role(raw_default: str | None, roles: list[str]) -> str:
    if raw_default and raw_default in roles:
        return raw_default
    for r in roles:
        if r.lower() == "user":
            return r
    return roles[0] if roles else "user"


def _to_project_out(proj: Project, user_count: int) -> ProjectOut:
    roles = _parse_custom_roles(proj.custom_roles_json)
    return ProjectOut(
        id=proj.id,
        name=proj.name,
        package_name=proj.package_name,
        plan=proj.plan,  # type: ignore[arg-type]
        is_active=bool(getattr(proj, "is_active", 1)),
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
        custom_roles=roles,
        default_role=_resolve_default_role(proj.default_role, roles),
        created_at=proj.created_at,
        user_count=user_count,
    )


def _parse_claims_dict(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def _to_user_out(u: EndUser) -> ProjectUserOut:
    return ProjectUserOut(
        id=u.id,
        identifier=u.identifier,
        display_name=u.display_name,
        verified=u.verified,
        role=u.role,
        custom_claims=_parse_claims_dict(u.custom_claims_json),
        totp_enabled=bool(u.totp_enabled),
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
    return PortalAuthResponse(token=token, developer=DeveloperOut(id=dev_id, email=email, name=name, plan="free"))


def login_developer(db: Session, payload: PortalLoginRequest) -> PortalAuthResponse:
    settings = get_settings()
    email = payload.email.strip().lower()
    dev = db.scalar(select(Developer).where(Developer.email == email))
    if not dev or not verify_password(payload.password, dev.password_hash, dev.salt):
        raise AppError(401, "Invalid email or password", "invalid_credentials")

    # Sync account plan if any existing project was upgraded earlier
    dev_plan = getattr(dev, "plan", "free") or "free"
    if dev_plan == "free":
        has_premium = db.scalar(
            select(Project.id).where(Project.developer_id == dev.id, Project.plan == "premium")
        )
        if has_premium:
            dev_plan = "premium"
            dev.plan = "premium"
            db.commit()

    token = sign_jwt(
        {"sub": dev.id, "email": dev.email, "name": dev.name, "scope": "portal"},
        ttl_seconds=settings.portal_token_ttl_seconds,
    )
    return PortalAuthResponse(
        token=token,
        developer=DeveloperOut(id=dev.id, email=dev.email, name=dev.name, plan=dev_plan),  # type: ignore[arg-type]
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
    dev = db.scalar(select(Developer).where(Developer.id == developer_id))
    account_plan = getattr(dev, "plan", None) or payload.plan
    project_id = f"proj_{secrets.token_hex(6)}"
    api_key = generate_api_key(account_plan)
    now = int(time.time())

    project = Project(
        id=project_id,
        developer_id=developer_id,
        name=payload.name.strip(),
        package_name=payload.packageName.strip(),
        plan=account_plan,
        is_active=1,
        api_key=api_key,
        access_token_ttl_seconds=settings.access_token_ttl_seconds,
        refresh_token_ttl_seconds=settings.refresh_token_ttl_seconds,
        otp_ttl_seconds=settings.otp_ttl_seconds,
        dev_otp_code="123456" if settings.debug_otp else None,
        created_at=now,
    )
    db.add(project)
    db.flush()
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
    dev = db.scalar(select(Developer).where(Developer.id == developer_id))
    if dev:
        dev.plan = payload.plan
    db.execute(
        update(Project).where(Project.developer_id == developer_id).values(plan=payload.plan)
    )
    record_audit_event(db, project.id, "plan_changed", developer_id, "success", f"Account plan set to {payload.plan}")
    db.commit()
    db.refresh(project)
    user_count = db.scalar(select(func.count(EndUser.id)).where(EndUser.project_id == project.id)) or 0
    return UpdateProjectSettingsResponse(project=_to_project_out(project, user_count))


def update_account_plan(
    db: Session, developer_id: str, plan: str
) -> dict[str, Any]:
    dev = db.scalar(select(Developer).where(Developer.id == developer_id))
    if not dev:
        raise AppError(404, "Developer not found", "developer_not_found")
    dev.plan = plan
    db.execute(
        update(Project).where(Project.developer_id == developer_id).values(plan=plan)
    )
    db.commit()
    db.refresh(dev)
    proj_list = list_projects(db, developer_id)
    return {
        "developer": DeveloperOut(id=dev.id, email=dev.email, name=dev.name, plan=dev.plan),  # type: ignore[arg-type]
        "projects": proj_list.projects,
    }


def update_project_status(
    db: Session, developer_id: str, project_id: str, is_active: bool
) -> UpdateProjectSettingsResponse:
    project = _require_owned_project(db, developer_id, project_id)
    project.is_active = 1 if is_active else 0
    record_audit_event(
        db,
        project.id,
        "project_status_changed",
        developer_id,
        "success",
        "Project activated" if is_active else "Project deactivated",
    )
    db.commit()
    db.refresh(project)
    user_count = db.scalar(select(func.count(EndUser.id)).where(EndUser.project_id == project.id)) or 0
    return UpdateProjectSettingsResponse(project=_to_project_out(project, user_count))


def update_project_general(
    db: Session,
    developer_id: str,
    project_id: str,
    name: str,
    package_name: str,
    allowed_sha256: str | None,
    terms_url: str | None,
    privacy_url: str | None,
) -> UpdateProjectSettingsResponse:
    project = _require_owned_project(db, developer_id, project_id)
    project.name = name.strip()
    project.package_name = package_name.strip()
    project.allowed_sha256 = allowed_sha256.strip() if allowed_sha256 else None
    project.terms_url = terms_url.strip() if terms_url else None
    project.privacy_url = privacy_url.strip() if privacy_url else None
    record_audit_event(db, project.id, "project_updated", developer_id, "success", "Updated project general settings")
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


def update_project_roles(
    db: Session, developer_id: str, payload: UpdateProjectRolesRequest
) -> UpdateProjectSettingsResponse:
    project = _require_owned_project(db, developer_id, payload.projectId)
    cleaned: list[str] = []
    seen_lower: set[str] = set()
    for raw_role in payload.roles:
        r = raw_role.strip()
        if r and len(r) <= 32 and r.lower() not in seen_lower:
            cleaned.append(r)
            seen_lower.add(r.lower())
    if not cleaned:
        raise AppError(400, "At least one valid role is required.", "invalid_roles")

    project.custom_roles_json = json.dumps(cleaned)
    if payload.defaultRole is not None:
        dr = payload.defaultRole.strip()
        if dr not in cleaned:
            raise AppError(400, f"Default role '{dr}' must be in the project's roles list.", "invalid_default_role")
        project.default_role = dr
    else:
        project.default_role = _resolve_default_role(project.default_role, cleaned)
    record_audit_event(db, project.id, "roles_updated", developer_id, "success", f"Roles: {', '.join(cleaned)} (default={project.default_role})")
    db.commit()
    db.refresh(project)
    user_count = db.scalar(select(func.count(EndUser.id)).where(EndUser.project_id == project.id)) or 0
    return UpdateProjectSettingsResponse(project=_to_project_out(project, user_count))


def get_project_role_usage(
    db: Session, developer_id: str, project_id: str, role: str
) -> RoleUsageResponse:
    _require_owned_project(db, developer_id, project_id)
    cleaned_role = role.strip()
    count = (
        db.scalar(
            select(func.count(EndUser.id)).where(
                EndUser.project_id == project_id,
                EndUser.role == cleaned_role,
            )
        )
        or 0
    )
    return RoleUsageResponse(role=cleaned_role, user_count=count)


def delete_project_role(
    db: Session, developer_id: str, payload: DeleteProjectRoleRequest
) -> DeleteProjectRoleResponse:
    project = _require_owned_project(db, developer_id, payload.projectId)
    target_role = payload.role.strip()
    roles = _parse_custom_roles(project.custom_roles_json)
    if target_role not in roles:
        raise AppError(404, f"Role '{target_role}' not found.", "role_not_found")
    if len(roles) <= 1:
        raise AppError(400, "At least one role must remain in the project.", "last_role")

    affected_user_ids = list(
        db.scalars(
            select(EndUser.id).where(
                EndUser.project_id == project.id,
                EndUser.role == target_role,
            )
        ).all()
    )
    affected_count = len(affected_user_ids)
    if affected_count > 0 and not payload.confirmDeleteUsers:
        raise AppError(
            400,
            f"{affected_count} user(s) have role '{target_role}'. Confirmation required to delete role and users.",
            "confirmation_required",
        )

    if affected_user_ids:
        db.execute(delete(RefreshToken).where(RefreshToken.user_id.in_(affected_user_ids)))
        db.execute(delete(EndUser).where(EndUser.id.in_(affected_user_ids)))

    next_roles = [r for r in roles if r != target_role]
    project.custom_roles_json = json.dumps(next_roles)
    if project.default_role == target_role or project.default_role not in next_roles:
        project.default_role = _resolve_default_role(None, next_roles)
    record_audit_event(
        db,
        project.id,
        "role_deleted",
        developer_id,
        "success",
        f"Deleted role '{target_role}' and {affected_count} user(s)",
    )
    db.commit()
    db.refresh(project)
    remaining_users = db.scalar(select(func.count(EndUser.id)).where(EndUser.project_id == project.id)) or 0
    return DeleteProjectRoleResponse(
        project=_to_project_out(project, remaining_users),
        deleted_users_count=affected_count,
    )


def create_project_user(
    db: Session, developer_id: str, payload: CreateProjectUserRequest
) -> ProjectUserOut:
    project = _require_owned_project(db, developer_id, payload.projectId)
    identifier = payload.identifier.strip()
    if len(payload.password) < project.min_password_length:
        raise AppError(
            400,
            f"Password must be at least {project.min_password_length} characters.",
            "password_too_short",
        )
    existing = db.scalar(
        select(EndUser).where(EndUser.project_id == project.id, EndUser.identifier == identifier)
    )
    if existing:
        raise AppError(409, "An account with this identifier already exists.", "user_exists")

    pw_hash, salt = hash_password(payload.password)
    role = payload.role.strip() or "user"
    user = EndUser(
        id=f"usr_{secrets.token_hex(6)}",
        project_id=project.id,
        identifier=identifier,
        display_name=payload.displayName.strip() if payload.displayName else None,
        password_hash=pw_hash,
        salt=salt,
        verified=1 if payload.verified else 0,
        role=role,
        custom_claims_json=json.dumps(payload.customClaims) if payload.customClaims else None,
        created_at=int(time.time()),
    )
    db.add(user)
    record_audit_event(
        db,
        project.id,
        "user_created",
        identifier,
        "success",
        f"Created via Portal (role={role}, verified={payload.verified})",
    )
    db.commit()
    db.refresh(user)
    return _to_user_out(user)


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
        dispatch_webhook_event(
            db,
            payload.projectId,
            "user.role_updated",
            {"userId": user.id, "identifier": user.identifier, "role": user.role},
        )
    if payload.customClaims is not None:
        user.custom_claims_json = json.dumps(payload.customClaims)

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
    dispatch_webhook_event(db, project_id, "user.deleted", {"userId": user_id, "identifier": ident})
    db.commit()
    return {"deleted": True}


def list_user_sessions(
    db: Session, developer_id: str, project_id: str, user_id: str
) -> UserSessionsResponse:
    _require_owned_project(db, developer_id, project_id)
    now = int(time.time())
    rows = db.scalars(
        select(RefreshToken)
        .where(
            RefreshToken.project_id == project_id,
            RefreshToken.user_id == user_id,
            RefreshToken.revoked == 0,
            RefreshToken.expires_at > now,
        )
        .order_by(RefreshToken.last_active_at.desc())
    ).all()
    return UserSessionsResponse(
        sessions=[
            UserSessionOut(
                id=r.token[:12],
                device_name=r.device_name or "Mobile Device",
                ip_address=r.ip_address,
                last_active_at=r.last_active_at or r.expires_at,
                expires_at=r.expires_at,
            )
            for r in rows
        ]
    )


def revoke_single_session(
    db: Session, developer_id: str, project_id: str, user_id: str, session_id: str
) -> dict[str, bool]:
    _require_owned_project(db, developer_id, project_id)
    rows = db.scalars(
        select(RefreshToken).where(
            RefreshToken.project_id == project_id,
            RefreshToken.user_id == user_id,
            RefreshToken.revoked == 0,
        )
    ).all()
    revoked = False
    for r in rows:
        if r.token.startswith(session_id) or r.token == session_id:
            r.revoked = 1
            revoked = True
    if revoked:
        record_audit_event(db, project_id, "session_revoked", user_id, "success", f"Session {session_id}")
        db.commit()
    return {"revoked": revoked}


def list_webhooks(db: Session, developer_id: str, project_id: str) -> WebhooksResponse:
    _require_owned_project(db, developer_id, project_id)
    rows = db.scalars(
        select(WebhookEndpoint)
        .where(WebhookEndpoint.project_id == project_id)
        .order_by(WebhookEndpoint.created_at.desc())
    ).all()
    return WebhooksResponse(
        webhooks=[
            WebhookEndpointOut(
                id=w.id,
                url=w.url,
                secret=w.secret,
                events=json.loads(w.events_json or '["*"]'),
                enabled=bool(w.enabled),
                created_at=w.created_at,
            )
            for w in rows
        ]
    )


def create_webhook(
    db: Session, developer_id: str, payload: CreateWebhookRequest
) -> WebhookEndpointOut:
    _require_owned_project(db, developer_id, payload.projectId)
    wh = WebhookEndpoint(
        id=f"wh_{secrets.token_hex(6)}",
        project_id=payload.projectId,
        url=payload.url.strip(),
        secret=f"whsec_{secrets.token_hex(12)}",
        events_json=json.dumps(payload.events or ["*"]),
        enabled=1,
        created_at=int(time.time()),
    )
    db.add(wh)
    db.commit()
    db.refresh(wh)
    return WebhookEndpointOut(
        id=wh.id,
        url=wh.url,
        secret=wh.secret,
        events=json.loads(wh.events_json),
        enabled=True,
        created_at=wh.created_at,
    )


def delete_webhook(db: Session, developer_id: str, project_id: str, webhook_id: str) -> dict[str, bool]:
    _require_owned_project(db, developer_id, project_id)
    wh = db.scalar(
        select(WebhookEndpoint).where(
            WebhookEndpoint.id == webhook_id,
            WebhookEndpoint.project_id == project_id,
        )
    )
    if not wh:
        raise AppError(404, "Webhook not found", "webhook_not_found")
    db.delete(wh)
    db.commit()
    return {"deleted": True}


def list_webhook_deliveries(
    db: Session, developer_id: str, project_id: str
) -> WebhookDeliveriesResponse:
    _require_owned_project(db, developer_id, project_id)
    rows = db.scalars(
        select(WebhookDelivery)
        .where(WebhookDelivery.project_id == project_id)
        .order_by(WebhookDelivery.created_at.desc())
        .limit(40)
    ).all()
    return WebhookDeliveriesResponse(
        deliveries=[
            WebhookDeliveryOut(
                id=d.id,
                webhook_id=d.webhook_id,
                event_type=d.event_type,
                status_code=d.status_code,
                success=bool(d.success),
                response_preview=d.response_preview,
                created_at=d.created_at,
            )
            for d in rows
        ]
    )


def test_webhook(db: Session, developer_id: str, project_id: str, webhook_id: str) -> dict[str, int]:
    _require_owned_project(db, developer_id, project_id)
    sent = dispatch_webhook_event(
        db,
        project_id,
        "webhook.test",
        {"webhookId": webhook_id, "message": "Test event from AuthKit Portal"},
    )
    db.commit()
    return {"dispatched": sent}


def get_project_analytics(
    db: Session, developer_id: str, project_id: str, granularity: str = "week"
) -> ProjectAnalyticsResponse:
    _require_owned_project(db, developer_id, project_id)
    now = int(time.time())
    since_24h = now - 86_400
    days = 1 if granularity == "day" else 30 if granularity == "month" else 7
    since_window = now - days * 86_400

    total_users = db.scalar(select(func.count(EndUser.id)).where(EndUser.project_id == project_id)) or 0
    verified_users = (
        db.scalar(
            select(func.count(EndUser.id)).where(
                EndUser.project_id == project_id,
                EndUser.verified == 1,
            )
        )
        or 0
    )
    active_sessions = (
        db.scalar(
            select(func.count(RefreshToken.token)).where(
                RefreshToken.project_id == project_id,
                RefreshToken.revoked == 0,
                RefreshToken.expires_at > now,
            )
        )
        or 0
    )

    logs = db.scalars(
        select(AuditLog).where(
            AuditLog.project_id == project_id,
            AuditLog.created_at >= since_window,
        )
    ).all()

    signups_24h = 0
    logins_24h = 0
    failures_24h = 0
    buckets: dict[str, dict[str, int]] = {}

    if granularity == "day":
        for offset in range(23, -1, -1):
            label = datetime.fromtimestamp(now - offset * 3600, tz=timezone.utc).strftime("%H:00")
            buckets[label] = {"signups": 0, "logins": 0, "failures": 0}
    else:
        for offset in range(days - 1, -1, -1):
            label = datetime.fromtimestamp(now - offset * 86_400, tz=timezone.utc).strftime("%m-%d")
            buckets[label] = {"signups": 0, "logins": 0, "failures": 0}

    for log in logs:
        label = (
            datetime.fromtimestamp(log.created_at, tz=timezone.utc).strftime("%H:00")
            if granularity == "day"
            else datetime.fromtimestamp(log.created_at, tz=timezone.utc).strftime("%m-%d")
        )
        is_24h = log.created_at >= since_24h
        if log.event_type == "signup":
            if label in buckets:
                buckets[label]["signups"] += 1
            if is_24h:
                signups_24h += 1
        elif log.event_type in ("login_success", "otp_verified", "totp_verified"):
            if label in buckets:
                buckets[label]["logins"] += 1
            if is_24h:
                logins_24h += 1
        elif log.status == "failed":
            if label in buckets:
                buckets[label]["failures"] += 1
            if is_24h:
                failures_24h += 1

    series = [
        DailyMetricPoint(date=d, signups=vals["signups"], logins=vals["logins"], failures=vals["failures"])
        for d, vals in buckets.items()
    ]
    return ProjectAnalyticsResponse(
        total_users=total_users,
        verified_users=verified_users,
        active_sessions=active_sessions,
        signups_24h=signups_24h,
        logins_24h=logins_24h,
        failures_24h=failures_24h,
        series=series,
    )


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
