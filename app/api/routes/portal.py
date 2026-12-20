from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_developer
from app.core.rate_limit import enforce_auth_rate_limit
from app.db.session import get_db
from app.schemas.common import ErrorResponse
from app.schemas.portal import (
    ActivateUiPresetRequest,
    AuditLogsResponse,
    CreateProjectRequest,
    CreateProjectResponse,
    DebugTokenRequest,
    DebugTokenResponse,
    PortalAuthResponse,
    PortalLoginRequest,
    PortalSignupRequest,
    ProjectListResponse,
    ProjectUserOut,
    ProjectUsersResponse,
    RevokeAllSessionsRequest,
    RevokeAllSessionsResponse,
    RotateKeyRequest,
    RotateKeyResponse,
    SaveUiPresetRequest,
    SaveUiPresetResponse,
    UiPresetsResponse,
    UpdateProjectPlanRequest,
    UpdateProjectSettingsRequest,
    UpdateProjectSettingsResponse,
    UpdateProjectUserRequest,
    UserActionRequest,
)
from app.services import portal_service, ui_preset_service

router = APIRouter(prefix="/portal", tags=["Developer Portal"])


@router.post(
    "/signup",
    response_model=PortalAuthResponse,
    status_code=status.HTTP_201_CREATED,
    responses={409: {"model": ErrorResponse}, 429: {"model": ErrorResponse}},
    summary="Create Developer Account",
    dependencies=[Depends(enforce_auth_rate_limit)],
)
def portal_signup(
    payload: PortalSignupRequest,
    db: Session = Depends(get_db),
) -> PortalAuthResponse:
    return portal_service.signup_developer(db, payload)


@router.post(
    "/login",
    response_model=PortalAuthResponse,
    responses={401: {"model": ErrorResponse}, 429: {"model": ErrorResponse}},
    summary="Developer Sign In",
    dependencies=[Depends(enforce_auth_rate_limit)],
)
def portal_login(
    payload: PortalLoginRequest,
    db: Session = Depends(get_db),
) -> PortalAuthResponse:
    return portal_service.login_developer(db, payload)


@router.get(
    "/projects",
    response_model=ProjectListResponse,
    responses={401: {"model": ErrorResponse}},
    summary="List Developer Projects",
)
def list_projects(
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> ProjectListResponse:
    return portal_service.list_projects(db, developer["sub"])


@router.post(
    "/projects",
    response_model=CreateProjectResponse,
    status_code=status.HTTP_201_CREATED,
    responses={401: {"model": ErrorResponse}},
    summary="Create Project & Generate API Key",
)
def create_project(
    payload: CreateProjectRequest,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> CreateProjectResponse:
    return portal_service.create_project(db, developer["sub"], payload)


@router.delete(
    "/projects/{project_id}",
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Delete Project",
)
def delete_project(
    project_id: str,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    return portal_service.delete_project(db, developer["sub"], project_id)


@router.post(
    "/projects/plan",
    response_model=UpdateProjectSettingsResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Switch Project Plan",
)
def update_project_plan(
    payload: UpdateProjectPlanRequest,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> UpdateProjectSettingsResponse:
    return portal_service.update_project_plan(db, developer["sub"], payload)


@router.post(
    "/projects/rotate-key",
    response_model=RotateKeyResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Rotate Project API Key",
)
def rotate_project_key(
    payload: RotateKeyRequest,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> RotateKeyResponse:
    return portal_service.rotate_project_key(db, developer["sub"], payload.projectId)


@router.post(
    "/projects/revoke-all-sessions",
    response_model=RevokeAllSessionsResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Revoke All Active End-User Sessions in Project",
)
def revoke_all_sessions(
    payload: RevokeAllSessionsRequest,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> RevokeAllSessionsResponse:
    return portal_service.revoke_all_project_sessions(db, developer["sub"], payload.projectId)


@router.post(
    "/projects/settings",
    response_model=UpdateProjectSettingsResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Update Project Auth, Security & Token Configuration",
)
def update_project_settings(
    payload: UpdateProjectSettingsRequest,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> UpdateProjectSettingsResponse:
    return portal_service.update_project_settings(db, developer["sub"], payload)


@router.get(
    "/projects/users",
    response_model=ProjectUsersResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="List End-Users in a Project",
)
def list_project_users(
    projectId: str = Query(..., min_length=1, description="Project ID"),
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> ProjectUsersResponse:
    return portal_service.list_project_users(db, developer["sub"], projectId)


@router.post(
    "/projects/users/update",
    response_model=ProjectUserOut,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Update End-User Role, Verification, or Disabled State",
)
def update_project_user(
    payload: UpdateProjectUserRequest,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> ProjectUserOut:
    return portal_service.update_project_user(db, developer["sub"], payload)


@router.post(
    "/projects/users/revoke-sessions",
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Revoke All Sessions for One End-User",
)
def revoke_user_sessions(
    payload: UserActionRequest,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    return portal_service.revoke_user_sessions(db, developer["sub"], payload.projectId, payload.userId)


@router.delete(
    "/projects/users/{user_id}",
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Delete End-User",
)
def delete_project_user(
    user_id: str,
    projectId: str = Query(..., min_length=1),
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    return portal_service.delete_project_user(db, developer["sub"], projectId, user_id)


@router.get(
    "/projects/logs",
    response_model=AuditLogsResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="List Recent Audit Events for a Project",
)
def list_project_logs(
    projectId: str = Query(..., min_length=1),
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> AuditLogsResponse:
    return portal_service.list_project_logs(db, developer["sub"], projectId)


@router.post(
    "/debug-token",
    response_model=DebugTokenResponse,
    responses={401: {"model": ErrorResponse}},
    summary="Verify & Inspect an End-User RS256 Access Token",
)
def debug_token(
    payload: DebugTokenRequest,
    _: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> DebugTokenResponse:
    return portal_service.debug_access_token(db, payload.token)


@router.get(
    "/projects/presets",
    response_model=UiPresetsResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="List Saved UI Presets for a Project",
)
def list_ui_presets(
    projectId: str = Query(..., min_length=1),
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> UiPresetsResponse:
    return ui_preset_service.list_presets(db, developer["sub"], projectId)


@router.post(
    "/projects/presets",
    response_model=SaveUiPresetResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Create or Update a Named UI Preset",
)
def save_ui_preset(
    payload: SaveUiPresetRequest,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> SaveUiPresetResponse:
    return ui_preset_service.save_preset(db, developer["sub"], payload)


@router.post(
    "/projects/presets/activate",
    response_model=SaveUiPresetResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Activate a Saved UI Preset for Mobile App",
)
def activate_ui_preset(
    payload: ActivateUiPresetRequest,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> SaveUiPresetResponse:
    return ui_preset_service.activate_preset(db, developer["sub"], payload.projectId, payload.presetId)


@router.delete(
    "/projects/presets/{preset_id}",
    responses={400: {"model": ErrorResponse}, 401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    summary="Delete a Custom UI Preset",
)
def delete_ui_preset(
    preset_id: str,
    projectId: str = Query(..., min_length=1),
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    return ui_preset_service.delete_preset(db, developer["sub"], projectId, preset_id)
