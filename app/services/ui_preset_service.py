from __future__ import annotations

import json
import secrets
import time

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.exceptions import AppError
from app.models.entities import Project, UiPreset
from app.schemas.portal import (
    SaveUiPresetRequest,
    SaveUiPresetResponse,
    UiPresetConfig,
    UiPresetOut,
    UiPresetsResponse,
)
from app.services.audit_service import record_audit_event


def _require_project(db: Session, developer_id: str, project_id: str) -> Project:
    proj = db.scalar(
        select(Project).where(Project.id == project_id, Project.developer_id == developer_id)
    )
    if not proj:
        raise AppError(404, "Project not found", "project_not_found")
    return proj


def _to_preset_out(row: UiPreset) -> UiPresetOut:
    raw = json.loads(row.config_json)
    return UiPresetOut(
        id=row.id,
        name=row.name,
        is_active=bool(row.is_active),
        config=UiPresetConfig(**raw),
        updated_at=row.updated_at,
    )


def ensure_default_preset(db: Session, project_id: str) -> UiPreset:
    existing = db.scalars(
        select(UiPreset).where(UiPreset.project_id == project_id).order_by(UiPreset.updated_at.asc())
    ).all()
    if existing:
        if not any(p.is_active == 1 for p in existing):
            existing[0].is_active = 1
            db.commit()
        return next((p for p in existing if p.is_active == 1), existing[0])

    default_cfg = UiPresetConfig().model_dump_json()
    preset = UiPreset(
        id=f"ui_{secrets.token_hex(6)}",
        project_id=project_id,
        name="Default",
        is_active=1,
        config_json=default_cfg,
        updated_at=int(time.time()),
    )
    db.add(preset)
    db.commit()
    db.refresh(preset)
    return preset


def _preset_sort_key(row: UiPreset) -> tuple[int, int]:
    is_not_default = 0 if row.name.strip().lower() == "default" else 1
    try:
        raw = json.loads(row.config_json)
        created_at = raw.get("createdAt")
        if isinstance(created_at, (int, float)):
            return (is_not_default, int(created_at))
    except Exception:
        pass
    return (is_not_default, row.updated_at)


def list_presets(db: Session, developer_id: str, project_id: str) -> UiPresetsResponse:
    _require_project(db, developer_id, project_id)
    ensure_default_preset(db, project_id)
    rows = db.scalars(
        select(UiPreset)
        .where(UiPreset.project_id == project_id)
        .order_by(UiPreset.updated_at.asc())
    ).all()
    rows.sort(key=_preset_sort_key)
    return UiPresetsResponse(presets=[_to_preset_out(r) for r in rows])


def save_preset(
    db: Session, developer_id: str, payload: SaveUiPresetRequest
) -> SaveUiPresetResponse:
    _require_project(db, developer_id, payload.projectId)
    ensure_default_preset(db, payload.projectId)
    now = int(time.time())

    if payload.presetId:
        preset = db.scalar(
            select(UiPreset).where(
                UiPreset.id == payload.presetId, UiPreset.project_id == payload.projectId
            )
        )
        if not preset:
            raise AppError(404, "UI preset not found", "preset_not_found")
        if payload.config.createdAt is None:
            try:
                existing_raw = json.loads(preset.config_json)
                payload.config.createdAt = existing_raw.get("createdAt") or preset.updated_at
            except Exception:
                payload.config.createdAt = preset.updated_at
        preset.name = payload.name.strip()
        preset.config_json = payload.config.model_dump_json()
        preset.updated_at = now
    else:
        if payload.config.createdAt is None:
            payload.config.createdAt = now
        preset = UiPreset(
            id=f"ui_{secrets.token_hex(6)}",
            project_id=payload.projectId,
            name=payload.name.strip(),
            is_active=0,
            config_json=payload.config.model_dump_json(),
            updated_at=now,
        )
        db.add(preset)
        db.flush()

    if payload.activate:
        db.execute(
            update(UiPreset).where(UiPreset.project_id == payload.projectId).values(is_active=0)
        )
        preset.is_active = 1

    record_audit_event(
        db,
        payload.projectId,
        "ui_preset_saved",
        developer_id,
        "success",
        f"Preset '{preset.name}' (active={bool(preset.is_active)})",
    )
    db.commit()
    db.refresh(preset)
    return SaveUiPresetResponse(preset=_to_preset_out(preset))


def activate_preset(
    db: Session, developer_id: str, project_id: str, preset_id: str
) -> SaveUiPresetResponse:
    _require_project(db, developer_id, project_id)
    preset = db.scalar(
        select(UiPreset).where(UiPreset.id == preset_id, UiPreset.project_id == project_id)
    )
    if not preset:
        raise AppError(404, "UI preset not found", "preset_not_found")

    db.execute(update(UiPreset).where(UiPreset.project_id == project_id).values(is_active=0))
    preset.is_active = 1
    preset.updated_at = int(time.time())
    record_audit_event(
        db, project_id, "ui_preset_activated", developer_id, "success", f"Activated '{preset.name}'"
    )
    db.commit()
    db.refresh(preset)
    return SaveUiPresetResponse(preset=_to_preset_out(preset))


def delete_preset(
    db: Session, developer_id: str, project_id: str, preset_id: str
) -> dict[str, bool]:
    _require_project(db, developer_id, project_id)
    preset = db.scalar(
        select(UiPreset).where(UiPreset.id == preset_id, UiPreset.project_id == project_id)
    )
    if not preset:
        raise AppError(404, "UI preset not found", "preset_not_found")
    if preset.name.lower() == "default" or preset.is_active == 1:
        raise AppError(400, "Cannot delete the active or Default preset", "cannot_delete_preset")

    name = preset.name
    db.delete(preset)
    record_audit_event(db, project_id, "ui_preset_deleted", developer_id, "success", f"Deleted '{name}'")
    db.commit()
    return {"deleted": True}


def get_active_preset_for_project(db: Session, project_id: str) -> tuple[str, dict]:
    active = ensure_default_preset(db, project_id)
    return active.name, json.loads(active.config_json)
