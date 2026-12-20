from __future__ import annotations

import secrets
import time

from sqlalchemy.orm import Session

from app.models.entities import AuditLog


def record_audit_event(
    db: Session,
    project_id: str,
    event_type: str,
    actor: str,
    status: str = "success",
    detail: str = "",
) -> None:
    db.add(
        AuditLog(
            id=f"log_{secrets.token_hex(6)}",
            project_id=project_id,
            event_type=event_type,
            actor=actor[:255],
            status=status[:16],
            detail=detail[:255],
            created_at=int(time.time()),
        )
    )
