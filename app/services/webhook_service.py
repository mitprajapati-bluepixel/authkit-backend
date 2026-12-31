from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import WebhookDelivery, WebhookEndpoint


def sign_webhook_payload(secret: str, body_bytes: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()


def dispatch_webhook_event(
    db: Session,
    project_id: str,
    event_type: str,
    data: dict[str, Any],
) -> int:
    """Delivers an event to all enabled project webhooks subscribing to `event_type`."""
    endpoints = db.scalars(
        select(WebhookEndpoint).where(
            WebhookEndpoint.project_id == project_id,
            WebhookEndpoint.enabled == 1,
        )
    ).all()
    if not endpoints:
        return 0

    sent_count = 0
    now = int(time.time())
    payload = {
        "id": f"evt_{secrets.token_hex(6)}",
        "type": event_type,
        "projectId": project_id,
        "createdAt": now,
        "data": data,
    }
    body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    for ep in endpoints:
        try:
            events = json.loads(ep.events_json or "[]")
        except Exception:
            events = []
        if "*" not in events and event_type not in events:
            continue

        sig = sign_webhook_payload(ep.secret, body_bytes)
        status_code = 0
        success = 0
        preview = ""
        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.post(
                    ep.url,
                    content=body_bytes,
                    headers={
                        "Content-Type": "application/json",
                        "X-AuthKit-Event": event_type,
                        "X-AuthKit-Signature": f"sha256={sig}",
                    },
                )
                status_code = resp.status_code
                success = 1 if 200 <= resp.status_code < 300 else 0
                preview = resp.text[:240]
        except Exception as exc:
            preview = str(exc)[:240]

        db.add(
            WebhookDelivery(
                id=f"dlv_{secrets.token_hex(6)}",
                webhook_id=ep.id,
                project_id=project_id,
                event_type=event_type,
                status_code=status_code,
                success=success,
                response_preview=preview,
                created_at=now,
            )
        )
        sent_count += 1

    return sent_count
