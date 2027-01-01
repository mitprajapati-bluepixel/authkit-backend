from __future__ import annotations

import base64
import os
import re
import uuid
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_current_developer
from app.core.config import get_settings
from app.db.session import get_db
from app.models.entities import Project

router = APIRouter(tags=["Assets"])

UPLOAD_DIR = (
    Path("/tmp/authkit_uploads")
    if os.environ.get("VERCEL")
    else Path(__file__).resolve().parents[3] / "uploads"
)
MAX_ASSET_BYTES = 5 * 1024 * 1024  # 5 MB

ALLOWED_MIME_TO_EXT = {
    "image/png": "png",
    "image/jpeg": "jpg",
    "image/jpg": "jpg",
    "image/webp": "webp",
    "image/svg+xml": "svg",
}

EXT_TO_MIME = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "webp": "image/webp",
    "svg": "image/svg+xml",
}

SAFE_ASSET_RE = re.compile(r"^[a-zA-Z0-9_-]+\.(png|jpg|jpeg|webp|svg)$")


class UploadAssetRequest(BaseModel):
    filename: str = Field(default="image.png", max_length=180)
    contentType: str = Field(default="image/png", max_length=60)
    dataBase64: str = Field(min_length=8)


class UploadAssetResponse(BaseModel):
    assetId: str
    url: str
    contentType: str
    sizeBytes: int


@router.post(
    "/portal/projects/{project_id}/assets",
    response_model=UploadAssetResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload an image asset for UI Studio",
)
def upload_project_asset(
    project_id: str,
    payload: UploadAssetRequest,
    developer: dict[str, Any] = Depends(get_current_developer),
    db: Session = Depends(get_db),
) -> UploadAssetResponse:
    project = (
        db.query(Project)
        .filter(Project.id == project_id, Project.developer_id == developer["sub"])
        .first()
    )
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")

    mime = payload.contentType.strip().lower()
    raw_b64 = payload.dataBase64.strip()
    if raw_b64.startswith("data:") and ";base64," in raw_b64:
        header, raw_b64 = raw_b64.split(";base64,", 1)
        mime = header.removeprefix("data:").strip().lower()

    ext = ALLOWED_MIME_TO_EXT.get(mime)
    if ext is None:
        raise HTTPException(
            status_code=400,
            detail="Unsupported image format. Allowed: PNG, JPG, WEBP, SVG.",
        )

    try:
        binary = base64.b64decode(raw_b64, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 image data")

    if len(binary) == 0:
        raise HTTPException(status_code=400, detail="Empty image payload")
    if len(binary) > MAX_ASSET_BYTES:
        raise HTTPException(status_code=400, detail="Image exceeds 5 MB limit")

    asset_id = f"{uuid.uuid4().hex}.{ext}"
    settings = get_settings()
    supabase_url = settings.supabase_url.strip().rstrip("/")
    supabase_key = settings.supabase_secret_key.strip()
    bucket = settings.supabase_bucket.strip() or "authkit-assets"

    if supabase_url and supabase_key:
        object_path = f"{project_id}/{asset_id}"
        upload_url = f"{supabase_url}/storage/v1/object/{bucket}/{object_path}"
        resp = httpx.post(
            upload_url,
            headers={
                "Authorization": f"Bearer {supabase_key}",
                "apikey": supabase_key,
                "Content-Type": mime,
                "x-upsert": "true",
            },
            content=binary,
            timeout=20.0,
        )
        if resp.status_code not in (200, 201):
            raise HTTPException(
                status_code=502,
                detail=f"Failed to upload asset to Supabase Storage ({resp.status_code})",
            )
        public_url = f"{supabase_url}/storage/v1/object/public/{bucket}/{object_path}"
        return UploadAssetResponse(
            assetId=asset_id,
            url=public_url,
            contentType=mime,
            sizeBytes=len(binary),
        )

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    target_path = UPLOAD_DIR / asset_id
    target_path.write_bytes(binary)

    return UploadAssetResponse(
        assetId=asset_id,
        url=f"/assets/{asset_id}",
        contentType=mime,
        sizeBytes=len(binary),
    )


@router.get(
    "/assets/{asset_id}",
    summary="Fetch an uploaded UI Studio image asset",
)
def get_asset(asset_id: str) -> FileResponse:
    if not SAFE_ASSET_RE.match(asset_id):
        raise HTTPException(status_code=400, detail="Invalid asset ID")

    file_path = UPLOAD_DIR / asset_id
    if not file_path.is_file():
        raise HTTPException(status_code=404, detail="Asset not found")

    ext = asset_id.rsplit(".", 1)[-1].lower()
    media_type = EXT_TO_MIME.get(ext, "application/octet-stream")
    return FileResponse(
        path=file_path,
        media_type=media_type,
        headers={"Cache-Control": "public, max-age=31536000"},
    )
