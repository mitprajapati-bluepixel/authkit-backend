from __future__ import annotations

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str = Field(examples=["ok"])
    service: str = Field(examples=["authkit-cloud"])
    version: str = Field(examples=["0.4.0"])


class ErrorResponse(BaseModel):
    message: str = Field(description="Human-readable error description.")
    code: str = Field(default="app_error", description="Machine-readable error code.")
