from __future__ import annotations

import os
from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_prefix="AUTHKIT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["development", "staging", "production"] = "development"
    enable_docs: bool = False
    app_name: str = "AuthKit Cloud API"
    app_version: str = "0.4.0"

    host: str = "127.0.0.1"
    port: int = 8080

    database_url: str = "sqlite:///./authkit_cloud.db"

    jwt_secret: str = Field(
        default="authkit_dev_secret_change_in_prod_32chars_min",
        min_length=16,
    )
    jwt_issuer: str = "authkit-cloud"
    portal_token_ttl_seconds: int = 86_400       # 24 hours
    access_token_ttl_seconds: int = 900          # 15 minutes
    refresh_token_ttl_seconds: int = 2_592_000   # 30 days
    otp_ttl_seconds: int = 300                   # 5 minutes
    reset_token_ttl_seconds: int = 600           # 10 minutes
    free_plan_max_users: int = 50

    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"]
    )
    debug_otp: bool = True

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from_email: str = ""
    smtp_use_tls: bool = True

    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60

    supabase_url: str = ""
    supabase_secret_key: str = ""
    supabase_bucket: str = "authkit-assets"


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    if os.environ.get("VERCEL") and s.database_url == "sqlite:///./authkit_cloud.db":
        s.database_url = "sqlite:////tmp/authkit_cloud.db"
    return s
