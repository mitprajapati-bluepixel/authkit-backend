from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


def _build_engine():
    settings = get_settings()
    db_url = settings.database_url.strip()
    if db_url.startswith("postgres://"):
        db_url = "postgresql+psycopg://" + db_url[len("postgres://"):]
    elif db_url.startswith("postgresql://"):
        db_url = "postgresql+psycopg://" + db_url[len("postgresql://"):]
    is_sqlite = db_url.startswith("sqlite")
    connect_args = (
        {"check_same_thread": False}
        if is_sqlite
        else {"prepare_threshold": None, "sslmode": "require"}
    )
    return create_engine(
        db_url,
        connect_args=connect_args,
        pool_pre_ping=not is_sqlite,
        future=True,
    )


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db() -> None:
    from app.models import entities  # noqa: F401
    Base.metadata.create_all(bind=engine)
    _ensure_project_token_columns()


def _ensure_project_token_columns() -> None:
    """Idempotently add new columns to existing SQLite databases."""
    if not str(engine.url).startswith("sqlite"):
        return
    project_migrations = [
        ("access_token_ttl_seconds", "INTEGER NOT NULL DEFAULT 900"),
        ("refresh_token_ttl_seconds", "INTEGER NOT NULL DEFAULT 2592000"),
        ("otp_ttl_seconds", "INTEGER NOT NULL DEFAULT 300"),
        ("dev_otp_code", "VARCHAR(16) DEFAULT '123456'"),
        ("require_verified_email", "INTEGER NOT NULL DEFAULT 1"),
        ("allow_signup", "INTEGER NOT NULL DEFAULT 1"),
        ("allow_forgot_password", "INTEGER NOT NULL DEFAULT 1"),
        ("min_password_length", "INTEGER NOT NULL DEFAULT 6"),
        ("max_failed_login_attempts", "INTEGER NOT NULL DEFAULT 5"),
        ("lockout_seconds", "INTEGER NOT NULL DEFAULT 900"),
        ("max_concurrent_sessions", "INTEGER NOT NULL DEFAULT 5"),
        ("refresh_reuse_detection", "INTEGER NOT NULL DEFAULT 1"),
        ("allowed_sha256", "VARCHAR(512)"),
        ("terms_url", "VARCHAR(512)"),
        ("privacy_url", "VARCHAR(512)"),
        ("custom_roles_json", "TEXT"),
        ("default_role", "VARCHAR(32)"),
        ("is_active", "INTEGER NOT NULL DEFAULT 1"),
    ]
    developer_migrations = [
        ("plan", "VARCHAR(16) NOT NULL DEFAULT 'free'"),
    ]
    user_migrations = [
        ("role", "VARCHAR(32) NOT NULL DEFAULT 'user'"),
        ("custom_claims_json", "TEXT"),
        ("totp_secret", "VARCHAR(64)"),
        ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("totp_backup_codes_json", "TEXT"),
        ("disabled", "INTEGER NOT NULL DEFAULT 0"),
        ("failed_login_attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("locked_until", "INTEGER NOT NULL DEFAULT 0"),
    ]
    token_migrations = [
        ("device_name", "VARCHAR(120)"),
        ("ip_address", "VARCHAR(64)"),
        ("last_active_at", "INTEGER NOT NULL DEFAULT 0"),
    ]
    with engine.begin() as conn:
        dev_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(developers)")).fetchall()}
        for col_name, col_def in developer_migrations:
            if col_name not in dev_cols:
                conn.execute(text(f"ALTER TABLE developers ADD COLUMN {col_name} {col_def}"))

        proj_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(projects)")).fetchall()}
        for col_name, col_def in project_migrations:
            if col_name not in proj_cols:
                conn.execute(text(f"ALTER TABLE projects ADD COLUMN {col_name} {col_def}"))

        user_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(end_users)")).fetchall()}
        for col_name, col_def in user_migrations:
            if col_name not in user_cols:
                conn.execute(text(f"ALTER TABLE end_users ADD COLUMN {col_name} {col_def}"))

        tok_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(refresh_tokens)")).fetchall()}
        for col_name, col_def in token_migrations:
            if col_name not in tok_cols:
                conn.execute(text(f"ALTER TABLE refresh_tokens ADD COLUMN {col_name} {col_def}"))


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
