from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from app.core.config import get_settings

logger = logging.getLogger("authkit.email")


def send_otp_email(to_email: str, code: str, purpose: str, project_name: str = "AuthKit") -> bool:
    """Sends a 6-digit OTP email via SMTP when AUTHKIT_SMTP_HOST is configured."""
    settings = get_settings()
    if not settings.smtp_host or "@" not in to_email:
        return False

    subject_map = {
        "signup": f"Verify your {project_name} account",
        "forgotpassword": f"Reset your {project_name} password",
        "2fa": f"Your {project_name} 2FA verification code",
    }
    subject = subject_map.get(purpose, f"Your {project_name} verification code")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.smtp_from_email or settings.smtp_username or "no-reply@authkit.local"
    msg["To"] = to_email
    msg.set_content(
        f"Your {project_name} verification code is: {code}\n\n"
        f"This code expires in {settings.otp_ttl_seconds // 60} minutes."
    )

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
            if settings.smtp_use_tls:
                server.starttls()
            if settings.smtp_username and settings.smtp_password:
                server.login(settings.smtp_username, settings.smtp_password)
            server.send_message(msg)
        return True
    except Exception as exc:
        logger.warning("Failed to send OTP email to %s: %s", to_email, exc)
        return False
