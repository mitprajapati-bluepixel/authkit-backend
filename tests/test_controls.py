from __future__ import annotations

import time
from typing import Any


def test_portal_controls_users_logs_and_jwt_debugger(client):
    signup = client.post(
        "/portal/signup",
        json={"email": "owner@authkit.dev", "name": "Owner", "password": "Password123!"},
    )
    assert signup.status_code == 201
    headers = {"Authorization": f"Bearer {signup.json()['token']}"}

    proj = client.post(
        "/portal/projects",
        json={"name": "ControlApp", "packageName": "com.control.app", "plan": "free"},
        headers=headers,
    ).json()["project"]
    pid = proj["id"]
    sdk_headers = {"X-AuthKit-Key": proj["api_key"]}

    # Switch plan free -> premium
    plan_res = client.post("/portal/projects/plan", json={"projectId": pid, "plan": "premium"}, headers=headers)
    assert plan_res.status_code == 200
    assert plan_res.json()["project"]["plan"] == "premium"

    # Update auth & security policy
    settings_res = client.post(
        "/portal/projects/settings",
        json={
            "projectId": pid,
            "access_token_ttl_seconds": 300,
            "refresh_token_ttl_seconds": 604800,
            "otp_ttl_seconds": 180,
            "dev_otp_code": "123456",
            "require_verified_email": True,
            "allow_signup": True,
            "allow_forgot_password": True,
            "min_password_length": 8,
            "max_failed_login_attempts": 2,
            "lockout_seconds": 120,
            "max_concurrent_sessions": 2,
            "refresh_reuse_detection": True,
            "terms_url": "https://example.com/terms",
            "privacy_url": "https://example.com/privacy",
        },
        headers=headers,
    )
    assert settings_res.status_code == 200

    # Remote SDK config reflects policy & default UI preset
    cfg = client.get("/auth/config", headers=sdk_headers)
    assert cfg.status_code == 200
    assert cfg.json()["minPasswordLength"] == 8
    assert cfg.json()["termsUrl"] == "https://example.com/terms"
    assert cfg.json()["activePresetName"] == "Default"
    assert cfg.json()["activeUiPreset"]["loginButtonText"] == "Sign in"

    # Save & activate a seasonal UI preset
    diwali = client.post(
        "/portal/projects/presets",
        json={
            "projectId": pid,
            "name": "Diwali Edition",
            "activate": True,
            "config": {
                "isDark": True,
                "primaryColor": "#F59E0B",
                "backgroundColor": "#0F172A",
                "surfaceColor": "#1E293B",
                "textColor": "#F8FAFC",
                "secondaryTextColor": "#94A3B8",
                "borderColor": "#334155",
                "cornerRadiusDp": 16,
                "title": "FinVault Festive",
                "subtitle": "Celebrate with secure access",
                "logoText": "FV",
                "loginButtonText": "Continue",
                "signUpButtonText": "Join Now",
                "identifierLabel": "Email",
                "showLogo": True,
                "showPasswordStrength": True,
                "showTerms": True,
                "showSocialButtons": False,
                "headerAlignment": "center",
            },
        },
        headers=headers,
    )
    assert diwali.status_code == 200
    cfg2 = client.get("/auth/config", headers=sdk_headers)
    assert cfg2.json()["activePresetName"] == "Diwali Edition"
    assert cfg2.json()["activeUiPreset"]["primaryColor"] == "#F59E0B"

    # Password shorter than min_password_length (8) rejected
    short_pw = client.post(
        "/auth/signup",
        json={"identifier": "bob@control.app", "password": "short67"},
        headers=sdk_headers,
    )
    assert short_pw.status_code == 400

    # Sign up + verify OTP
    su = client.post(
        "/auth/signup",
        json={"identifier": "bob@control.app", "password": "StrongPass1!"},
        headers=sdk_headers,
    )
    assert su.status_code == 201
    assert su.json()["debugOtp"] == "123456"

    ver = client.post(
        "/auth/otp/verify",
        json={"identifier": "bob@control.app", "otp": "123456", "purpose": "signup"},
        headers=sdk_headers,
    )
    assert ver.status_code == 200
    user_id = ver.json()["user"]["id"]
    access_token = ver.json()["accessToken"]

    # Promote user to 'admin' role and verify via JWT debugger
    upd = client.post(
        "/portal/projects/users/update",
        json={"projectId": pid, "userId": user_id, "role": "admin"},
        headers=headers,
    )
    assert upd.status_code == 200
    assert upd.json()["role"] == "admin"

    login2 = client.post(
        "/auth/login",
        json={"identifier": "bob@control.app", "password": "StrongPass1!"},
        headers=sdk_headers,
    )
    assert login2.status_code == 200
    dbg = client.post("/portal/debug-token", json={"token": login2.json()["accessToken"]}, headers=headers)
    assert dbg.status_code == 200
    assert dbg.json()["valid"] is True
    assert dbg.json()["claims"]["role"] == "admin"

    # Refresh reuse detection revokes all user sessions
    rt1 = login2.json()["refreshToken"]
    ref1 = client.post("/auth/refresh", json={"refreshToken": rt1}, headers=sdk_headers)
    assert ref1.status_code == 200
    rt2 = ref1.json()["refreshToken"]

    # Replaying old rt1 triggers reuse detection and revokes rt2 as well!
    replay = client.post("/auth/refresh", json={"refreshToken": rt1}, headers=sdk_headers)
    assert replay.status_code == 401
    rt2_after = client.post("/auth/refresh", json={"refreshToken": rt2}, headers=sdk_headers)
    assert rt2_after.status_code == 401

    # Brute-force lockout after 2 failed attempts
    assert client.post("/auth/login", json={"identifier": "bob@control.app", "password": "wrong"}, headers=sdk_headers).status_code == 401
    assert client.post("/auth/login", json={"identifier": "bob@control.app", "password": "wrong"}, headers=sdk_headers).status_code == 401
    locked = client.post("/auth/login", json={"identifier": "bob@control.app", "password": "StrongPass1!"}, headers=sdk_headers)
    assert locked.status_code == 423

    # Audit logs recorded
    logs = client.get(f"/portal/projects/logs?projectId={pid}", headers=headers)
    assert logs.status_code == 200
    event_types = {l["event_type"] for l in logs.json()["logs"]}
    assert "account_locked" in event_types
    assert "refresh_reuse_detected" in event_types

    # Revoke all project sessions & delete user & delete project
    rev_all = client.post("/portal/projects/revoke-all-sessions", json={"projectId": pid}, headers=headers)
    assert rev_all.status_code == 200
    del_u = client.delete(f"/portal/projects/users/{user_id}?projectId={pid}", headers=headers)
    assert del_u.status_code == 200
    del_p = client.delete(f"/portal/projects/{pid}", headers=headers)
    assert del_p.status_code == 200
