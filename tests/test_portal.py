from __future__ import annotations


def test_health_jwks_and_hidden_docs(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"

    # Internal Swagger/OpenAPI docs must NOT be exposed by default
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404

    jwks = client.get("/.well-known/jwks.json")
    assert jwks.status_code == 200
    keys = jwks.json()["keys"]
    assert len(keys) >= 1
    assert keys[0]["kty"] == "RSA"
    assert keys[0]["alg"] == "RS256"
    assert "n" in keys[0] and "e" in keys[0] and "kid" in keys[0]


def test_portal_signup_login_project_and_rotate_key(client):
    signup = client.post(
        "/portal/signup",
        json={"email": "aarav@fitpulse.com", "name": "Aarav", "password": "Password123!"},
    )
    assert signup.status_code == 201
    token = signup.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Duplicate email rejected
    dup = client.post(
        "/portal/signup",
        json={"email": "aarav@fitpulse.com", "name": "Aarav", "password": "Password123!"},
    )
    assert dup.status_code == 409

    # Create Free & Premium projects
    free_res = client.post(
        "/portal/projects",
        json={"name": "FitPulse Free", "packageName": "com.fitpulse.free", "plan": "free"},
        headers=headers,
    )
    assert free_res.status_code == 201
    free_proj = free_res.json()["project"]
    assert free_proj["api_key"].startswith("ak_free_")

    pro_res = client.post(
        "/portal/projects",
        json={"name": "FitPulse Pro", "packageName": "com.fitpulse.pro", "plan": "premium"},
        headers=headers,
    )
    assert pro_res.status_code == 201
    assert pro_res.json()["project"]["api_key"].startswith("ak_pro_")

    # List projects
    listed = client.get("/portal/projects", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()["projects"]) == 2

    # Rotate key
    rotated = client.post(
        "/portal/projects/rotate-key",
        json={"projectId": free_proj["id"]},
        headers=headers,
    )
    assert rotated.status_code == 200
    assert rotated.json()["api_key"] != free_proj["api_key"]
    assert rotated.json()["api_key"].startswith("ak_free_")

    # Update per-project token & OTP configuration
    updated = client.post(
        "/portal/projects/settings",
        json={
            "projectId": free_proj["id"],
            "access_token_ttl_seconds": 300,
            "refresh_token_ttl_seconds": 604800,
            "otp_ttl_seconds": 180,
            "dev_otp_code": "123456",
        },
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.json()["project"]["access_token_ttl_seconds"] == 300
    assert updated.json()["project"]["dev_otp_code"] == "123456"

    # Unauthenticated request rejected
    unauth = client.get("/portal/projects")
    assert unauth.status_code == 401
