from __future__ import annotations

import jwt


def _create_project(client, plan: str = "free") -> tuple[str, str, dict[str, str]]:
    dev = client.post(
        "/portal/signup",
        json={"email": f"dev_{plan}@fitpulse.com", "name": "Dev", "password": "Password123!"},
    ).json()
    headers = {"Authorization": f"Bearer {dev['token']}"}
    proj = client.post(
        "/portal/projects",
        json={"name": f"App {plan}", "packageName": f"com.fitpulse.{plan}", "plan": plan},
        headers=headers,
    ).json()["project"]
    return proj["id"], proj["api_key"], headers


def test_end_user_auth_lifecycle_and_security(client):
    proj_id, free_key, portal_headers = _create_project(client, plan="free")
    sdk_headers = {"X-AuthKit-Key": free_key}

    # Phone channel blocked on Free plan
    phone_err = client.post(
        "/auth/signup",
        json={"identifier": "+15551234567", "password": "UserPass1!", "channel": "phone"},
        headers=sdk_headers,
    )
    assert phone_err.status_code == 403

    # Email signup -> OTP required
    signup = client.post(
        "/auth/signup",
        json={
            "identifier": "user@fitpulse.com",
            "password": "UserPass1!",
            "fullName": "Alex",
            "channel": "email",
        },
        headers=sdk_headers,
    )
    assert signup.status_code == 201
    otp = signup.json()["debugOtp"]
    assert otp is not None

    # Unverified login must fail
    unverified_login = client.post(
        "/auth/login",
        json={"identifier": "user@fitpulse.com", "password": "UserPass1!"},
        headers=sdk_headers,
    )
    assert unverified_login.status_code == 403

    # Verify OTP -> issues session
    verified = client.post(
        "/auth/otp/verify",
        json={"identifier": "user@fitpulse.com", "otp": otp, "purpose": "signup"},
        headers=sdk_headers,
    )
    assert verified.status_code == 200
    session = verified.json()
    access_token = session["accessToken"]
    refresh_token = session["refreshToken"]

    # Verify access token locally using ONLY public JWKS (how developer's backend verifies it)
    jwks_res = client.get("/.well-known/jwks.json").json()
    header = jwt.get_unverified_header(access_token)
    assert header["alg"] == "RS256"
    jwk_dict = next(k for k in jwks_res["keys"] if k["kid"] == header["kid"])
    public_key = jwt.PyJWK.from_dict(jwk_dict).key
    local_claims = jwt.decode(
        access_token,
        public_key,
        algorithms=["RS256"],
        issuer="authkit-cloud",
        audience=proj_id,
    )
    assert local_claims["identifier"] == "user@fitpulse.com"
    assert local_claims["projectId"] == proj_id

    # Verify access token via AuthKit endpoint as well
    check = client.get("/auth/verify-token", headers={"Authorization": f"Bearer {access_token}"})
    assert check.status_code == 200
    assert check.json()["valid"] is True
    assert check.json()["claims"]["identifier"] == "user@fitpulse.com"

    # Portal can list project users
    users_res = client.get(f"/portal/projects/users?projectId={proj_id}", headers=portal_headers)
    assert users_res.status_code == 200
    assert len(users_res.json()["users"]) == 1
    assert users_res.json()["users"][0]["verified"] == 1

    # Refresh token rotation
    refreshed = client.post(
        "/auth/refresh",
        json={"refreshToken": refresh_token},
        headers=sdk_headers,
    )
    assert refreshed.status_code == 200
    new_refresh = refreshed.json()["refreshToken"]
    assert new_refresh != refresh_token

    # Old refresh token cannot be reused
    reused = client.post(
        "/auth/refresh",
        json={"refreshToken": refresh_token},
        headers=sdk_headers,
    )
    assert reused.status_code == 401

    # Forgot password -> verify OTP -> resetToken -> reset password
    forgot = client.post(
        "/auth/forgot-password",
        json={"identifier": "user@fitpulse.com"},
        headers=sdk_headers,
    )
    assert forgot.status_code == 200
    reset_otp = forgot.json()["debugOtp"]

    # Reset without valid token fails
    bad_reset = client.post(
        "/auth/reset-password",
        json={
            "identifier": "user@fitpulse.com",
            "newPassword": "NewUserPass1!",
            "resetToken": "invalid_token_12345",
        },
        headers=sdk_headers,
    )
    assert bad_reset.status_code == 401

    verify_reset = client.post(
        "/auth/otp/verify",
        json={"identifier": "user@fitpulse.com", "otp": reset_otp, "purpose": "forgotpassword"},
        headers=sdk_headers,
    )
    assert verify_reset.status_code == 200
    reset_token = verify_reset.json()["resetToken"]

    good_reset = client.post(
        "/auth/reset-password",
        json={
            "identifier": "user@fitpulse.com",
            "newPassword": "NewUserPass1!",
            "resetToken": reset_token,
        },
        headers=sdk_headers,
    )
    assert good_reset.status_code == 200

    # Login with new password succeeds
    login_new = client.post(
        "/auth/login",
        json={"identifier": "user@fitpulse.com", "password": "NewUserPass1!"},
        headers=sdk_headers,
    )
    assert login_new.status_code == 200

    # Logout revokes refresh tokens
    logout = client.post(
        "/auth/logout",
        headers={**sdk_headers, "Authorization": f"Bearer {login_new.json()['accessToken']}"},
    )
    assert logout.status_code == 200
    after_logout = client.post(
        "/auth/refresh",
        json={"refreshToken": login_new.json()["refreshToken"]},
        headers=sdk_headers,
    )
    assert after_logout.status_code == 401
