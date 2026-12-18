from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from server import create_server


class AuthKitBackendTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.tmp_db.close()
        cls.server = create_server("127.0.0.1", 0, cls.tmp_db.name)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        if os.path.exists(cls.tmp_db.name):
            os.unlink(cls.tmp_db.name)

    def request(self, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urlopen(req) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_end_to_end_portal_and_sdk_auth_flow(self):
        # 1. Developer signs up on Web Portal
        status, dev_res = self.request(
            "POST",
            "/portal/signup",
            {"email": "aarav@fitpulse.com", "name": "Aarav", "password": "Password123!"},
        )
        self.assertEqual(201, status)
        portal_headers = {"Authorization": f"Bearer {dev_res['token']}"}

        # 2. Developer creates Free & Premium projects
        status, free_proj = self.request(
            "POST",
            "/portal/projects",
            {"name": "FitPulse Free", "packageName": "com.fitpulse.free", "plan": "free"},
            headers=portal_headers,
        )
        self.assertEqual(201, status)
        free_key = free_proj["project"]["api_key"]
        self.assertTrue(free_key.startswith("ak_free_"))

        status, pro_proj = self.request(
            "POST",
            "/portal/projects",
            {"name": "FitPulse Pro", "packageName": "com.fitpulse.pro", "plan": "premium"},
            headers=portal_headers,
        )
        self.assertEqual(201, status)
        pro_key = pro_proj["project"]["api_key"]
        self.assertTrue(pro_key.startswith("ak_pro_"))

        # 3. Free key blocks phone channel, Premium key allows it
        status, phone_err = self.request(
            "POST",
            "/auth/signup",
            {"identifier": "+15551234567", "password": "UserPass1!", "channel": "phone"},
            headers={"X-AuthKit-Key": free_key},
        )
        self.assertEqual(403, status)

        # 4. End-user signs up with email on Free project -> OTP -> Session
        sdk_headers = {"X-AuthKit-Key": free_key}
        status, signup_res = self.request(
            "POST",
            "/auth/signup",
            {"identifier": "user@fitpulse.com", "password": "UserPass1!", "fullName": "Alex", "channel": "email"},
            headers=sdk_headers,
        )
        self.assertEqual(201, status)
        otp = signup_res["debugOtp"]

        status, verify_res = self.request(
            "POST",
            "/auth/otp/verify",
            {"identifier": "user@fitpulse.com", "otp": otp, "purpose": "signup"},
            headers=sdk_headers,
        )
        self.assertEqual(200, status)
        access_token = verify_res["accessToken"]
        refresh_token = verify_res["refreshToken"]

        # 5. Developer's own backend verifies JWT token
        status, check_res = self.request(
            "GET",
            "/auth/verify-token",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        self.assertEqual(200, status)
        self.assertTrue(check_res["valid"])
        self.assertEqual("user@fitpulse.com", check_res["claims"]["identifier"])

        # 6. Refresh token rotates and issues new accessToken
        status, refresh_res = self.request(
            "POST",
            "/auth/refresh",
            {"refreshToken": refresh_token},
            headers=sdk_headers,
        )
        self.assertEqual(200, status)
        self.assertNotEqual(refresh_token, refresh_res["refreshToken"])


if __name__ == "__main__":
    unittest.main()
