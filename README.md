# AuthKit Cloud Backend

Standalone Python 3 backend for AuthKit Cloud (Developer Portal, Project Keys, Plan Enforcement, End-User Auth, and JWT Token Issuance/Verification).

## Run Locally

```bash
python3 server.py --host 127.0.0.1 --port 8080
```

## Run Tests

```bash
python3 -m unittest test_server.py -v
```

## Android Emulator Connection

Use `http://10.0.2.2:8080` as `baseUrl` in `AuthKitConfig(apiKey = "ak_...", baseUrl = "http://10.0.2.2:8080")`.
