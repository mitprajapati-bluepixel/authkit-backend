# AuthKit Cloud Backend (FastAPI)

Modular FastAPI + SQLAlchemy + PyJWT backend for AuthKit Cloud (Developer Portal, Project Keys, Plan Enforcement, End-User Auth, OTP Verification, and Swagger/OpenAPI Docs).

## Setup

```bash
cd authkit-backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

## Run Locally

```bash
python run.py
# or: uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
```

- **Swagger UI:** `http://127.0.0.1:8080/docs`
- **ReDoc:** `http://127.0.0.1:8080/redoc`
- **OpenAPI JSON:** `http://127.0.0.1:8080/openapi.json`

## Run Tests

```bash
pytest -v
```

## Android Emulator Connection

Use `http://10.0.2.2:8080` as `baseUrl` in `AuthKitConfig(apiKey = "ak_...", baseUrl = "http://10.0.2.2:8080")`.
