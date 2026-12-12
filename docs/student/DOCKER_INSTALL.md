# Docker Setup Guide — ROCK BANK LAB v2.0.0

> **Environment Notice:** The Dockerfiles and `docker-compose.yml` are included in the release package with non-root containers, loopback-only port bindings (`127.0.0.1`), persistent SQLite volumes (`bank_data`, `platform_data`), and healthchecks. Live Docker runtime testing is pending an environment with Docker Engine / Docker Desktop installed.

## Prerequisites
- Docker Engine 24+ and Docker Compose v2 (`docker compose`)
- Free local ports `8080` and `5000` (or override in `.env`)

## 1. Configure Optional Environment
```bash
cp .env.example .env
# Optional: set ROCKBANK_INSTRUCTOR_PASS or GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET
```

## 2. Build and Start the Stack
```bash
docker compose up -d --build
```

Verify health:
```bash
docker compose ps
curl http://127.0.0.1:8080/gateway/health
```

Open **Be a Mastermind (Academy)**: `http://127.0.0.1:8080`
Launch **ROCK BANK Target** from Attack Box: `http://127.0.0.1:5000` (or `http://bank.localhost:8080`).

## 3. Safe Shutdown, Restart & Reset
- **Stop containers (preserves student scores and bank data):**
  ```bash
  docker compose down
  ```
- **Restart stack:**
  ```bash
  docker compose up -d
  ```
- **Reset ROCK BANK target only (preserves Academy student progress):**
  ```bash
  docker compose exec bank python -c "import app; app.reset_everything()"
  ```
- **Full factory reset (wipes both `bank_data` and `platform_data` volumes):**
  ```bash
  docker compose down -v
  ```
