# LONEWOLF OSINT

Modular, AI-assisted OSINT platform — **FASE 1 Foundation**.

A working foundation: FastAPI backend, PostgreSQL 16 + Redis 7, ARQ worker,
secure authentication (Argon2id, strict refresh rotation, CSRF, RBAC),
AES-256-GCM secret encryption and a dark-mode React/TypeScript dashboard.

## Quick start

```bash
cp .env.example .env   # then fill in real values
docker compose up -d --build
```

Frontend: http://localhost:8080 · API: http://localhost:8000/api/v1/health/live

Full instructions: [docs/development/getting-started.md](docs/development/getting-started.md)

## Layout

| Path | Purpose |
| ---- | ------- |
| `backend/` | FastAPI API, SQLAlchemy 2 models, Alembic migrations, ARQ worker |
| `frontend/` | React + TypeScript + Vite SPA |
| `docs/` | Architecture, security and development docs |
| `.github/workflows/ci.yml` | CI: lint, types, tests, migrations, audits |

## Status

FASE 1 (foundation) implementation branch: `feature/fase-1-foundation`.
OSINT connectors (GitHub, Google, network, threat intelligence), correlation
engine and AI assistant are delivered in subsequent phases (F2–F11).
