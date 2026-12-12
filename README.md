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

Frontend (public entrypoint): http://localhost:8080 · Backend health inside the stack: `docker compose exec backend python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/live')"`

The backend is not published on the host by default; Nginx is the single
public entrypoint. For direct API access during development use the explicit
loopback-only overlay:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
# API then reachable at http://localhost:8000 (127.0.0.1 only)
```

Client IPs behind the proxy: the backend trusts only `LONEWOLF_TRUSTED_PROXIES`
(the fixed Nginx address `172.28.0.10` on the internal subnet) when reading
`X-Forwarded-For`; direct requests cannot forge their address.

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
