# Architecture Overview

LONEWOLF OSINT is a modular, AI-assisted OSINT platform. FASE 1 delivers the
foundation: API backend, database, authentication, job worker and web UI.

## Components (implemented in FASE 1)

```
┌──────────────┐   HTTPS    ┌─────────────────┐
│   Frontend   │───────────▶│   Backend API   │
│ React + TS   │  REST/JSON │    FastAPI      │
│ (Vite build) │            │  /api/v1/*      │
└──────────────┘            └───────┬─────────┘
                                    │
                    ┌───────────────┼────────────────┐
                    ▼               ▼                ▼
             ┌────────────┐  ┌───────────┐   ┌─────────────┐
             │ PostgreSQL │  │   Redis   │   │ ARQ Worker  │
             │ 16 (SQLA2) │  │ 7 (queue) │──▶│ (separate   │
             │ source of  │  └───────────┘   │  process)   │
             │  truth     │                  └─────────────┘
             └────────────┘
```

- **Backend API** (`backend/app`): FastAPI application factory, versioned API
  under `/api/v1`, problem+json error envelope, structured logging with secret
  redaction.
- **Database** (`backend/app/models`, `backend/alembic`): PostgreSQL 16 via
  SQLAlchemy 2 async; migrations with Alembic (`0001_initial_foundation_schema`).
- **Authentication** (`backend/app/auth`): Argon2id password hashing, short-lived
  JWT access tokens (10 min), opaque 256-bit refresh tokens with strict
  rotation and reuse detection (family revocation), CSRF synchronizer tokens
  bound to the session, Origin allowlist checks, RBAC (admin/analyst/viewer),
  investigation-scoped membership authorization.
- **Crypto** (`backend/app/core/crypto.py`): AES-256-GCM envelope encryption for
  stored secrets, versioned master keys, CSPRNG 96-bit nonces with UNIQUE
  detection, atomic `encrypt_count` limits, AAD binding.
- **Jobs** (`backend/app/workers`, `backend/app/jobs`): ARQ worker process with
  DB-backed job ledger, lease tokens (fencing), conditional writes, reconciler
  for expired leases.
- **Frontend** (`frontend`): React + TypeScript + Vite SPA, dark-mode LONEWOLF
  theme, sidebar layout, TanStack Query against real endpoints; in-memory
  access token, cookie-based refresh with CSRF header.

## API surface (FASE 1)

| Method | Path | Auth | Notes |
| ------ | ---- | ---- | ----- |
| GET  | `/api/v1/health/live` | none | liveness |
| GET  | `/api/v1/health/ready` | none | DB + Redis readiness |
| POST | `/api/v1/auth/login` | none | sets refresh + CSRF cookies |
| POST | `/api/v1/auth/refresh` | cookie + CSRF + Origin | strict rotation |
| POST | `/api/v1/auth/csrf` | Bearer | re-issues CSRF token |
| POST | `/api/v1/auth/logout` | Bearer + CSRF | revokes session |
| POST | `/api/v1/auth/logout-all` | Bearer + CSRF | revokes all sessions |
| GET  | `/api/v1/auth/me` | Bearer | current user |
| POST/GET | `/api/v1/users` | admin | user management |
| PATCH | `/api/v1/users/{id}/deactivate` | admin | deactivation |
| POST/GET | `/api/v1/investigations` | analyst+ / member | CRUD |
| GET/PATCH | `/api/v1/investigations/{id}` | member or admin | scoped access |
| GET  | `/api/v1/tools` | authenticated | tool registry listing |

## Phased roadmap

F1 Foundation (this phase) → F2 Database/Investigation Manager expansion →
F3 Tool Registry & plugins → F4 GitHub Intelligence → F5 Network Intelligence →
F6 Threat Intelligence → F7 Correlation Engine → F8 LONEWOLF AI →
F9 Google Intelligence → F10 Document Intelligence & Reporting →
F11 Full Web Dashboard → F12 Hardening → F13 Desktop (Tauri 2) → F14
containerized external plugins.

See `docs/security/security.md` for the security protocols and
`docs/development/getting-started.md` to run the stack.
