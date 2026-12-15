# Getting Started

## Prerequisites

- Docker + Docker Compose (recommended), **or**
- Python 3.12, Node.js 22, PostgreSQL 16, Redis 7 for a local dev run.

## Quick start with Docker Compose

```bash
cp .env.example .env
# edit .env: set POSTGRES_PASSWORD, LONEWOLF_JWT_SECRET,
# LONEWOLF_MASTER_KEY_V1, LONEWOLF_BOOTSTRAP_ADMIN_* to real values
docker compose up -d --build
docker compose ps            # wait for healthy
```

- Frontend (public entrypoint): http://localhost:8080
- The backend is NOT published on the host by default: Nginx proxies `/api` to
  it over the internal Docker network (subnet `172.28.0.0/16`, Nginx pinned to
  `172.28.0.10` and declared in `LONEWOLF_TRUSTED_PROXIES`).

### Direct backend access (development only)

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
```

Publishes the backend on `127.0.0.1:8000` only (never all interfaces).
API docs (development only): http://localhost:8000/api/docs

### Stop

```bash
docker compose down          # keep volumes
docker compose down -v       # also delete data
```

### Migrations

Migrations run automatically on backend startup (`alembic upgrade head`).
Manual run:

```bash
docker compose exec backend alembic upgrade head
docker compose exec backend alembic downgrade base
```

### Diagnostics

```bash
docker compose logs -f backend worker
docker compose exec postgres psql -U lonewolf -d lonewolf
docker compose exec redis redis-cli ping
docker compose exec backend python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/ready')"
```

## Local development without Docker

Backend:

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
export LONEWOLF_DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/lonewolf"
export LONEWOLF_REDIS_URL="redis://localhost:6379/0"
export LONEWOLF_JWT_SECRET="at-least-32-characters"
export LONEWOLF_MASTER_KEY_V1="some-master-key"
alembic upgrade head
uvicorn app.main:create_app --factory --reload
```

Frontend (proxies `/api` to `localhost:8000`):

```bash
cd frontend
npm install
npm run dev          # http://localhost:5173
```

Worker:

```bash
arq app.workers.worker.WorkerSettings
```

## Tests and checks

```bash
cd backend && ruff check . && mypy app && python -m pytest -q
cd frontend && npm run lint && npx tsc -b && npm run test && npm run build
```

The first admin user is created on startup from
`LONEWOLF_BOOTSTRAP_ADMIN_EMAIL`/`LONEWOLF_BOOTSTRAP_ADMIN_PASSWORD` only when
the `users` table is empty.
