# LONEWOLF OSINT — Gateway Integration Guide (LONEWOLF SERVER ⇄ OSINT)

**Status:** CONTRACT DOCUMENTATION — approved D-7. No code changes included.
**OSINT baseline:** `main` @ `608355671ed704afa826f7ad5050921136391a05`
**Companion docs:** `docs/S2S_AUTH_CONTRACT.md` (this repo); SERVER repo
`docs/API_OSINT_CONTRACT.md`, `docs/OSINT_SECURITY.md`.

---

## 1. Target flow

```
LONEWOLF AI (browser, unico frontend)
      │  HTTPS, sessione centrale
      ▼
LONEWOLF SERVER  ── /api/osint/* gateway (allowlist, RBAC, rate limit, S2S mint)
      │  S2S JWT Ed25519 (≤120 s), rete interna
      ▼
LONEWOLF OSINT FastAPI  (/api/v1/*)
      ├── PostgreSQL 16   (dominio OSINT)
      ├── Redis 7         (queue ARQ, cache, replay jti)
      └── ARQ worker(s)   (connettori Google/GitHub → evidence)
```

FastAPI is an **internal service**: not published to the browser, not reachable from the
internet. The only entry from the outside world is LONEWOLF SERVER.

## 2. Verified FastAPI endpoint inventory (baseline `6083556`)

Prefix: `/api/v1` (`backend/app/core/config.py: api_v1_prefix`). Router prefixes verified
in `backend/app/api/v1/*.py`:

| Router | Prefix | Endpoints (verified) |
| --- | --- | --- |
| health | `/health` | GET `/live`, GET `/ready` |
| jobs | `/jobs` | GET `` (paginated), GET `/stats`, POST `/{job_id}/replay` — **all `AdminUser`-gated** (`backend/app/api/v1/jobs.py`); no `GET /{id}` exists |
| collections | `/investigations/{investigation_id}/collections` | GET `/connectors`, POST ``, GET ``, GET `/{collection_id}/evidence` |
| tracer | `/investigations/{investigation_id}/tracer` | POST/GET `/entities`, POST `/relationships`, POST `/relationships/{edge_id}/verify`, GET `/graph` |
| assistant | `/investigations/{investigation_id}/assistant` | POST ``, GET `/status` |
| workspace | `/investigations/{investigation_id}/workspace` | POST/GET `/notes`, POST/GET `/attachments`, GET `/attachments/{id}/download`, GET `/timeline`, GET `/activity`, GET `/export` |
| investigations | `/investigations` | POST ``, GET `` (paginated), GET `/{id}`, PATCH `/{id}` |
| tools | `/tools` | GET `` |
| auth | `/auth` | POST `/login`, `/refresh`, `/csrf`, `/logout`, `/logout-all`; GET `/me` |
| users | `/users` | POST ``, GET ``, PATCH `/{user_id}/deactivate` |

Connectors (verified `backend/app/api/v1/collections.py::_CONNECTORS`):

- `google-search` — provider `google`, capability `search.web`, input
  `{query (1..512), start≥1, num 1..10}`; implementation `backend/app/osint/google.py`
  (Programmable Search JSON API; raises `ConnectorError` with `error_kind=BLOCKED` when
  `LONEWOLF_GOOGLE_API_KEY` / `LONEWOLF_GOOGLE_CSE_ID` are missing — `POST /collections`
  still returns 201 and the failure surfaces asynchronously in the collection/job status;
  never fabricates).
- `github-public` — provider `github`, capabilities `user.profile`, `user.repos`,
  `repo.commits`, input `{login, repo (owner/name), page≥1, per_page 1..100}`;
  implementation `backend/app/osint/github.py` (official REST API, optional read-only PAT).

## 3. Gateway route mapping (summary)

The full normative table lives in SERVER `docs/API_OSINT_CONTRACT.md` §4. Summary of how
each browser-facing capability maps to upstream endpoints:

| Frontend capability | Gateway route | Upstream call(s) | Status |
| --- | --- | --- | --- |
| Health (internal) | `/api/osint/health` | GET `/health/ready` | TO-INTEGRATE |
| Investigation list/create/detail/update | `/api/osint/investigations[/{id}]` | investigations router | TO-INTEGRATE |
| Connector catalog | `/api/osint/investigations/{id}/collections/connectors` | collections router | TO-INTEGRATE |
| **Google search** | POST `.../collections` with `connector_id=google-search` | POST `` → ARQ job → evidence | TO-INTEGRATE (no dedicated endpoint upstream) |
| **GitHub search** | POST `.../collections` with `connector_id=github-public` | same flow | TO-INTEGRATE (no dedicated endpoint upstream) |
| Job progress/results | `/api/osint/jobs` (admin-only upstream) | jobs router | TO-INTEGRATE — admin identity only; operators use analyst-gated `GET .../collections` + evidence |
| Evidence list | GET `.../collections/{cid}/evidence` | collections router | TO-INTEGRATE |
| Assistant analysis | POST `.../assistant` | assistant router | TO-INTEGRATE |
| Entity graph | `.../tracer/*` | tracer router (reads first) | TO-INTEGRATE |
| Notes / timeline / activity | `.../workspace/*` (reads) | workspace router | TO-INTEGRATE |

**Excluded from the gateway:** `/auth/*`, `/users/*` (local emergency/admin surfaces),
`/workspace/attachments*` (binary streaming; needs a dedicated size/storage decision),
`/workspace/export` (large response; pending response-size policy).

## 4. Verified gaps (must not be invented)

1. No dedicated `POST /search` endpoints for Google/GitHub: search = collection + ARQ job
   + evidence, read back via `.../collections` (status) and `.../collections/{cid}/evidence`;
   the `/jobs` router is `AdminUser`-gated.
2. No direct evidence-query endpoint (search/filter across investigations): the planned
   MCP tool `osint.evidence.query` needs either this mapping or a new authorized upstream
   endpoint.
3. No batch/bulk endpoints.
4. Assistant currently resolves its AI provider locally
   (`backend/app/services/assistant.py::get_provider`, MockProvider included). Moving it
   behind the central AI Manager of LONEWOLF SERVER is a future **TO-INTEGRATE** change in
   both repos; until then the assistant contract (`kind`, `text`, `citations`,
   `invalid_citations`, `provider`) already distinguishes cited evidence from unverified
   content and clearly labels `provider:"mock"`.

## 5. Network and deployment contract (Docker)

- FastAPI, PostgreSQL, Redis and ARQ workers live on an internal Docker network; only
  LONEWOLF SERVER (and the AI static assets behind it) is published.
- SERVER → OSINT over the internal network (HTTP acceptable inside the isolated network;
  TLS/mTLS optional hardening).
- `/health/ready` is the circuit-breaker probe for the gateway.
- Redis unavailability ⇒ **mutations fail closed** (see `S2S_AUTH_CONTRACT.md` §4); this
  must be reflected in worker deployment so that Redis outages are treated as incidents,
  not degraded service.
- Resource limits, restart policies, health checks and log redaction follow the ecosystem
  deployment baseline (`SERVER docs/DEPLOYMENT.md`).

## 6. RBAC integration summary

OSINT roles: `admin`, `analyst`, `viewer` (`backend/app/auth/dependencies.py`). Current
upstream behavior (verified): **all data reads and writes require `AnalystUser`**
(`require_roles(admin, analyst)`) — viewer has **no** OSINT data access through the APIs.
Gateway mapping (owner decision): SERVER `viewer→viewer` with **no OSINT scopes**
(denied `403` at the gateway), `operator→analyst` (`osint.read osint.collect`),
`admin→admin` (data-plane + admin-only jobs router; `/users/*` never reachable). The
jobs router (`/jobs`, `/jobs/stats`, `/{id}/replay`) is `AdminUser`-gated upstream and is
not exposed to operator or viewer. Effective privilege = `min(central, local)`;
investigation isolation enforced by `require_investigation_access`; cross-user access
mapped to `404` by the gateway.

## 7. Acceptance criteria for the integration phase

1. All gateway-mapped routes behave per SERVER `API_OSINT_CONTRACT.md` §6 error mapping.
2. The 16-scenario S2S/RBAC security matrix (SERVER `OSINT_SECURITY.md` §9) passes.
3. Negative test: no route outside the allowlist is reachable through `/api/osint/*`.
4. `google-search` without credentials: `POST .../collections` returns 201, the worker
   fails the collection with `error_kind=BLOCKED`, and no fabricated results appear at
   any layer; the gateway presents this as a configuration-required state (gateway
   responsibility, not an upstream HTTP error).
5. GitHub rate-limit responses surface as `429` with `retryAfterMs`, with provenance and
   deduplication preserved in evidence.
6. Existing OSINT test suite remains green — latest verified run: 226 passed, 14 skipped
   (240 collected); the 14 PostgreSQL concurrency tests stay BLOCKED without
   `LONEWOLF_TEST_DATABASE_URL`. S2S verification tests are added
   in the same authorized change that implements verification.
