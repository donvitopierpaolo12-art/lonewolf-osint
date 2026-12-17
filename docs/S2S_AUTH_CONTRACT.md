# LONEWOLF OSINT — S2S Authentication Contract (Ed25519)

**Status:** CONTRACT DOCUMENTATION — approved D-4b + D-7. No code changes included.
**OSINT baseline:** `main` @ `608355671ed704afa826f7ad5050921136391a05`
**Companion docs:** OSINT repo `docs/OSINT_GATEWAY_INTEGRATION.md`; SERVER repo
`docs/OSINT_SECURITY.md`, `docs/API_OSINT_CONTRACT.md`.

---

## 1. Purpose

Define how LONEWOLF SERVER authenticates to LONEWOLF OSINT (FastAPI) so that gateway
traffic replaces, or coexists with, the local identity system **without weakening
ownership isolation** of investigations, collections and evidence.

Verified current state: FastAPI authentication is local (`/auth/login`, `/auth/refresh`,
`/auth/csrf`, `/auth/logout`, `/auth/me`), Argon2id password hashing, session-based, with
RBAC via `require_roles` (`backend/app/auth/dependencies.py`) and per-investigation access
via `require_investigation_access`. **S2S verification is PROPOSED — NOT IMPLEMENTED.**

## 2. Algorithm choice

- **Primary: EdDSA / Ed25519.** Small keys, fast verify, modern curve, easy rotation via
  `kid`.
- Fallback: RS256 (same claims), for deployments lacking Ed25519 support.
- **Rejected: HS256.** A shared symmetric secret blurs trust separation between SERVER
  and OSINT and makes OSINT-side secret leakage equivalent to full SERVER impersonation.

Key distribution:

| Key | Holder | Storage |
| --- | --- | --- |
| Ed25519 private | LONEWOLF SERVER only | env variable; never in repo/frontend/logs |
| Ed25519 public (`kid`-indexed) | LONEWOLF OSINT | env/config; multiple keys allowed during rotation |

## 3. Claim contract (normative — identical to SERVER `docs/OSINT_SECURITY.md` §3)

Required: `iss=lonewolf-server`, `aud=lonewolf-osint`, `sub` (central user id), `role`
(`viewer|analyst|admin`), `scope` (subset of `osint.read osint.collect`), `iat`, `exp`
(≤ 120 s lifetime), `nbf` (`iat - 30`), `jti` (UUID). Optional: `sid`.

FastAPI verification rules (S2S Ed25519 verification is PROPOSED — NOT IMPLEMENTED).
PyJWT and cryptography are already present in `backend/pyproject.toml` and are used by
the local identity system (HS256 session tokens); S2S verification does not use them
yet:

1. `alg` ∈ {EdDSA} (RS256 only in fallback mode); `none`/HS* → reject.
2. `iss` and `aud` exact match → else `401`.
3. `exp`/`nbf` with ±30 s skew → else `401`.
4. `role` ∈ allowed set; `scope` must contain the route scope → else `403`.
5. `sub` must map to an existing, active user identity. Two supported models:
   - **Central-identity propagation (preferred):** `sub` carries the SERVER user id;
     investigation membership is evaluated against it.
   - **Local shadow account:** `sub` = local OSINT user id issued by SERVER admin for that
     central user (needed while user migration is pending). `sub` values are never
     accepted from any other source.
6. Mutations additionally require the JTI replay check (§4).

Error responses are coarse (`invalid_token`, `insufficient_scope`) and never include the
token, claims values, or crypto details; detailed diagnostics go to server logs, redacted.

## 4. Redis anti-replay (D-4b — fail-closed, intentional policy)

- Mutations (POST/PATCH; future DELETE): `SET replay:<jti> NX EX <ttl-remaining>`.
  - Key exists → replay → `409 CONFLICT`.
  - **Redis unavailable → reject with `503` (`replay_store_unavailable`).** Mutations are
    never processed without anti-replay. No bypass, no in-memory fallback, no permissive
    degraded mode.
- Reads (GET with `osint.read`): allowed when Redis is down **only after** full
  signature/iss/aud/exp/nbf/scope verification. Exposure is bounded by the ≤120 s token
  lifetime; this is a documented, accepted trade-off — not a permissive fallback.
- Redis client timeout explicit (500 ms default); Redis errors logged without claim values.

## 5. Coexistence with local identity

| Concern | Decision |
| --- | --- |
| Local `/auth/*` | Retained for break-glass bootstrap; in production the gateway does not expose it and it cannot mint S2S tokens. |
| Admin bootstrap | Unchanged; used to create shadow accounts for central users when required. |
| Privilege escalation | Local admin cannot inflate gateway privileges: effective role = `min(central role, local role)`; S2S `role` claim always comes from SERVER. |
| User migration | Progressive: start with shadow accounts, migrate to central-identity propagation later; both models resolve to a single user row owning investigations/collections/evidence. |
| Second public door | Prevented: `/auth/*` and `/users/*` are excluded from the gateway allowlist (`OSINT_GATEWAY_INTEGRATION.md` §6). |

## 6. Ownership invariants (must survive S2S)

- `require_investigation_access(db, current, investigation_id, write=…)` remains the single
  authorization path for investigations, collections, evidence, tracer, workspace,
  assistant.
- Viewer has **no** OSINT data access: all upstream data reads and writes are gated by
  `AnalystUser` = `require_roles(admin, analyst)` (verified), writes additionally by
  write membership via `require_investigation_access`. The S2S minter therefore grants
  **no scopes** to viewer identities, and the gateway denies them `403` upstream-free.
- The jobs router (`/jobs`, `/jobs/stats`, `/{job_id}/replay`) is `AdminUser`-gated
  upstream; `osint.collect` never confers access to it, and the gateway must not
  allowlist it for operator or viewer.
- Cross-user access attempts keep returning `403` upstream; the gateway maps them to
  `404` to avoid existence disclosure.
- The audit trail keeps recording the real actor identity for gateway-originated requests.

## 7. Mandatory security tests (acceptance criteria)

Identical matrix to SERVER `docs/OSINT_SECURITY.md` §9 (16 scenarios), executed at the
FastAPI layer: valid token; bad signature; wrong aud/iss; expired; future nbf; missing
scope; JTI replay; Redis-down mutation (fail-closed); Redis-down read (allowed); viewer
collect attempt; operator admin attempt; cross-user investigation; cross-user evidence;
>120 s lifetime; `alg` downgrade; log redaction.

These tests are **blocking** for S2S implementation and must be added in the same change
that introduces verification.

## 8. Rollout notes (non-binding, for the future implementation phase)

- Verification will build on the PyJWT and cryptography dependencies already present in
  `backend/pyproject.toml` (currently used only by the local HS256 auth); wiring S2S
  Ed25519 verification is an authorized-change task and requires no new dependency.
- Public-key configuration belongs to `backend/app/core/config.py` settings, with the same
  strict validation style used for existing settings.
- Health endpoint (`/health/ready`) must remain unauthenticated-but-internal, as the
  SERVER circuit-breaker probe.
