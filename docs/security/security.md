# Security

Security protocols implemented in FASE 1, following the approved FASE 1.1–1.3
design reviews.

## Passwords and access tokens

- Argon2id password hashing (`argon2-cffi`), strict input validation
  (`extra=forbid`, length bounds).
- Access JWT: HS256, 10-minute expiry, claims `sub`/`role`/`sid`/`jti`;
  validated on every request, session checked server-side (revocation is
  immediate).

## Refresh token strict rotation

- Refresh tokens are 256-bit opaque values; only SHA-256 hashes are stored.
- Rotation is atomic: `SELECT … FOR UPDATE` on the token row; a used or
  revoked token triggers **family revocation** (all refresh tokens, sessions,
  audit event `auth.refresh_reuse`).
- `refresh_tokens` history retains `issued_at/expires_at/used_at/revoked_at/
  replaced_by_token_id` for reuse forensics.

## CSRF

- Synchronizer token: 256-bit CSPRNG value, only the SHA-256 hash stored in
  the session row, compared with `hmac.compare_digest`.
- Delivered via readable cookie `lw_csrf` (Path=/) and re-issuable with
  `POST /api/v1/auth/csrf` (Bearer-authenticated); the SPA keeps the token in
  memory only.
- Required (with Origin/Referer allowlist) on cookie-authenticated mutations,
  including `/auth/refresh`, `logout`, `logout-all`.

## Cookies

- `lw_refresh`: HttpOnly, SameSite=Lax, Path=/api/v1/auth, Secure per
  `LONEWOLF_COOKIE_SECURE`.
- `lw_csrf`: readable, Path=/ (so the SPA can recover it after reload),
  SameSite=Lax.

## Secrets encryption (AES-256-GCM)

- Envelope `v1|{key_version}|{nonce_b64}|{ciphertext_b64}`.
- AAD binds every ciphertext to `lonewolf|v1|{secret_id}|{key_version}|{purpose}`.
- 96-bit CSPRNG nonces with `UNIQUE(key_version, nonce)`; collision →
  fail-closed `CryptoError`.
- `encrypt_count` incremented atomically (`UPDATE … WHERE encrypt_count <
  encrypt_limit RETURNING`); DB unavailable → **no encryption** (fail closed).
- Master keys via `LONEWOLF_MASTER_KEY_V{n}`; rotation helpers exist
  (`rotate_to_version`); full resumable rotation workflow is scheduled for a
  later phase.

## Jobs

- At-least-once delivery with idempotent operations (never exactly-once).
- Fencing: every final write is conditional on `job_id + lease_token +
  status`; expired leases cannot overwrite a successor's work.
- Reconciler marks `running` jobs with expired leases as `stuck`; PostgreSQL
  remains the source of truth.

## Logging

- Structured JSON logs with a redacting filter for authorization headers,
  refresh/CSRF tokens, API keys, passwords, cookies.

## Not yet implemented (declared)

- Account recovery flow.
- Data retention/cancellation jobs (schema ready, scheduler pending).
- Resumable key-rotation job runner.
- OSINT connectors and their per-provider rate limiting (later phases; active
  scanning will be disabled by default and require explicit authorization).
