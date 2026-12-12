# LONEWOLF Backup & Disaster Recovery (A5-10 Phase H)

Status: **TEMPLATE — PROVISIONING BLOCKED**. The scripts in this
directory define the operational backup and restore-verification
capability. External provisioning (backup storage, encryption keys,
scheduling, monitoring) requires an explicit Owner decision and is
**not** part of technical completion.

## What exists

| Component | File | Status |
|---|---|---|
| Consistent encrypted backup | `pg-backup.sh` | Template, unprovisioned |
| Isolated restore verification | `pg-restore-verify.sh` | Template; procedure already exercised in the A5-08 scratch drill |
| Retention / RPO / RTO targets | This document | Proposed, NOT Owner-approved |

## Proposed backup strategy (requires Owner approval)

- **Method:** nightly `pg_dump --format=custom` of the full database,
  executed inside the postgres container (point-in-time recovery via
  WAL archiving is a future option if RPO < 24 h is required).
- **Encryption at rest:** `age` public-key encryption; the private key
  never lives on the database host.
- **Integrity:** SHA-256 of every plaintext dump recorded in
  `SHA256SUMS`; restore verification re-checks dump listing before
  restore.
- **Access control:** backup directory `0700`, dedicated backup user;
  storage location Owner-provisioned (object storage with versioning
  recommended).
- **Retention:** 30 days (proposed default, `RETENTION_DAYS`).
- **Failure reporting:** non-zero exit of the timer job must alert
  (monitoring integration Owner-provisioned).

## Proposed recovery objectives (NOT approved targets)

- **RPO:** ≤ 24 h (one nightly backup). Tighter RPO requires WAL
  archiving or streaming replication — separate Owner decision.
- **RTO:** ≤ 1 h for the restore itself (single-database logical
  restore); end-to-end service recovery depends on infrastructure
  provisioning not yet in place.

These are engineering proposals only. Business/legal requirements,
if any, must come from the Owner.

## Restore verification drill

`pg-restore-verify.sh` restores an encrypted backup into an isolated
scratch PostgreSQL instance and validates:

1. Dump integrity (custom-format listing).
2. Restore duration (recorded for RTO evidence).
3. All foreign keys `convalidated`.
4. Authentication consistency: no unaccounted expired/unrevoked
   sessions.
5. Job-state consistency: every `jobs.status` is a known lifecycle
   state.

It never touches the production database. A previous version of this
procedure was executed successfully in the A5-08 scratch drill; the
automation above is the reusable form.

## Provisioning checklist (Owner)

- [ ] Approve strategy, retention, RPO/RTO targets.
- [ ] Provision backup storage (access-controlled, versioned).
- [ ] Generate `age` keypair; store private key offline/secrets manager.
- [ ] Schedule `pg-backup.sh` (systemd timer or cron, nightly).
- [ ] Wire failure alerting.
- [ ] Schedule quarterly restore-verification drills.
- [ ] Assign recovery ownership and document on-call runbook.

Only after this checklist is complete can backup/DR be reclassified
from BLOCKED to operational.
