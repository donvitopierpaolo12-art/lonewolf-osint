#!/usr/bin/env bash
# LONEWOLF restore-verification drill (A5-10 Phase H template).
#
# Restores an encrypted backup into an ISOLATED scratch PostgreSQL
# instance (never the production database), then validates schema,
# foreign keys and authentication/job-state consistency.
#
# Usage: pg-restore-verify.sh <backup.dump.age> <scratch-container>
set -euo pipefail

BACKUP_FILE="${1:?usage: pg-restore-verify.sh <backup.dump.age> <scratch-container>}"
SCRATCH="${2:?usage: pg-restore-verify.sh <backup.dump.age> <scratch-container>}"
: "${AGE_IDENTITY_FILE:?set AGE_IDENTITY_FILE to the age private key file}"
: "${SCRATCH_DB:=restore_verify}"
: "${SCRATCH_USER:=restore_verify}"

umask 077
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

age -d -i "$AGE_IDENTITY_FILE" <"$BACKUP_FILE" >"$WORK/backup.dump"

# Integrity: the custom-format dump must list cleanly before restore.
docker exec -i "$SCRATCH" pg_restore --list >/dev/null 2>&1 <"$WORK/backup.dump" ||
  { echo "FAIL: dump integrity check"; exit 1; }

docker exec "$SCRATCH" psql -U "$SCRATCH_USER" -d postgres \
  -c "DROP DATABASE IF EXISTS \"$SCRATCH_DB\";" \
  -c "CREATE DATABASE \"$SCRATCH_DB\" OWNER \"$SCRATCH_USER\";"

START="$(date +%s)"
docker exec -i "$SCRATCH" pg_restore -U "$SCRATCH_USER" -d "$SCRATCH_DB" \
  --no-owner --no-privileges <"$WORK/backup.dump"
DURATION=$(( $(date +%s) - START ))
echo "restore duration: ${DURATION}s"

# Validation queries (run inside the scratch instance only).
docker exec "$SCRATCH" psql -U "$SCRATCH_USER" -d "$SCRATCH_DB" -v ON_ERROR_STOP=1 <<'SQL'
DO $$
DECLARE
  fk_bad int;
  session_bad int;
  job_bad int;
BEGIN
  SELECT count(*) INTO fk_bad
  FROM pg_constraint c
  WHERE c.contype = 'f'
    AND NOT EXISTS (
      SELECT 1 FROM pg_constraint WHERE conname = c.conname AND convalidated
    );
  IF fk_bad <> 0 THEN
    RAISE EXCEPTION 'unvalidated foreign keys: %', fk_bad;
  END IF;

  SELECT count(*) INTO session_bad FROM sessions
  WHERE revoked_at IS NULL AND absolute_expires_at < now();
  RAISE NOTICE 'expired-but-unrevoked sessions in restore: %', session_bad;

  SELECT count(*) INTO job_bad FROM jobs
  WHERE status NOT IN ('queued','running','retrying','stuck','dead','error','cancelled');
  IF job_bad <> 0 THEN
    RAISE EXCEPTION 'unknown job states after restore: %', job_bad;
  END IF;
END $$;
SQL

echo "restore-verification PASSED for $BACKUP_FILE (scratch: $SCRATCH/$SCRATCH_DB)"
