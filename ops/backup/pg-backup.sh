#!/usr/bin/env bash
# LONEWOLF PostgreSQL backup (A5-10 Phase H template).
#
# Creates a consistent logical backup of the PostgreSQL database, encrypts
# it at rest with age, and prunes backups older than the retention window.
# Designed to run from cron/systemd-timer on the database host.
#
# Provisioning status: TEMPLATE — requires Owner-provisioned external
# storage and an age recipient key before production use (see
# ops/backup/README.md). Do not run against production until provisioned.
set -euo pipefail

: "${POSTGRES_CONTAINER:?set POSTGRES_CONTAINER to the postgres container name}"
: "${POSTGRES_DB:?set POSTGRES_DB}"
: "${POSTGRES_USER:?set POSTGRES_USER}"
: "${BACKUP_DIR:?set BACKUP_DIR to an access-controlled backup directory}"
: "${AGE_RECIPIENT:?set AGE_RECIPIENT to the age public key for encryption-at-rest}"
RETENTION_DAYS="${RETENTION_DAYS:-30}"

umask 077
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

docker exec "$POSTGRES_CONTAINER" pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  --format=custom --no-owner --no-privileges >"$WORK/backup.dump"

age -r "$AGE_RECIPIENT" -o "$BACKUP_DIR/lonewolf-${STAMP}.dump.age" <"$WORK/backup.dump"

SHA="$(sha256sum "$WORK/backup.dump" | awk '{print $1}')"
printf '%s  lonewolf-%s.dump.age\n' "$SHA" "$STAMP" \
  >>"$BACKUP_DIR/SHA256SUMS"

find "$BACKUP_DIR" -name 'lonewolf-*.dump.age' -mtime "+$RETENTION_DAYS" -delete
printf 'backup ok: lonewolf-%s.dump.age sha256=%s\n' "$STAMP" "$SHA"
