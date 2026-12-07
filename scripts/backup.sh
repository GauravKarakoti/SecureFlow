#!/usr/bin/env bash
# Creates a compressed PostgreSQL custom-format backup (-Fc) of SecureFlow.
# Supports direct/managed Postgres (Neon, Supabase, RDS via DATABASE_URL or PG*)
# and Docker Compose (`--compose`). Never prints DATABASE_URL or passwords.

set -euo pipefail
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/pg-env.sh
source "$SCRIPT_DIR/lib/pg-env.sh"

BACKUP_DIR="backups"
OUTPUT_FILE=""
USE_COMPOSE="false"
COMPOSE_SERVICE="${COMPOSE_SERVICE:-db}"
COMPOSE_USER="${POSTGRES_USER:-secureflow}"
COMPOSE_DB="${POSTGRES_DB:-secureflow}"

usage() {
  cat <<'EOF'
Usage: scripts/backup.sh [options]

Create a compressed PostgreSQL backup (.dump) using pg_dump.

Options:
  -o, --output <path>     Write backup to explicit file path
  -d, --dir <dir>         Directory for timestamped backups (default: backups)
      --compose           Execute pg_dump inside Docker Compose db container
      --service <name>    Docker Compose Postgres service name (default: db)
      --user <user>       Postgres user for --compose mode (default: POSTGRES_USER or secureflow)
      --db <name>         Database name for --compose mode (default: POSTGRES_DB or secureflow)
  -h, --help              Show this help message

Environment (direct / Neon / Supabase mode):
  DATABASE_URL            Direct (non-pooled) PostgreSQL connection URI, OR
  PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE, PGSSLMODE
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -o | --output)
      [ "$#" -ge 2 ] || { sf_log_error "Missing value for $1"; exit 1; }
      OUTPUT_FILE="$2"
      shift 2
      ;;
    --output=*)
      OUTPUT_FILE="${1#*=}"
      shift
      ;;
    -d | --dir)
      [ "$#" -ge 2 ] || { sf_log_error "Missing value for $1"; exit 1; }
      BACKUP_DIR="$2"
      shift 2
      ;;
    --dir=*)
      BACKUP_DIR="${1#*=}"
      shift
      ;;
    --compose)
      USE_COMPOSE="true"
      shift
      ;;
    --service)
      [ "$#" -ge 2 ] || { sf_log_error "Missing value for $1"; exit 1; }
      COMPOSE_SERVICE="$2"
      shift 2
      ;;
    --service=*)
      COMPOSE_SERVICE="${1#*=}"
      shift
      ;;
    --user)
      [ "$#" -ge 2 ] || { sf_log_error "Missing value for $1"; exit 1; }
      COMPOSE_USER="$2"
      shift 2
      ;;
    --db)
      [ "$#" -ge 2 ] || { sf_log_error "Missing value for $1"; exit 1; }
      COMPOSE_DB="$2"
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      sf_log_error "Unknown argument: $1"
      usage >&2
      exit 1
      ;;
  esac
done

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
if [ -z "$OUTPUT_FILE" ]; then
  OUTPUT_FILE="${BACKUP_DIR%/}/secureflow_${TIMESTAMP}.dump"
fi

TARGET_DIR="$(dirname "$OUTPUT_FILE")"
mkdir -p "$TARGET_DIR"

TMP_FILE="${OUTPUT_FILE}.tmp.$$"
cleanup() {
  rm -f "$TMP_FILE"
}
trap cleanup EXIT

if [ "$USE_COMPOSE" = "true" ]; then
  sf_require_cmd docker
  sf_log_info "Starting Docker Compose backup (service=${COMPOSE_SERVICE}, db=${COMPOSE_DB})..."

  set +e
  docker compose exec -T "$COMPOSE_SERVICE" \
    pg_dump -U "$COMPOSE_USER" -d "$COMPOSE_DB" -Fc --no-owner --no-privileges \
    >"$TMP_FILE" 2> >(sf_scrub_output >&2)
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    sf_log_error "pg_dump via Docker Compose failed (exit ${rc})."
    exit "$rc"
  fi

  if [ ! -s "$TMP_FILE" ]; then
    sf_log_error "Backup archive is empty; aborting."
    exit 1
  fi

  if ! docker compose exec -T "$COMPOSE_SERVICE" pg_restore --list <"$TMP_FILE" >/dev/null 2> >(sf_scrub_output >&2); then
    sf_log_error "Backup archive failed pg_restore --list verification."
    exit 1
  fi
else
  sf_require_cmd pg_dump
  sf_load_pg_env
  sf_log_info "Starting PostgreSQL backup (host=${PGHOST}, db=${PGDATABASE})..."

  set +e
  pg_dump -Fc --no-owner --no-privileges -f "$TMP_FILE" 2> >(sf_scrub_output >&2)
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    sf_log_error "pg_dump failed (exit ${rc})."
    exit "$rc"
  fi

  if [ ! -s "$TMP_FILE" ]; then
    sf_log_error "Backup archive is empty; aborting."
    exit 1
  fi

  if command -v pg_restore >/dev/null 2>&1; then
    if ! pg_restore --list "$TMP_FILE" >/dev/null 2> >(sf_scrub_output >&2); then
      sf_log_error "Backup archive failed pg_restore --list verification."
      exit 1
    fi
  fi
fi

chmod 600 "$TMP_FILE"
mv "$TMP_FILE" "$OUTPUT_FILE"
trap - EXIT

FILE_BYTES="$(wc -c <"$OUTPUT_FILE" | tr -d ' ')"
sf_log_info "Backup completed: ${OUTPUT_FILE} (${FILE_BYTES} bytes)"
