#!/usr/bin/env bash
# Restores a SecureFlow PostgreSQL custom-format backup (.dump) via pg_restore.
# Refuses to restore into a non-empty public schema unless --force is passed.
# Supports direct/managed Postgres (Neon, Supabase, RDS via DATABASE_URL or PG*)
# and Docker Compose (`--compose`). Never prints DATABASE_URL or passwords.

set -euo pipefail
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/pg-env.sh
source "$SCRIPT_DIR/lib/pg-env.sh"

BACKUP_FILE=""
FORCE="false"
AUTO_YES="false"
USE_COMPOSE="false"
COMPOSE_SERVICE="${COMPOSE_SERVICE:-db}"
COMPOSE_USER="${POSTGRES_USER:-secureflow}"
COMPOSE_DB="${POSTGRES_DB:-secureflow}"

usage() {
  cat <<'EOF'
Usage: scripts/restore.sh --file <path> [options]

Restore a PostgreSQL custom archive (.dump) created by scripts/backup.sh.

Options:
  -f, --file <path>       Path to .dump backup archive (required)
      --force             Drop and recreate existing objects (--clean --if-exists)
  -y, --yes               Skip confirmation prompt when using --force
      --compose           Execute pg_restore inside Docker Compose db container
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
    -f | --file)
      [ "$#" -ge 2 ] || { sf_log_error "Missing value for $1"; exit 1; }
      BACKUP_FILE="$2"
      shift 2
      ;;
    --file=*)
      BACKUP_FILE="${1#*=}"
      shift
      ;;
    --force)
      FORCE="true"
      shift
      ;;
    -y | --yes)
      AUTO_YES="true"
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
    -*)
      sf_log_error "Unknown argument: $1"
      usage >&2
      exit 1
      ;;
    *)
      if [ -z "$BACKUP_FILE" ]; then
        BACKUP_FILE="$1"
        shift
      else
        sf_log_error "Unexpected positional argument: $1"
        usage >&2
        exit 1
      fi
      ;;
  esac
done

if [ -z "$BACKUP_FILE" ]; then
  sf_log_error "No backup file specified (--file <path>)."
  usage >&2
  exit 1
fi

if [ ! -f "$BACKUP_FILE" ] || [ ! -s "$BACKUP_FILE" ]; then
  sf_log_error "Backup file does not exist or is empty: ${BACKUP_FILE}"
  exit 1
fi

TABLE_COUNT_SQL="SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE';"

check_non_empty_guard() {
  local table_count="$1"
  table_count="$(printf '%s' "$table_count" | tr -d '[:space:]')"
  if [[ "$table_count" =~ ^[0-9]+$ ]] && [ "$table_count" -gt 0 ] && [ "$FORCE" != "true" ]; then
    sf_log_error "Target database public schema is not empty (${table_count} existing base tables)."
    sf_log_error "Restore into an empty database or pass --force to drop and recreate objects."
    exit 1
  fi
}

confirm_force_if_tty() {
  if [ "$FORCE" = "true" ] && [ "$AUTO_YES" != "true" ] && [ -t 0 ]; then
    printf 'WARNING: --force will drop existing objects before restoring. Continue? [y/N] ' >&2
    read -r reply
    case "$reply" in
      y | Y | yes | YES) ;;
      *)
        sf_log_info "Restore cancelled."
        exit 1
        ;;
    esac
  fi
}

RESTORE_ARGS=(--no-owner --no-privileges --exit-on-error)
if [ "$FORCE" = "true" ]; then
  RESTORE_ARGS+=(--clean --if-exists)
fi

if [ "$USE_COMPOSE" = "true" ]; then
  sf_require_cmd docker

  if ! docker compose exec -T "$COMPOSE_SERVICE" pg_restore --list <"$BACKUP_FILE" >/dev/null 2> >(sf_scrub_output >&2); then
    sf_log_error "Invalid or unreadable pg_restore archive: ${BACKUP_FILE}"
    exit 1
  fi

  table_count="$(
    docker compose exec -T "$COMPOSE_SERVICE" \
      psql -U "$COMPOSE_USER" -d "$COMPOSE_DB" -tAc "$TABLE_COUNT_SQL" 2> >(sf_scrub_output >&2)
  )"
  check_non_empty_guard "$table_count"
  confirm_force_if_tty

  sf_log_info "Restoring ${BACKUP_FILE} via Docker Compose (service=${COMPOSE_SERVICE}, db=${COMPOSE_DB})..."
  set +e
  docker compose exec -T "$COMPOSE_SERVICE" \
    pg_restore -U "$COMPOSE_USER" -d "$COMPOSE_DB" "${RESTORE_ARGS[@]}" \
    <"$BACKUP_FILE" 2> >(sf_scrub_output >&2)
  rc=$?
  set -e
else
  sf_require_cmd pg_restore
  sf_load_pg_env

  if ! pg_restore --list "$BACKUP_FILE" >/dev/null 2> >(sf_scrub_output >&2); then
    sf_log_error "Invalid or unreadable pg_restore archive: ${BACKUP_FILE}"
    exit 1
  fi

  if command -v psql >/dev/null 2>&1; then
    table_count="$(psql -tAc "$TABLE_COUNT_SQL" 2> >(sf_scrub_output >&2))"
    check_non_empty_guard "$table_count"
  elif [ "$FORCE" != "true" ]; then
    sf_log_info "psql not found; skipping pre-restore emptiness check (pg_restore --exit-on-error remains active)."
  fi
  confirm_force_if_tty

  sf_log_info "Restoring ${BACKUP_FILE} into PostgreSQL (host=${PGHOST}, db=${PGDATABASE})..."
  set +e
  pg_restore -d "$PGDATABASE" "${RESTORE_ARGS[@]}" "$BACKUP_FILE" 2> >(sf_scrub_output >&2)
  rc=$?
  set -e
fi

if [ "$rc" -ne 0 ]; then
  sf_log_error "pg_restore failed (exit ${rc})."
  exit "$rc"
fi

sf_log_info "Restore completed successfully."
sf_log_info "Next step: run 'npx prisma migrate status' and 'npx prisma migrate deploy' before starting the app."
