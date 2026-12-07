#!/usr/bin/env bash
# Shared PostgreSQL environment & redaction helpers for SecureFlow backup/restore scripts.
# Never passes credentials on CLI arguments and never prints DATABASE_URL or passwords.

# Disable xtrace unconditionally so secrets cannot leak to logs.
set +x

sf_log_info() {
  printf '[secureflow-db] %s\n' "$*"
}

sf_log_error() {
  printf '[secureflow-db] ERROR: %s\n' "$*" >&2
}

sf_urldecode() {
  local s="$1"
  local out=""
  while [[ "$s" =~ ^([^%]*)%([0-9A-Fa-f]{2})(.*)$ ]]; do
    out+="${BASH_REMATCH[1]}"
    printf -v _decoded_char '\x'"${BASH_REMATCH[2]}"
    out+="$_decoded_char"
    s="${BASH_REMATCH[3]}"
  done
  out+="$s"
  printf '%s' "$out"
}

# Scrubs PostgreSQL URIs and literal PGPASSWORD occurrences from piped stdout/stderr.
sf_scrub_output() {
  PG_SECRET_TO_REDACT="${PGPASSWORD:-}" awk '
    BEGIN { secret = ENVIRON["PG_SECRET_TO_REDACT"] }
    {
      gsub(/postgres(ql)?:\/\/[^\/[:space:]]+@/, "postgresql://[REDACTED]@")
      if (length(secret) > 0) {
        out = ""
        line = $0
        while ((idx = index(line, secret)) > 0) {
          out = out substr(line, 1, idx - 1) "[REDACTED]"
          line = substr(line, idx + length(secret))
        }
        $0 = out line
      }
      print
    }
  '
}

# Parses DATABASE_URL (without printing it) into standard libpq environment variables
# (PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE, PGSSLMODE, PGCHANNELBINDING).
# Falls back to already-set PG* variables when DATABASE_URL is unset.
sf_load_pg_env() {
  local raw_url="${DATABASE_URL:-}"

  if [ -z "$raw_url" ]; then
    if [ -n "${PGHOST:-}" ] && [ -n "${PGDATABASE:-}" ]; then
      export PGHOST
      export PGPORT="${PGPORT:-5432}"
      export PGUSER="${PGUSER:-postgres}"
      export PGDATABASE
      [ -n "${PGPASSWORD:-}" ] && export PGPASSWORD
      [ -n "${PGSSLMODE:-}" ] && export PGSSLMODE
      return 0
    fi
    sf_log_error "DATABASE_URL is not set (and PGHOST/PGDATABASE are not configured)."
    sf_log_error "Set DATABASE_URL to a direct (non-pooled) PostgreSQL URI, or pass --compose for Docker Compose."
    return 1
  fi

  case "$raw_url" in
    postgres://* | postgresql://*) ;;
    *)
      sf_log_error "Unsupported database scheme in DATABASE_URL (expected postgresql:// or postgres://)."
      return 1
      ;;
  esac

  local rest="${raw_url#*://}"
  local query=""
  local before_query="$rest"
  if [[ "$rest" == *"?"* ]]; then
    query="${rest#*\?}"
    before_query="${rest%%\?*}"
  fi

  local authority="$before_query"
  local db_path=""
  if [[ "$before_query" == *"/"* ]]; then
    authority="${before_query%%/*}"
    db_path="${before_query#*/}"
    db_path="${db_path%%/*}"
  fi

  local userinfo=""
  local hostport="$authority"
  if [[ "$authority" == *"@"* ]]; then
    userinfo="${authority%@*}"
    hostport="${authority##*@}"
  fi

  local raw_user=""
  local raw_pass=""
  if [ -n "$userinfo" ]; then
    if [[ "$userinfo" == *":"* ]]; then
      raw_user="${userinfo%%:*}"
      raw_pass="${userinfo#*:}"
    else
      raw_user="$userinfo"
    fi
  fi

  local host=""
  local port="5432"
  if [[ "$hostport" == \[*\]* ]]; then
    host="${hostport#\[}"
    host="${host%%\]*}"
    local after_bracket="${hostport#*\]}"
    if [[ "$after_bracket" == :* ]]; then
      port="${after_bracket#:}"
    fi
  elif [[ "$hostport" == *":"* ]]; then
    host="${hostport%%:*}"
    port="${hostport##*:}"
  else
    host="$hostport"
  fi

  if [ -z "$host" ]; then
    sf_log_error "Could not parse database host from DATABASE_URL."
    return 1
  fi

  export PGHOST="$host"
  export PGPORT="${port:-5432}"
  export PGDATABASE
  PGDATABASE="$(sf_urldecode "${db_path:-postgres}")"
  if [ -n "$raw_user" ]; then
    export PGUSER
    PGUSER="$(sf_urldecode "$raw_user")"
  fi
  if [ -n "$raw_pass" ]; then
    export PGPASSWORD
    PGPASSWORD="$(sf_urldecode "$raw_pass")"
  fi

  if [ -n "$query" ]; then
    local pair key val
    local -a query_pairs=()
    IFS='&' read -ra query_pairs <<< "$query"
    for pair in "${query_pairs[@]}"; do
      key="${pair%%=*}"
      val="${pair#*=}"
      case "$key" in
        sslmode)
          export PGSSLMODE
          PGSSLMODE="$(sf_urldecode "$val")"
          ;;
        channel_binding)
          export PGCHANNELBINDING
          PGCHANNELBINDING="$(sf_urldecode "$val")"
          ;;
      esac
    done
  fi
}

sf_require_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    sf_log_error "Required command '$cmd' was not found in PATH."
    return 1
  fi
}
