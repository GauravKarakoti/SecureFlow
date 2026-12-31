export type DbConnectionMode = "app-tx-pool" | "direct-backup";

export type PoolUriIssueCode =
  | "INVALID_URI"
  | "UNENCRYPTED_REMOTE_CONNECTION"
  | "MISSING_PGBOUNCER_FLAG"
  | "PREPARED_STATEMENTS_ENABLED"
  | "PGBOUNCER_DISALLOWED_FOR_BACKUP"
  | "EXCESSIVE_POOL_TIMEOUT";

export interface PoolUriAuditIssue {
  code: PoolUriIssueCode;
  severity: "ERROR" | "WARNING";
  message: string;
}

export interface PoolUriAuditResult {
  safe: boolean;
  mode: DbConnectionMode;
  hostname: string | null;
  port: number | null;
  pgBouncerEnabled: boolean;
  sslRequired: boolean;
  issues: PoolUriAuditIssue[];
}

export type SqlPoolLeakageCode =
  | "UNSCOPED_SESSION_SET"
  | "UNSCOPED_SET_ROLE"
  | "PREPARED_STATEMENT_IN_POOL"
  | "PERSISTENT_TEMP_TABLE"
  | "SESSION_ADVISORY_LOCK";

export interface SqlPoolLeakageIssue {
  statementIndex: number;
  code: SqlPoolLeakageCode;
  message: string;
}

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);
const VALID_TENANT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

/**
 * Strips SQL line comments (`--`), block comments (`/* ... *\/`), and single-quoted
 * string literals so keyword scanning avoids false positives inside comments or values.
 */
function stripSqlCommentsAndLiterals(sql: string): string {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\n]*/g, " ")
    .replace(/'(?:''|[^'])*'/g, " '' ");
}

/**
 * Audits a PostgreSQL connection URI for PgBouncer transaction-mode safety flags
 * (`app-tx-pool`) or direct non-pooled safety (`direct-backup`), plus remote TLS.
 */
export function auditPgBouncerConnectionUri(
  rawUrl: string,
  mode: DbConnectionMode = "app-tx-pool",
): PoolUriAuditResult {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return {
      safe: false,
      mode,
      hostname: null,
      port: null,
      pgBouncerEnabled: false,
      sslRequired: false,
      issues: [
        {
          code: "INVALID_URI",
          severity: "ERROR",
          message: "Database connection string is not a valid URL.",
        },
      ],
    };
  }

  const issues: PoolUriAuditIssue[] = [];
  const hostname = url.hostname.toLowerCase();
  const port = url.port ? Number(url.port) : 5432;
  const pgBouncerParam = (url.searchParams.get("pgbouncer") ?? "").toLowerCase();
  const pgBouncerEnabled = pgBouncerParam === "true" || pgBouncerParam === "1" || port === 6543;
  const sslMode = (url.searchParams.get("sslmode") ?? "").toLowerCase();
  const sslFlag = (url.searchParams.get("ssl") ?? "").toLowerCase();
  const sslRequired =
    sslFlag === "true" ||
    sslMode === "require" ||
    sslMode === "verify-ca" ||
    sslMode === "verify-full";

  if (!LOCAL_HOSTS.has(hostname) && !sslRequired) {
    issues.push({
      code: "UNENCRYPTED_REMOTE_CONNECTION",
      severity: "ERROR",
      message: `Remote PostgreSQL host "${hostname}" lacks sslmode=require|verify-full or ssl=true.`,
    });
  }

  if (mode === "app-tx-pool") {
    const stmtCache = url.searchParams.get("statement_cache_size");
    if (pgBouncerParam !== "true" && port === 6543) {
      issues.push({
        code: "MISSING_PGBOUNCER_FLAG",
        severity: "WARNING",
        message: "Connection targets PgBouncer port 6543 without explicit ?pgbouncer=true.",
      });
    }
    if (stmtCache !== null && Number(stmtCache) > 0) {
      issues.push({
        code: "PREPARED_STATEMENTS_ENABLED",
        severity: "ERROR",
        message: `statement_cache_size=${stmtCache} is unsafe under transaction pooling (set 0).`,
      });
    }
    const poolTimeout = url.searchParams.get("pool_timeout");
    if (poolTimeout !== null && Number.isFinite(Number(poolTimeout)) && Number(poolTimeout) > 60) {
      issues.push({
        code: "EXCESSIVE_POOL_TIMEOUT",
        severity: "WARNING",
        message: `pool_timeout=${poolTimeout}s exceeds recommended 60s bound.`,
      });
    }
  } else {
    // direct-backup mode
    if (pgBouncerEnabled) {
      issues.push({
        code: "PGBOUNCER_DISALLOWED_FOR_BACKUP",
        severity: "ERROR",
        message:
          "Backup/restore operations must use a direct PostgreSQL URL, not a PgBouncer transaction pooler.",
      });
    }
  }

  return {
    safe: issues.every((i) => i.severity !== "ERROR"),
    mode,
    hostname,
    port,
    pgBouncerEnabled,
    sslRequired,
    issues,
  };
}

/**
 * Inspects SQL statements intended for pooled transaction execution for session-scoped
 * state mutations that leak RLS tenant context or lock state across recycled connections.
 */
export function inspectSqlForPoolStateLeakage(sqlStatements: readonly string[]): {
  safe: boolean;
  issues: SqlPoolLeakageIssue[];
} {
  const issues: SqlPoolLeakageIssue[] = [];

  for (let i = 0; i < sqlStatements.length; i++) {
    const cleaned = stripSqlCommentsAndLiterals(sqlStatements[i] ?? "").trim();
    if (!cleaned) continue;

    if (/\bSET\s+(?:SESSION\s+)?app\.[A-Za-z0-9_.]+(?:\s*=|\s+TO\b)/i.test(cleaned)) {
      issues.push({
        statementIndex: i,
        code: "UNSCOPED_SESSION_SET",
        message:
          "Session-scoped `SET app.*` leaks tenant RLS context across pooled connections; use `SET LOCAL` inside a transaction.",
      });
    }

    if (/\bSET\s+(?:SESSION\s+)?ROLE\b/i.test(cleaned) && !/\bRESET\s+ROLE\b/i.test(cleaned)) {
      issues.push({
        statementIndex: i,
        code: "UNSCOPED_SET_ROLE",
        message:
          "`SET ROLE` without `SET LOCAL ROLE` or `RESET ROLE` persists across pooled sessions.",
      });
    }

    if (/^\s*PREPARE\s+[A-Za-z_]/i.test(cleaned)) {
      issues.push({
        statementIndex: i,
        code: "PREPARED_STATEMENT_IN_POOL",
        message: "Explicit `PREPARE` is incompatible with PgBouncer transaction pooling.",
      });
    }

    if (
      /\bCREATE\s+(?:TEMPORARY|TEMP)\s+TABLE\b/i.test(cleaned) &&
      !/\bON\s+COMMIT\s+(?:DROP|DELETE\s+ROWS)\b/i.test(cleaned)
    ) {
      issues.push({
        statementIndex: i,
        code: "PERSISTENT_TEMP_TABLE",
        message: "Temp table created in transaction pool lacks `ON COMMIT DROP`.",
      });
    }

    if (/\bpg_advisory_(?:lock|lock_shared|try_advisory_lock)\s*\(/i.test(cleaned)) {
      issues.push({
        statementIndex: i,
        code: "SESSION_ADVISORY_LOCK",
        message:
          "Session-level advisory lock can stay pinned on pooled backend; use `pg_advisory_xact_lock(...)`.",
      });
    }
  }

  return {
    safe: issues.length === 0,
    issues,
  };
}

/**
 * Emits a strictly validated, injection-safe transaction-local RLS context preamble.
 */
export function buildTenantScopedTransactionPreamble(tenantId: string): string {
  const clean = tenantId.trim();
  if (!VALID_TENANT_ID_RE.test(clean)) {
    throw new TypeError("Invalid tenantId for PostgreSQL SET LOCAL RLS context.");
  }
  // Safe even beyond regex because single quotes are doubled in SQL string literals.
  const escaped = clean.replace(/'/g, "''");
  return `SET LOCAL app.current_tenant_id = '${escaped}';`;
}
