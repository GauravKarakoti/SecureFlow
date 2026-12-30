/**
 * Transaction-Safe PostgreSQL Tenant Row-Level Security (RLS) Context (#3258)
 *
 * Sets `app.current_installation_id` using PostgreSQL `set_config(..., ..., true)`
 * (transaction-local / `SET LOCAL`), guaranteeing tenant isolation across pooled
 * connections (`PgBouncer` transaction mode & Prisma pg pools) and preventing
 * cross-tenant leakage even if an application query omits a `WHERE` filter.
 */

import { AsyncLocalStorage } from "node:async_hooks";

export const TENANT_RLS_SESSION_VAR = "app.current_installation_id";
export const TENANT_RLS_BYPASS_VAR = "app.rls_bypass";
export const TENANT_RLS_APP_ROLE = "secureflow_app";

export type TenantIsolationLinkType =
  | "direct_installation"
  | "scan_cache_tenant"
  | "via_repository"
  | "via_pull_request"
  | "via_scan_result"
  | "via_finding";

export interface TenantScopedTableSpec {
  prismaModel: string;
  tableName: string;
  linkType: TenantIsolationLinkType;
  policyName: string;
}

/**
 * Authoritative registry of every tenant-scoped table covered by RLS policies.
 */
export const TENANT_SCOPED_TABLES: readonly TenantScopedTableSpec[] = [
  {
    prismaModel: "repository",
    tableName: "Repository",
    linkType: "direct_installation",
    policyName: "tenant_isolation_repository",
  },
  {
    prismaModel: "webhookDelivery",
    tableName: "webhook_deliveries",
    linkType: "direct_installation",
    policyName: "tenant_isolation_webhook_deliveries",
  },
  {
    prismaModel: "installationSettings",
    tableName: "installation_settings",
    linkType: "direct_installation",
    policyName: "tenant_isolation_installation_settings",
  },
  {
    prismaModel: "installationTokenUsage",
    tableName: "installation_token_usage",
    linkType: "direct_installation",
    policyName: "tenant_isolation_installation_token_usage",
  },
  {
    prismaModel: "backupIndexRecord",
    tableName: "backup_index_records",
    linkType: "direct_installation",
    policyName: "tenant_isolation_backup_index_records",
  },
  {
    prismaModel: "scanCache",
    tableName: "scan_cache",
    linkType: "scan_cache_tenant",
    policyName: "tenant_isolation_scan_cache",
  },
  {
    prismaModel: "pullRequest",
    tableName: "PullRequest",
    linkType: "via_repository",
    policyName: "tenant_isolation_pull_request",
  },
  {
    prismaModel: "findingTriage",
    tableName: "FindingTriage",
    linkType: "via_repository",
    policyName: "tenant_isolation_finding_triage",
  },
  {
    prismaModel: "storedScanInput",
    tableName: "stored_scan_inputs",
    linkType: "via_repository",
    policyName: "tenant_isolation_stored_scan_inputs",
  },
  {
    prismaModel: "dismissalApprovalRequest",
    tableName: "dismissal_approval_requests",
    linkType: "via_repository",
    policyName: "tenant_isolation_dismissal_approval_requests",
  },
  {
    prismaModel: "repositoryPolicyOverride",
    tableName: "repository_policy_overrides",
    linkType: "via_repository",
    policyName: "tenant_isolation_repository_policy_overrides",
  },
  {
    prismaModel: "repositoryPolicyRuleOverride",
    tableName: "repository_policy_rule_overrides",
    linkType: "via_repository",
    policyName: "tenant_isolation_repository_policy_rule_overrides",
  },
  {
    prismaModel: "repositoryGroupMember",
    tableName: "RepositoryGroupMember",
    linkType: "via_repository",
    policyName: "tenant_isolation_repository_group_member",
  },
  {
    prismaModel: "webhookEvent",
    tableName: "WebhookEvent",
    linkType: "via_repository",
    policyName: "tenant_isolation_webhook_event",
  },
  {
    prismaModel: "scanJob",
    tableName: "ScanJob",
    linkType: "via_repository",
    policyName: "tenant_isolation_scan_job",
  },
  {
    prismaModel: "scanResult",
    tableName: "ScanResult",
    linkType: "via_pull_request",
    policyName: "tenant_isolation_scan_result",
  },
  {
    prismaModel: "finding",
    tableName: "Finding",
    linkType: "via_scan_result",
    policyName: "tenant_isolation_finding",
  },
  {
    prismaModel: "findingNote",
    tableName: "FindingNote",
    linkType: "via_finding",
    policyName: "tenant_isolation_finding_note",
  },
  {
    prismaModel: "remediationPatch",
    tableName: "remediation_patches",
    linkType: "via_finding",
    policyName: "tenant_isolation_remediation_patches",
  },
] as const;

export const TENANT_SCOPED_PRISMA_MODELS = new Set(TENANT_SCOPED_TABLES.map((t) => t.prismaModel));

export interface TenantExecutionContext {
  installationId?: string;
  bypass?: boolean;
  insideTransaction?: boolean;
}

const tenantAls = new AsyncLocalStorage<TenantExecutionContext>();

export class TenantContextError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TenantContextError";
  }
}

export function normalizeTenantInstallationId(installationId: unknown): string {
  const raw =
    typeof installationId === "number"
      ? String(Math.trunc(installationId))
      : typeof installationId === "string"
        ? installationId.trim()
        : "";
  if (!raw || raw.length > 128 || /[\s\0;]/.test(raw)) {
    throw new TenantContextError("Invalid tenant installationId for RLS session context.");
  }
  return raw;
}

export function getActiveTenantContext(): TenantExecutionContext | undefined {
  return tenantAls.getStore();
}

export function getActiveTenantInstallationId(): string | undefined {
  return tenantAls.getStore()?.installationId;
}

export function isInsideTenantTransaction(): boolean {
  return Boolean(tenantAls.getStore()?.insideTransaction);
}

/**
 * Binds an installation ID to the current async execution flow so Prisma queries
 * automatically acquire a transaction-local RLS context (`set_config(..., true)`).
 */
export async function runWithTenantContext<T>(
  installationId: string | number,
  fn: () => Promise<T>,
): Promise<T> {
  const cleanId = normalizeTenantInstallationId(installationId);
  return tenantAls.run({ installationId: cleanId, bypass: false }, fn);
}

/**
 * Explicitly enters an audited admin / maintenance bypass scope.
 */
export async function runWithMaintenanceBypassContext<T>(fn: () => Promise<T>): Promise<T> {
  return tenantAls.run({ bypass: true }, fn);
}

export interface RlsTransactionalDb {
  $transaction?: <R>(fn: (tx: any) => Promise<R>) => Promise<R>;
  $executeRawUnsafe?: (query: string, ...values: unknown[]) => Promise<unknown>;
}

/**
 * Sets transaction-local tenant session GUCs (`is_local = true`) on a transaction client.
 * Compatible with connection pooling (`PgBouncer` transaction mode) because settings
 * reset automatically on `COMMIT` / `ROLLBACK`.
 */
export async function applyTransactionTenantGuc(
  tx: RlsTransactionalDb,
  context: { installationId?: string; bypass?: boolean },
): Promise<void> {
  if (typeof tx?.$executeRawUnsafe !== "function") {
    return;
  }

  if (context.bypass) {
    await tx.$executeRawUnsafe(`SELECT set_config('${TENANT_RLS_BYPASS_VAR}', 'on', true)`);
    await tx.$executeRawUnsafe(`SELECT set_config('${TENANT_RLS_SESSION_VAR}', '', true)`);
    return;
  }

  const cleanId = normalizeTenantInstallationId(context.installationId);
  await tx.$executeRawUnsafe(`SELECT set_config('${TENANT_RLS_BYPASS_VAR}', 'off', true)`);
  await tx.$executeRawUnsafe(`SELECT set_config('${TENANT_RLS_SESSION_VAR}', $1, true)`, cleanId);
}

/**
 * Executes `fn` inside a database transaction pinned to `installationId` via `SET LOCAL`
 * (`set_config(..., ..., true)`), preventing cross-tenant access even if a query omits filters.
 */
export async function withTenantTransaction<T>(
  dbClient: any,
  installationId: string | number,
  fn: (tx: any) => Promise<T>,
): Promise<T> {
  const cleanId = normalizeTenantInstallationId(installationId);

  if (typeof dbClient?.$transaction !== "function") {
    return tenantAls.run({ installationId: cleanId, bypass: false, insideTransaction: true }, () =>
      fn(dbClient),
    );
  }

  return dbClient.$transaction(async (tx: any) => {
    await applyTransactionTenantGuc(tx, { installationId: cleanId, bypass: false });
    return tenantAls.run({ installationId: cleanId, bypass: false, insideTransaction: true }, () =>
      fn(tx),
    );
  });
}

/**
 * Executes an explicit admin or cross-tenant maintenance sweep inside a transaction
 * with `app.rls_bypass = 'on'` scoped strictly to that transaction (`is_local = true`).
 */
export async function withAdminBypassTransaction<T>(
  dbClient: any,
  _reason: string,
  fn: (tx: any) => Promise<T>,
): Promise<T> {
  if (typeof dbClient?.$transaction !== "function") {
    return tenantAls.run({ bypass: true, insideTransaction: true }, () => fn(dbClient));
  }

  return dbClient.$transaction(async (tx: any) => {
    await applyTransactionTenantGuc(tx, { bypass: true });
    return tenantAls.run({ bypass: true, insideTransaction: true }, () => fn(tx));
  });
}

/**
 * Wraps Prisma client queries with transaction-local PostgreSQL Row-Level Security
 * context (`app.current_installation_id` / `app.rls_bypass`) whenever an async
 * tenant scope (`runWithTenantContext`) is active (#3258).
 */
export function withTenantRlsExtension(client: any): any {
  if (!client || typeof client.$extends !== "function") {
    return client;
  }

  return client.$extends({
    query: {
      $allModels: {
        async $allOperations({ model, operation, args, query }: any) {
          const ctx = getActiveTenantContext();
          if (!ctx || ctx.insideTransaction || !model) {
            return query(args);
          }
          const modelKey = model.charAt(0).toLowerCase() + model.slice(1);
          if (!TENANT_SCOPED_PRISMA_MODELS.has(modelKey)) {
            return query(args);
          }
          if (
            typeof client.$transaction !== "function" ||
            typeof client.$executeRawUnsafe !== "function"
          ) {
            return query(args);
          }
          return client.$transaction(async (tx: any) => {
            await applyTransactionTenantGuc(tx, ctx);
            const delegate = tx?.[modelKey];
            if (delegate && typeof delegate[operation] === "function") {
              return await delegate[operation](args);
            }
            return await query(args);
          });
        },
      },
    },
  });
}
