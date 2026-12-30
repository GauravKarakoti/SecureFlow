import "server-only";

import { PrismaClient } from "@prisma/client";
import { Pool } from "pg";
import { PrismaPg } from "@prisma/adapter-pg";
import { createLogger, type Logger } from "@/lib/logger";
import {
  MISSING_CONNECTION_STRING_MESSAGE,
  resolveConnectionString,
  resolveMockDb,
  resolvePoolConfig,
  resolvePoolMax,
  type PgPoolConfig,
} from "@/lib/db/pool-config";
import { decryptFinding, decryptFindings, encryptFinding } from "@/lib/security/finding-encryption";
import { withTenantRlsExtension } from "@/lib/db/tenant-rls";

export { withTenantRlsExtension };
import {
  decryptSensitiveFieldSync,
  encryptSensitiveFieldSync,
  isSensitiveEnvelopeEncryptionEnabled,
} from "@/lib/security/sensitive-columns";
import { prepareChainedAuditCreate, prepareChainedAuditCreateMany } from "@/lib/audit/hash-utils";
import { env } from "./env";

const log = createLogger({ context: { component: "prisma" } });

const mockTriageStore = new Map<string, any>();
const mockFindingStore = new Map<string, any>();
const mockNotificationStore = new Map<string, any>();

function getMockNowMs(): number {
  const fixed = process.env.SECUREFLOW_FIXED_CLOCK_ISO;
  if (fixed) {
    const parsed = Date.parse(fixed);
    if (!Number.isNaN(parsed)) return parsed;
  }
  return Date.now();
}

function getMockNow(offsetMs = 0): Date {
  return new Date(getMockNowMs() + offsetMs);
}

function createMockPrismaClient() {
  const mockFn = async (model: string, method: string, args: any[]) => {
    if (model === "findingTriage") {
      if (method === "upsert") {
        const createData = args[0]?.create || {};
        const updateData = args[0]?.update || {};
        const whereData = args[0]?.where?.repositoryId_fingerprint || {};
        const repositoryId = createData.repositoryId || whereData.repositoryId || "repo-1";
        const fingerprint = createData.fingerprint || whereData.fingerprint || "mock-fingerprint-1";
        const merged = { ...createData, ...updateData, repositoryId, fingerprint };
        mockTriageStore.set(`${repositoryId}:${fingerprint}`, merged);
        return {
          id: "triage-1",
          status: merged.status || "OPEN",
          note: merged.note || null,
          ...merged,
        };
      }
      if (method === "findUnique" || method === "findFirst") {
        const repoFingerprint = args[0]?.where?.repositoryId_fingerprint;
        if (repoFingerprint) {
          const key = `${repoFingerprint.repositoryId}:${repoFingerprint.fingerprint}`;
          if (mockTriageStore.has(key)) {
            return mockTriageStore.get(key);
          }
        }
        const findingId = args[0]?.where?.findingId || args[0]?.where?.id;
        if (findingId && mockTriageStore.has(findingId)) {
          return mockTriageStore.get(findingId);
        }
        return null;
      }
      if (method === "findMany") {
        return Array.from(mockTriageStore.values()).map((v) => ({
          repositoryId: v.repositoryId || "repo-1",
          fingerprint: v.fingerprint || "mock-fingerprint-1",
          status: v.status || "OPEN",
          note: v.note || null,
          expiresAt: v.expiresAt || null,
        }));
      }
    }
    if (model === "notification") {
      if (method === "create") {
        const data = args[0]?.data || {};
        const id = data.id || `notif-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`;
        const record = { id, createdAt: new Date(), updatedAt: new Date(), readAt: null, ...data };
        mockNotificationStore.set(id, record);
        return record;
      }
      if (method === "findUnique" || method === "findFirst") {
        const id = args[0]?.where?.id;
        if (id && mockNotificationStore.has(id)) {
          return mockNotificationStore.get(id);
        }
        return null;
      }
      if (method === "findMany") {
        const userId = args[0]?.where?.userId;
        const unreadOnly = args[0]?.where?.readAt === null;
        let list = Array.from(mockNotificationStore.values());
        if (userId) list = list.filter((n) => n.userId === userId);
        if (unreadOnly) list = list.filter((n) => n.readAt === null);
        list.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
        const skip = args[0]?.skip || 0;
        const take = args[0]?.take || list.length;
        return list.slice(skip, skip + take);
      }
      if (method === "count") {
        const userId = args[0]?.where?.userId;
        const unreadOnly = args[0]?.where?.readAt === null;
        let list = Array.from(mockNotificationStore.values());
        if (userId) list = list.filter((n) => n.userId === userId);
        if (unreadOnly) list = list.filter((n) => n.readAt === null);
        return list.length;
      }
      if (method === "update") {
        const id = args[0]?.where?.id;
        const data = args[0]?.data || {};
        if (id && mockNotificationStore.has(id)) {
          const current = mockNotificationStore.get(id);
          const updated = { ...current, ...data, updatedAt: new Date() };
          mockNotificationStore.set(id, updated);
          return updated;
        }
        return null;
      }
      if (method === "updateMany") {
        const userId = args[0]?.where?.userId;
        const data = args[0]?.data || {};
        let count = 0;
        for (const [id, notif] of mockNotificationStore.entries()) {
          if (!userId || notif.userId === userId) {
            mockNotificationStore.set(id, { ...notif, ...data, updatedAt: new Date() });
            count++;
          }
        }
        return { count };
      }
      if (method === "delete") {
        const id = args[0]?.where?.id;
        if (id) mockNotificationStore.delete(id);
        return { id };
      }
    }
    if (model === "user") {
      if (method === "count") {
        const rolesFilter = args[0]?.where?.roles;
        if (rolesFilter) {
          const roleName = rolesFilter.some?.role?.name;
          if (roleName === "ADMIN") return 1;
          if (roleName === "USER") return 2;
        }
        return 3;
      }
      if (method === "findMany") {
        return [
          {
            id: "mock-admin-id",
            name: "Mock Admin",
            email: "admin@secureflow.test",
            codename: "Professor",
            image: null,
            roles: [{ role: { name: "ADMIN" } }],
            organizationMembership: { role: "OWNER" },
            _count: { repositories: 2 },
            createdAt: getMockNow(),
          },
          {
            id: "user-2",
            name: "Rio Developer",
            email: "rio@secureflow.test",
            codename: "Rio",
            image: null,
            roles: [{ role: { name: "USER" } }],
            organizationMembership: { role: "OWNER" },
            _count: { repositories: 1 },
            createdAt: getMockNow(-1000 * 3600 * 24),
          },
        ];
      }
      if (method === "findUnique") {
        const id = args[0]?.where?.id || "mock-admin-id";
        const isAdmin = id === "mock-admin-id";
        return {
          id,
          name: isAdmin ? "Mock Admin" : "Rio Developer",
          email: isAdmin ? "admin@secureflow.test" : "rio@secureflow.test",
          codename: isAdmin ? "Professor" : "Rio",
          roles: [{ role: { name: isAdmin ? "ADMIN" : "USER" } }],
          organizationMembership: { role: "OWNER" },
        };
      }
      if (method === "delete") {
        return { id: args[0]?.where?.id };
      }
    }

    if (model === "pullRequest") {
      if (method === "count") return 12;
      if (method === "findMany") {
        return [
          {
            id: "pr-1",
            githubId: BigInt(1001),
            prNumber: 42,
            title: "Mock PR: Fix SQL Injection",
            state: "open",
            status: "PASS",
            authorLogin: "tokyo_coder",
            authorAvatarUrl:
              "https://images.unsplash.com/photo-1535713875002-d1d0cf377fde?auto=format&fit=crop&w=80&h=80&q=80",
            repositoryId: "repo-1",
            createdAt: getMockNow(),
            repository: {
              id: "repo-1",
              githubId: BigInt(123456),
              fullName: "mock-owner/mock-repo",
              owner: "mock-owner",
            },
          },
        ];
      }
      if (method === "groupBy") {
        return [
          { authorLogin: "tokyo_coder", _count: { _all: 12 } },
          { authorLogin: "denver_dev", _count: { _all: 8 } },
          { authorLogin: "helsinki_sec", _count: { _all: 5 } },
        ];
      }
      if (method === "findFirst") {
        return {
          authorAvatarUrl:
            "https://images.unsplash.com/photo-1535713875002-d1d0cf377fde?auto=format&fit=crop&w=80&h=80&q=80",
        };
      }
    }

    if (model === "auditLog") {
      const mockLogs = [
        {
          id: "log-1",
          userId: "mock-admin-id",
          action: "UPDATE_ROLE",
          resource: "user:user-2",
          decision: "ALLOW",
          metadata: { role: "ADMIN" },
          timestamp: getMockNow(),
        },
        {
          id: "log-2",
          userId: "mock-admin-id",
          action: "DELETE_USER",
          resource: "user:user-3",
          decision: "ALLOW",
          metadata: {},
          timestamp: getMockNow(-1000 * 60 * 5),
        },
      ];
      const where = args[0]?.where || {};
      const filteredLogs = mockLogs.filter((log) => {
        if (where.action && log.action !== where.action) return false;
        if (where.userId && log.userId !== where.userId) return false;
        if (Array.isArray(where.OR)) {
          const matches = where.OR.some((condition: any) => {
            const [field, filter] = Object.entries(condition)[0] || [];
            const value = field ? String((log as any)[field] ?? "").toLowerCase() : "";
            return value.includes(String((filter as any)?.contains ?? "").toLowerCase());
          });
          if (!matches) return false;
        }
        return true;
      });
      if (method === "count") return filteredLogs.length;
      if (method === "findMany") {
        if (args[0]?.select?.action && Object.keys(args[0]?.select || {}).length === 1) {
          return [{ action: "UPDATE_ROLE" }, { action: "DELETE_USER" }, { action: "ADD_REPO" }];
        }
        return filteredLogs;
      }
      if (method === "groupBy") {
        return [
          { action: "UPDATE_ROLE", _count: { _all: 5 } },
          { action: "DELETE_USER", _count: { _all: 3 } },
        ];
      }
      if (method === "create") {
        return args[0]?.data || {};
      }
    }

    if (model === "scanResult") {
      if (method === "count") return 25;
      if (method === "findMany") {
        return [
          {
            createdAt: getMockNow(),
            findings: [],
            riskScore: 10,
            policyDecision: "PASS",
          },
          {
            createdAt: getMockNow(-1000 * 3600 * 24),
            findings: [],
            riskScore: 15,
            policyDecision: "PASS",
          },
        ];
      }
    }

    if (model === "finding") {
      if (method === "count") {
        const severity = args[0]?.where?.severity;
        if (severity === "CRITICAL") return 1;
        if (severity === "HIGH") return 2;
        if (severity === "MEDIUM") return 4;
        if (severity === "LOW") return 8;
        return 15;
      }

      if (method === "findFirst" || method === "findUnique") {
        const id = args[0]?.where?.id;
        const requestedUserId =
          args[0]?.where?.scanResult?.pullRequest?.repository?.userId || "mock-admin-id";
        if (id === "finding-2") {
          return {
            id: "finding-2",
            type: "VULNERABILITY",
            severity: "HIGH",
            fileLocation: "package.json",
            lineStart: null,
            lineEnd: null,
            codeSnippet: "Dependency: lodash@4.17.20\nPatched: 4.17.21",
            explanation: "A dependency with a known vulnerability was detected.",
            remediation: "Update lodash to version 4.17.21 or higher.",
            promptInjectionSuspected: false,
            fingerprint: "mock-fingerprint-2",
            createdAt: getMockNow(-1000 * 60 * 10),
            scanResult: {
              pullRequest: {
                id: "pr-1",
                prNumber: 42,
                repositoryId: "repo-1",
                repository: {
                  id: "repo-1",
                  fullName: "mock-owner/mock-repo",
                  userId: requestedUserId,
                },
              },
            },
          };
        }
        if (id && id.includes("non-existent")) {
          return null;
        }
        const updatedFinding = mockFindingStore.get(id || "finding-1");
        return {
          id: id || "finding-1",
          type: "SECRET",
          severity: updatedFinding?.severity || "CRITICAL",
          fileLocation: "src/config/secrets.ts",
          lineStart: 10,
          lineEnd: 10,
          codeSnippet: "API_SECRET = 'mock-secret'",
          explanation: "A hardcoded secret was detected.",
          remediation: "Move the secret to a secure environment variable.",
          promptInjectionSuspected: false,
          fingerprint: "mock-fingerprint-1",
          createdAt: getMockNow(),
          scanResult: {
            pullRequest: {
              id: "pr-1",
              prNumber: 42,
              repositoryId: "repo-1",
              repository: {
                id: "repo-1",
                fullName: "mock-owner/mock-repo",
                userId: requestedUserId,
              },
            },
          },
        };
      }

      if (method === "update") {
        const id = args[0]?.where?.id;
        const data = args[0]?.data || {};
        mockFindingStore.set(id, { ...mockFindingStore.get(id), ...data });
        return { id, ...data };
      }

      if (method === "findMany") {
        return [
          {
            id: "finding-1",
            type: "SECRET",
            severity: "CRITICAL",
            fileLocation: "src/config/secrets.ts",
            lineStart: 10,
            lineEnd: 10,
            codeSnippet: "API_SECRET = 'mock-secret'",
            explanation: "A hardcoded secret was detected.",
            remediation: "Move the secret to a secure environment variable.",
            promptInjectionSuspected: false,
            fingerprint: "mock-fingerprint-1",
            createdAt: getMockNow(),
            scanResult: {
              pullRequest: {
                id: "pr-1",
                number: 42,
                repositoryId: "repo-1",
                repository: {
                  id: "repo-1",
                  fullName: "mock-owner/mock-repo",
                },
              },
            },
          },

          {
            id: "finding-2",
            // The shape the SBOM worker stores: FindingType has no dependency
            // member, so a dependency finding is a VULNERABILITY on the
            // manifest with a "Dependency: name@version" snippet.
            type: "VULNERABILITY",
            severity: "HIGH",
            fileLocation: "package.json",
            lineStart: null,
            lineEnd: null,
            codeSnippet: "Dependency: lodash@4.17.20\nPatched: 4.17.21",
            explanation: "A dependency with a known vulnerability was detected.",
            remediation: "Update lodash to version 4.17.21 or higher.",
            promptInjectionSuspected: false,
            fingerprint: "mock-fingerprint-2",
            createdAt: getMockNow(-1000 * 60 * 10),
            scanResult: {
              pullRequest: {
                id: "pr-1",
                number: 42,
                repositoryId: "repo-1",
                repository: {
                  id: "repo-1",
                  fullName: "mock-owner/mock-repo",
                },
              },
            },
          },
        ];
      }
    }
    if (model === "repository") {
      if (method === "count") return 2;
      if (method === "findMany") {
        return [
          {
            id: "repo-1",
            fullName: "mock-owner/mock-repo",
            owner: "mock-owner",
            userId: "mock-admin-id",
            isActive: true,
            publicBadgeEnabled: true,
            codeScanningEnabled: false,
            codeScanningWarning: null,
            createdAt: new Date("2026-01-01T00:00:00.000Z"),
            pullRequests: [{ status: "OPEN", scans: [] }],
          },
        ];
      }
      if (method === "upsert") {
        return {
          id: "repo-1",
          githubId: args[0]?.create?.githubId || BigInt(123456),
          fullName: args[0]?.create?.fullName || "mock-owner/mock-repo",
          owner: args[0]?.create?.owner || "mock-owner",
          userId: args[0]?.create?.userId || "mock-admin-id",
        };
      }
    }

    if (model === "policyTemplate") {
      if (method === "findMany") {
        return [
          {
            id: "policy-1",
            name: "Strict Secret Detection",
            description: "Blocks pull requests containing unmasked API keys or secrets.",
            severity: "CRITICAL",
            action: "BLOCK",
            rules: [],
            isDefault: true,
            complianceTags: ["SOC2", "PCI-DSS"],
            createdAt: new Date("2026-01-01T00:00:00.000Z"),
          },
          {
            id: "policy-2",
            name: "Vulnerability Scanning",
            description: "Requires review for high and critical CVEs in dependencies.",
            severity: "HIGH",
            action: "REVIEW REQUIRED",
            rules: [],
            isDefault: false,
            complianceTags: ["OWASP"],
            createdAt: new Date("2026-01-01T00:00:00.000Z"),
          },
        ];
      }
    }

    if (model === "userPolicyToggle") {
      if (method === "findMany") {
        return [
          {
            id: "toggle-1",
            userId: "mock-admin-id",
            policyTemplateId: "policy-1",
            isActive: true,
          },
        ];
      }
    }

    if (model === "apiToken") {
      if (method === "findMany") {
        return [
          {
            id: "token-1",
            name: "CI Automation Token",
            tokenPrefix: "sf_live_abc1",
            scopes: ["scans:read", "findings:read"],
            expiresAt: new Date("2026-12-31T00:00:00.000Z"),
            lastUsedAt: new Date("2026-01-15T00:00:00.000Z"),
            createdAt: new Date("2026-01-01T00:00:00.000Z"),
          },
        ];
      }
    }

    if (model === "outboundWebhook") {
      if (method === "findMany") {
        return [
          {
            id: "wh-1",
            url: "https://api.secureflow.test/events",
            events: ["scan.completed", "scan.blocked"],
            isActive: true,
            createdAt: new Date("2026-01-01T00:00:00.000Z"),
            _count: { deliveries: 3 },
          },
        ];
      }
    }

    if (model === "role") {
      if (method === "upsert") {
        return { id: "role-1", name: args[0]?.create?.name || "ADMIN" };
      }
    }

    if (model === "userRole") {
      if (method === "deleteMany") return { count: 1 };
      if (method === "create") return { id: "ur-1", ...args[0]?.data };
    }

    if (model === "organizationMember") {
      if (method === "findUnique") {
        const userId = args[0]?.where?.userId || "mock-admin-id";
        return { id: `orgm_${userId}`, userId, organizationSlug: "default", role: "OWNER" };
      }
      if (method === "count") return 2;
      if (method === "upsert") {
        return {
          id: `orgm_${args[0]?.where?.userId || "mock"}`,
          organizationSlug: "default",
          ...(args[0]?.create || args[0]?.update || {}),
        };
      }
      if (method === "findMany") {
        return [
          { id: "orgm_mock-admin-id", userId: "mock-admin-id", role: "OWNER" },
          { id: "orgm_user-2", userId: "user-2", role: "OWNER" },
        ];
      }
    }

    if (model === "scanJob") {
      if (method === "findFirst" || method === "findUnique") return null;
      if (method === "findMany") return [];
      if (method === "create") {
        const data = args[0]?.data || {};
        return {
          id: data.id || `scanjob-${Date.now()}`,
          status: data.status || "PENDING",
          attempts: data.attempts ?? 0,
          maxAttempts: data.maxAttempts ?? 3,
          createdAt: new Date(),
          updatedAt: new Date(),
          ...data,
        };
      }
      if (method === "updateMany") return { count: 1 };
      if (method === "update") return { id: args[0]?.where?.id || "scanjob-1", ...args[0]?.data };
    }

    // Generic fallback responses
    if (method === "count") return 0;
    if (method === "aggregate")
      return { _avg: { riskScore: 0 }, _count: 0, _sum: { riskScore: 0 } };
    if (method?.startsWith("findMany") || method === "groupBy") return [];
    if (method === "deleteMany") return { count: 0 };
    return { id: "mock-id" };
  };

  const handler = {
    get(target: any, prop: string): any {
      if (prop === "$transaction") {
        return async (operation: any) =>
          typeof operation === "function"
            ? operation(new Proxy({}, handler))
            : Promise.all(operation);
      }
      if (prop === "then" || prop === "$extends") return undefined;

      return new Proxy(() => {}, {
        apply(targetApply, thisArg, argumentsList) {
          return mockFn(prop, "", argumentsList);
        },
        get(targetGet, propGet) {
          if (propGet === "then") return undefined;
          return new Proxy(() => {}, {
            apply(targetSubApply, thisArgSub, argumentsListSub) {
              return mockFn(prop, propGet as string, argumentsListSub);
            },
          });
        },
      });
    },
  };

  return new Proxy({}, handler);
}

/**
 * The database connection string, preferring a pooler when one is configured.
 *
 * The old implementation had a production-only branch returning
 * `DATABASE_POOL_URL` above a line that already preferred `DATABASE_POOL_URL`
 * unconditionally, so the branch could never change the answer. Resolution now
 * lives in `@/lib/db/pool-config` where it is pure and tested; this signature is
 * kept for the existing callers.
 */
export function getDatabaseConnectionString(): string | undefined {
  return resolveConnectionString() ?? undefined;
}

export function getPgPoolConfig(overrideConnectionString?: string): PgPoolConfig {
  const { config } = resolvePoolConfig({
    ...env,
    NODE_ENV: env.NODE_ENV as "development" | "production" | "test",
  });
  const { warning } = resolvePoolMax();

  if (warning) log.warn(warning);

  return overrideConnectionString
    ? { ...config, connectionString: overrideConnectionString }
    : config;
}

/**
 * Make an unconfigured pool fail with the reason it is unconfigured.
 *
 * `new Pool({ connectionString: undefined })` does not fail. libpq semantics
 * take over, it tries the local Unix socket as `$USER`, and the deployment
 * eventually reports `role "nextjs" does not exist` — an error about the wrong
 * thing entirely.
 *
 * Overriding the two entry points rather than throwing at construction is
 * deliberate. This module is imported during `next build`, which runs no
 * queries and has no database; failing the build over a connection that is
 * never opened would trade one misleading error for another. The first real
 * query is where the fault actually matters, and that is where it now says so.
 */
function guardUnconfiguredPool(pool: Pool): Pool {
  const refuse = async (): Promise<never> => {
    throw new Error(MISSING_CONNECTION_STRING_MESSAGE);
  };

  pool.connect = refuse as unknown as Pool["connect"];
  pool.query = refuse as unknown as Pool["query"];

  return pool;
}

/**
 * Create the pool and attach the error listener it was missing.
 *
 * `pg.Pool` emits `'error'` when a client sitting **idle in the pool** hits a
 * network-level failure: a Postgres restart, a PgBouncer recycle, an
 * idle-timeout RST from a managed provider. That event is not tied to any
 * in-flight query, so no `try/catch` in the application can see it — and `Pool`
 * is an `EventEmitter`, so an `'error'` with no listener is re-thrown as an
 * uncaught exception and takes the process down.
 *
 * This is the first paragraph of the node-postgres pooling documentation and it
 * was the one thing missing here. The pool discards the failed client and
 * carries on; all this listener has to do is exist, and say what happened.
 */
function createPool(): Pool {
  const { config, unconfigured, warnings } = resolvePoolConfig();

  for (const warning of warnings) log.warn(warning);

  const pool = new Pool(config);

  pool.on("error", (error: Error) => {
    log.error("Idle Postgres client errored; the pool will discard it", { error });
  });

  return unconfigured ? guardUnconfiguredPool(pool) : pool;
}

/**
 * Development Query Logging and Process-Wide Repeated-Query Detection
 *
 * NOTE: The repeated-query tracker operates process-wide across all incoming
 * requests on the PrismaClient singleton without request/route context.
 * A repeated query pattern indicates high-frequency identical SQL execution,
 * but does not definitively prove request-level N+1 correlation.
 */

export const DEFAULT_SLOW_QUERY_THRESHOLD_MS = 100;
export const DEFAULT_REPEATED_QUERY_WINDOW_MS = 2000;
export const DEFAULT_REPEATED_QUERY_THRESHOLD = 3;
export const MAX_TRACKED_QUERIES = 200;

export interface PrismaQueryEvent {
  query: string;
  params?: string;
  duration: number;
  timestamp?: Date;
}

export function shouldLogQueries(env: Record<string, string | undefined> = process.env): boolean {
  if (env.NODE_ENV !== "development") return false;
  if (env.PRISMA_LOG_QUERIES === "false") return false;
  return true;
}

export function resolveSlowQueryThreshold(
  env: Record<string, string | undefined> = process.env,
): number {
  const custom = Number(env.SLOW_QUERY_THRESHOLD_MS);
  return Number.isFinite(custom) && custom > 0 ? custom : DEFAULT_SLOW_QUERY_THRESHOLD_MS;
}

export function normalizeQuery(query: string): string {
  return query.trim().replace(/\s+/g, " ");
}

export interface QueryExecutionEntry {
  timestamps: number[];
  hasWarned: boolean;
}

export interface RecentQueryTracker {
  recordQuery(query: string, now?: number): { count: number; isRepeated: boolean };
  clear(): void;
  size(): number;
}

export function createRecentQueryTracker(
  options: {
    windowMs?: number;
    threshold?: number;
    maxEntries?: number;
  } = {},
): RecentQueryTracker {
  const windowMs = options.windowMs ?? DEFAULT_REPEATED_QUERY_WINDOW_MS;
  const threshold = options.threshold ?? DEFAULT_REPEATED_QUERY_THRESHOLD;
  const maxEntries = options.maxEntries ?? MAX_TRACKED_QUERIES;

  // Map: normalizedQuery -> QueryExecutionEntry
  const executions = new Map<string, QueryExecutionEntry>();

  return {
    recordQuery(query: string, now: number = Date.now()): { count: number; isRepeated: boolean } {
      const key = normalizeQuery(query);
      const cutoff = now - windowMs;

      let entry = executions.get(key);
      if (!entry) {
        // Enforce maxEntries to prevent unbounded memory growth in long-running dev sessions
        if (executions.size >= maxEntries) {
          const firstKey = executions.keys().next().value;
          if (firstKey) executions.delete(firstKey);
        }
        entry = { timestamps: [], hasWarned: false };
        executions.set(key, entry);
      }

      // Filter out timestamps outside the sliding window
      const recent = entry.timestamps.filter((t) => t >= cutoff);

      // If all previous executions aged out of the sliding window, reset hasWarned
      // so a new repetition sequence can trigger another warning.
      if (recent.length === 0) {
        entry.hasWarned = false;
      }

      recent.push(now);
      entry.timestamps = recent;

      const count = recent.length;
      let isRepeated = false;

      // Emit warning ONLY when the repetition threshold is crossed for this window,
      // and suppress further warnings for the same query while in this window.
      if (count >= threshold && !entry.hasWarned) {
        isRepeated = true;
        entry.hasWarned = true;
      }

      return {
        count,
        isRepeated,
      };
    },
    clear(): void {
      executions.clear();
    },
    size(): number {
      return executions.size;
    },
  };
}

export interface QueryLogContext {
  slowThresholdMs: number;
  tracker: RecentQueryTracker;
  logger: Logger;
}

export function handlePrismaQueryEvent(
  event: PrismaQueryEvent,
  context: QueryLogContext,
  now: number = Date.now(),
): void {
  const { slowThresholdMs, tracker, logger } = context;
  const duration = event.duration;
  const isSlow = duration >= slowThresholdMs;
  const { count, isRepeated } = tracker.recordQuery(event.query, now);

  const meta: Record<string, unknown> = {
    query: event.query,
    durationMs: duration,
  };

  if (isRepeated) {
    logger.warn(
      `Repeated query detected (process-wide ${count}x in ${DEFAULT_REPEATED_QUERY_WINDOW_MS}ms): ${duration}ms`,
      {
        ...meta,
        repeatedCount: count,
        scope: "process-wide",
      },
    );
  } else if (isSlow) {
    logger.warn(`Slow query detected: ${duration}ms (threshold: ${slowThresholdMs}ms)`, meta);
  } else {
    logger.debug(`Prisma query (${duration}ms)`, meta);
  }
}

function transformRecordSensitiveFields(
  record: any,
  fields: readonly string[],
  mode: "encrypt" | "decrypt",
): any {
  if (!record || typeof record !== "object") return record;
  if (mode === "encrypt" && !isSensitiveEnvelopeEncryptionEnabled()) return record;

  let next: Record<string, unknown> | null = null;
  for (const field of fields) {
    const val = record[field];
    if (typeof val !== "string" || val === "") continue;
    const transformed =
      mode === "encrypt" ? encryptSensitiveFieldSync(val) : decryptSensitiveFieldSync(val);
    if (transformed !== val) {
      const target: Record<string, unknown> = next ?? { ...(record as Record<string, unknown>) };
      target[field] = transformed;
      next = target;
    }
  }
  return next ?? record;
}

function buildSensitiveModelQueryHooks(fields: readonly string[]) {
  return {
    async findUnique({ args, query }: any) {
      return transformRecordSensitiveFields(await query(args), fields, "decrypt");
    },
    async findFirst({ args, query }: any) {
      return transformRecordSensitiveFields(await query(args), fields, "decrypt");
    },
    async findMany({ args, query }: any) {
      const res = await query(args);
      return Array.isArray(res)
        ? res.map((row: any) => transformRecordSensitiveFields(row, fields, "decrypt"))
        : res;
    },
    async create({ args, query }: any) {
      if (args?.data) {
        args.data = transformRecordSensitiveFields(args.data, fields, "encrypt");
      }
      return transformRecordSensitiveFields(await query(args), fields, "decrypt");
    },
    async createMany({ args, query }: any) {
      if (Array.isArray(args?.data)) {
        args.data = args.data.map((d: any) => transformRecordSensitiveFields(d, fields, "encrypt"));
      }
      return query(args);
    },
    async update({ args, query }: any) {
      if (args?.data) {
        args.data = transformRecordSensitiveFields(args.data, fields, "encrypt");
      }
      return transformRecordSensitiveFields(await query(args), fields, "decrypt");
    },
    async upsert({ args, query }: any) {
      if (args?.create) {
        args.create = transformRecordSensitiveFields(args.create, fields, "encrypt");
      }
      if (args?.update) {
        args.update = transformRecordSensitiveFields(args.update, fields, "encrypt");
      }
      return transformRecordSensitiveFields(await query(args), fields, "decrypt");
    },
  };
}

/**
 * Extends the Prisma Client to transparently encrypt sensitive finding snippets,
 * installation/OAuth tokens, and notification webhooks on write and decrypt on read (#2016, #3259).
 */
export function withFindingEncryption(client: any): any {
  if (!client || typeof client.$extends !== "function") {
    return client;
  }

  return client.$extends({
    query: {
      account: buildSensitiveModelQueryHooks(["access_token", "refresh_token", "id_token"]),
      user: buildSensitiveModelQueryHooks(["slackWebhookUrl", "chatWebhookUrl", "teamsWebhookUrl"]),
      outboundWebhook: buildSensitiveModelQueryHooks(["secret"]),
      finding: {
        async findUnique({ args, query }: any) {
          const res = await query(args);
          return res ? decryptFinding(res) : res;
        },
        async findFirst({ args, query }: any) {
          const res = await query(args);
          return res ? decryptFinding(res) : res;
        },
        async findMany({ args, query }: any) {
          const res = await query(args);
          return Array.isArray(res) ? decryptFindings(res) : res;
        },
        async create({ args, query }: any) {
          if (args?.data) {
            args.data = encryptFinding(args.data);
          }
          const res = await query(args);
          return res ? decryptFinding(res) : res;
        },
        async createMany({ args, query }: any) {
          if (Array.isArray(args?.data)) {
            args.data = args.data.map((d: any) => encryptFinding(d));
          }
          return query(args);
        },
        async update({ args, query }: any) {
          if (args?.data) {
            args.data = encryptFinding(args.data);
          }
          const res = await query(args);
          return res ? decryptFinding(res) : res;
        },
      },
      auditLog: {
        async create({ args, query }: any) {
          if (args?.data && !args.data.entryHash) {
            args.data = await prepareChainedAuditCreate(client, args.data);
          }
          return query(args);
        },
        async createMany({ args, query }: any) {
          if (Array.isArray(args?.data)) {
            args.data = await prepareChainedAuditCreateMany(client, args.data);
          }
          return query(args);
        },
      },
      scanResult: {
        async findUnique({ args, query }: any) {
          const res = await query(args);
          if (res && Array.isArray(res.findings)) {
            res.findings = decryptFindings(res.findings);
          }
          return res;
        },
        async findFirst({ args, query }: any) {
          const res = await query(args);
          if (res && Array.isArray(res.findings)) {
            res.findings = decryptFindings(res.findings);
          }
          return res;
        },
        async findMany({ args, query }: any) {
          const res = await query(args);
          if (Array.isArray(res)) {
            for (const item of res) {
              if (item && Array.isArray(item.findings)) {
                item.findings = decryptFindings(item.findings);
              }
            }
          }
          return res;
        },
      },
    },
  });
}

const prismaClientSingleton = () => {
  const mockDb = resolveMockDb();

  if (mockDb.requested && !mockDb.allowed) {
    // Refused rather than warned: the mock answers `user.findUnique` with a
    // hardcoded ADMIN, so a deployment running on it is not degraded, it is
    // lying about who is signed in.
    log.error(mockDb.refusal ?? "NEXT_PUBLIC_MOCK_DB refused.");
    throw new Error(mockDb.refusal);
  }

  if (mockDb.allowed) {
    log.warn("Using the in-memory mock database. Every response below is fabricated.");
    return withFindingEncryption(createMockPrismaClient()) as any;
  }

  // 1. Initialize a connection pool using the standard pg driver, with the
  //    serverless pooling config and — new — an 'error' listener, without which
  //    an idle-client failure is an uncaught exception (#688).
  const pool = createPool();

  // 2. Wrap the pool in the Prisma pg adapter
  const adapter = new PrismaPg(pool);

  // 3. Configure logging for development vs production
  const loggingEnabled = shouldLogQueries();

  const clientOptions: Record<string, unknown> = {
    adapter,
    log: loggingEnabled
      ? [
          { emit: "event", level: "query" },
          { emit: "event", level: "warn" },
          { emit: "event", level: "error" },
        ]
      : [{ emit: "event", level: "error" }],
  };

  // 4. Pass options to the Prisma Client constructor
  const client = new PrismaClient(clientOptions as any);

  // 5. Register event listeners: query/warn in dev, and route error events through
  // the application logger in all environments so they pass through redaction.
  if (typeof (client as any).$on === "function") {
    if (loggingEnabled) {
      const slowThresholdMs = resolveSlowQueryThreshold();
      const tracker = createRecentQueryTracker();

      (client as any).$on("query", (e: PrismaQueryEvent) => {
        handlePrismaQueryEvent(e, {
          slowThresholdMs,
          tracker,
          logger: log,
        });
      });

      (client as any).$on("warn", (e: { message: string }) => {
        log.warn(e.message);
      });
    }

    (client as any).$on("error", (e: { message: string }) => {
      log.error(e.message);
    });
  }

  return withFindingEncryption(withTenantRlsExtension(client));
};

declare const globalThis: {
  prismaGlobal: ReturnType<typeof prismaClientSingleton> | undefined;
} & typeof global;

const prisma = globalThis.prismaGlobal ?? prismaClientSingleton();
// Cache the shared PrismaClient instance in both development and production
// runtimes so serverless warm starts and module reloads reuse one pool (#2914).
globalThis.prismaGlobal = prisma;

export default prisma;
