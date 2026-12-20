import { expect, vi } from "vitest";
try {
  const matchers = await import("@testing-library/jest-dom/matchers");
  expect.extend(matchers.default || matchers);
} catch {
  // @testing-library/jest-dom not installed in this environment
}

// ArmorIQ no longer ships a fallback proof-signing key. Tests that exercise
// signing need a non-production key, just like a real deployment does.
process.env.ARMORIQ_PROOF_SIGNING_KEY ??= "test-armoriq-proof-signing-key";

// Stub @/lib/prisma so tests never open a real DB connection while preserving helper utilities.
// NOTE: We do NOT use importOriginal() here because it triggers loading the real @/lib/prisma
// module which cascades into @prisma/client → next-auth internals → trying to read next.config,
// causing "Cannot read properties of undefined (reading 'config')" in all test files.
vi.mock("@/lib/prisma", () => ({
  default: {
    user: { count: vi.fn(), findUnique: vi.fn(), findMany: vi.fn(async () => []), create: vi.fn() },
    session: {
      findUnique: vi.fn(async () => null),
      findMany: vi.fn(async () => []),
      create: vi.fn(async (args: any) => ({
        sessionToken: args?.data?.sessionToken ?? "mock-session-1",
        createdAt: new Date(),
        updatedAt: new Date(),
        lastSeenAt: new Date(),
        revokedAt: null,
        ...args?.data,
      })),
      upsert: vi.fn(async (args: any) => ({ ...args?.create })),
      update: vi.fn(async (args: any) => ({ ...args?.data })),
      updateMany: vi.fn(async () => ({ count: 0 })),
      deleteMany: vi.fn(async () => ({ count: 0 })),
    },
    pullRequest: {
      count: vi.fn(),
      findUnique: vi.fn(),
      findMany: vi.fn(async () => []),
      groupBy: vi.fn(),
    },
    auditLog: { count: vi.fn(), findMany: vi.fn(async () => []), create: vi.fn() },
    auditEventLedger: { findMany: vi.fn(async () => []), create: vi.fn() },
    scanResult: { aggregate: vi.fn(), findMany: vi.fn(async () => []) },
    repository: { findUnique: vi.fn(), findMany: vi.fn(async () => []) },
    repositoryGroup: {
      findUnique: vi.fn(async () => null),
      findFirst: vi.fn(async () => null),
      findMany: vi.fn(async () => []),
      create: vi.fn(async (args: any) => ({ id: "mock-group-1", ...args?.data })),
      update: vi.fn(async (args: any) => ({ id: "mock-group-1", ...args?.data })),
      delete: vi.fn(async () => ({ id: "mock-group-1" })),
    },
    repositoryGroupMember: {
      findMany: vi.fn(async () => []),
      createMany: vi.fn(async () => ({ count: 0 })),
      deleteMany: vi.fn(async () => ({ count: 0 })),
    },
    finding: { findFirst: vi.fn(), findMany: vi.fn(async () => []), update: vi.fn() },
    findingTriage: { findMany: vi.fn(async () => []) },
    notification: {
      count: vi.fn(async () => 0),
      findMany: vi.fn(async () => []),
      findUnique: vi.fn(async () => null),
      findFirst: vi.fn(async () => null),
      create: vi.fn(async (args: any) => ({ id: "mock-notif-1", ...args?.data })),
      update: vi.fn(async (args: any) => ({ id: "mock-notif-1", ...args?.data })),
      updateMany: vi.fn(async () => ({ count: 0 })),
      delete: vi.fn(async () => ({ id: "mock-notif-1" })),
    },
    policyTemplate: { findMany: vi.fn(async () => []) },
    userPolicyToggle: { findMany: vi.fn(async () => []) },
    chatAlertChannel: {
      findMany: vi.fn(async () => []),
      findFirst: vi.fn(async () => null),
      create: vi.fn(async () => ({})),
      update: vi.fn(async () => ({})),
      delete: vi.fn(async () => ({})),
    },
    webhookEvent: { findUnique: vi.fn(async () => null), create: vi.fn(async () => ({})) },
    webhookDelivery: {
      count: vi.fn(async () => 0),
      findFirst: vi.fn(async () => null),
      findMany: vi.fn(async () => []),
      create: vi.fn(async () => ({})),
      update: vi.fn(async () => ({})),
      deleteMany: vi.fn(async () => ({ count: 0 })),
      groupBy: vi.fn(async () => []),
    },
    securityEvent: {
      count: vi.fn(async () => 0),
      findFirst: vi.fn(async () => null),
      findMany: vi.fn(async () => []),
      create: vi.fn(async (args: any) => ({ id: "mock-sec-event-1", ...args?.data })),
      deleteMany: vi.fn(async () => ({ count: 0 })),
      groupBy: vi.fn(async () => []),
    },
    dismissalApprovalPolicy: {
      findUnique: vi.fn(async () => null),
      findFirst: vi.fn(async () => null),
      upsert: vi.fn(async (args: any) => ({
        id: "mock-policy-1",
        ...args?.create,
        ...args?.update,
      })),
    },
    dismissalApprovalRequest: {
      findUnique: vi.fn(async () => null),
      findFirst: vi.fn(async () => null),
      findMany: vi.fn(async () => []),
      count: vi.fn(async () => 0),
      create: vi.fn(async (args: any) => ({ id: "mock-approval-1", ...args?.data })),
      update: vi.fn(async (args: any) => ({
        id: args?.where?.id ?? "mock-approval-1",
        ...args?.data,
      })),
      updateMany: vi.fn(async () => ({ count: 0 })),
    },
  },
  getDatabaseConnectionString: vi.fn(() => undefined),
  getPgPoolConfig: vi.fn(() => ({})),
}));

// Activate the manual __mocks__/groq-sdk.ts mock for all test files.
// That file exposes APIConnectionTimeoutError (required by scanner.ts at module level)
// and a shared mockCreate fn that individual tests can configure.
vi.mock("groq-sdk");

// Stub ioredis so tests that import redis.ts don't try to open a real connection.
vi.mock("ioredis", () => {
  class Redis {
    incr = vi.fn(async () => 1);
    expire = vi.fn(async () => 1);
    on = vi.fn();
  }
  return { default: Redis };
});

vi.mock("next-auth", () => ({
  default: vi.fn(() => ({
    handlers: {},
    signIn: vi.fn(),
    signOut: vi.fn(),
    auth: vi.fn(async () => null),
  })),
  useSession: vi.fn(() => ({ data: null, status: "unauthenticated" })),
}));

vi.mock("next-auth/react", () => ({
  default: vi.fn(),
  useSession: vi.fn(() => ({ data: null, status: "unauthenticated" })),
  signOut: vi.fn(),
  signIn: vi.fn(),
  SessionProvider: ({ children }: any) => children,
}));

// Stub @/auth directly so test files that import it get a simple mock.
vi.mock("@/auth", () => ({
  auth: vi.fn(async () => null),
  signIn: vi.fn(),
  signOut: vi.fn(),
}));

// Stub @auth/prisma-adapter to avoid next-auth internals.
vi.mock("@auth/prisma-adapter", () => ({
  PrismaAdapter: vi.fn(() => ({})),
}));

// Stub server-only package
vi.mock("server-only", () => ({}));
