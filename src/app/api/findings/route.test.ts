import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  IDEMPOTENCY_KEY_HEADER,
  IDEMPOTENCY_REPLAYED_HEADER,
  clearIdempotencyMemoryStore,
} from "@/lib/idempotency/idempotency-store";

// ---- Mocks ----
//
// The routes are exercised through their exported handlers rather than through
// the pure helpers alone, because the whole defect was an absent call: a test of
// `loadOwnedRepository` would have passed on the vulnerable route too.

const {
  authMock,
  enqueueScanMock,
  policyTemplateFindMany,
  repositoryFindFirst,
  scanJobFindUnique,
  scanJobStatusMock,
  userPolicyToggleFindMany,
  findingFindMany,
  findingCount,
} = vi.hoisted(() => ({
  authMock: vi.fn(),
  enqueueScanMock: vi.fn(),
  policyTemplateFindMany: vi.fn(),
  repositoryFindFirst: vi.fn(),
  scanJobFindUnique: vi.fn(),
  scanJobStatusMock: vi.fn(),
  userPolicyToggleFindMany: vi.fn(),
  findingFindMany: vi.fn(),
  findingCount: vi.fn(),
}));

vi.mock("@/auth", () => ({ auth: authMock }));

vi.mock("@/lib/prisma", () => ({
  default: {
    policyTemplate: { findMany: policyTemplateFindMany },
    repository: { findFirst: repositoryFindFirst },
    scanJob: { findUnique: scanJobFindUnique },
    userPolicyToggle: { findMany: userPolicyToggleFindMany },
    finding: { findMany: findingFindMany, count: findingCount },
  },
}));

vi.mock("@/lib/queue/scanQueue", () => ({
  enqueueScan: enqueueScanMock,
  getScanJobStatus: scanJobStatusMock,
}));

vi.mock("@/lib/middleware/error-handler", () => {
  class AppError extends Error {
    statusCode: number;
    constructor(msg: string, code = 400) {
      super(msg);
      this.statusCode = code;
    }
  }

  return {
    AppError,
    withErrorHandler:
      (fn: (...args: unknown[]) => unknown) =>
      async (...args: unknown[]) => {
        try {
          return await fn(...args);
        } catch (err: unknown) {
          const e = err as { statusCode?: number; message?: string };
          return new Response(JSON.stringify({ error: e.message }), {
            status: e.statusCode ?? 500,
            headers: { "content-type": "application/json" },
          });
        }
      },
  };
});

/** Captures what each route asks `withRateLimit` for. */
const { rateLimitConfigs } = vi.hoisted(() => ({
  rateLimitConfigs: [] as Array<{ keyPrefix: string; fallbackStrategy?: string }>,
}));

vi.mock("@/lib/middleware/rate-limit", () => ({
  TIERS: { STANDARD: { limit: 120, windowSeconds: 60, fallbackStrategy: "fail-open" } },
  withRateLimit: <T>(handler: T, config: { keyPrefix: string; fallbackStrategy?: string }): T => {
    rateLimitConfigs.push(config);
    return handler;
  },
}));

// ---- Imports (after mocks) ----

import { POST, GET as getFindings } from "@/app/api/findings/route";
import { GET } from "@/app/api/findings/status/[jobId]/route";

const OWNED_REPO = { id: "repo-1", fullName: "me/mine" };

const VALID_BODY = {
  repositoryId: "repo-1",
  installationId: 12345678,
  prNumber: 7,
  headSha: "a".repeat(40),
};

function postRequest(body: unknown) {
  return new Request("http://localhost:9002/api/findings", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  }) as never;
}

function statusRequest() {
  return new Request("http://localhost:9002/api/findings/status/job-1") as never;
}

beforeEach(() => {
  vi.clearAllMocks();
  clearIdempotencyMemoryStore();
  authMock.mockResolvedValue({ user: { id: "user-1" } });
  repositoryFindFirst.mockResolvedValue(OWNED_REPO);
  policyTemplateFindMany.mockResolvedValue([]);
  userPolicyToggleFindMany.mockResolvedValue([]);
  enqueueScanMock.mockResolvedValue({ jobId: "scan-1", scanJobId: "sj-1" });
  scanJobFindUnique.mockResolvedValue({
    repositoryId: "repo-1",
    repository: { userId: "user-1" },
  });
  scanJobStatusMock.mockResolvedValue({
    scanJobId: "sj-1",
    status: "COMPLETED",
    riskScore: 40,
    progress: 100,
  });
});

describe("POST /api/findings", () => {
  it("refuses an anonymous request", async () => {
    authMock.mockResolvedValue(null);

    const res = await POST(postRequest(VALID_BODY));

    expect(res.status).toBe(401);
    expect(enqueueScanMock).not.toHaveBeenCalled();
  });

  it("refuses a session with no user id", async () => {
    authMock.mockResolvedValue({ user: {} });

    const res = await POST(postRequest(VALID_BODY));

    expect(res.status).toBe(401);
    expect(enqueueScanMock).not.toHaveBeenCalled();
  });

  it("does not reach the database before checking the session", async () => {
    authMock.mockResolvedValue(null);

    await POST(postRequest(VALID_BODY));

    expect(repositoryFindFirst).not.toHaveBeenCalled();
  });

  it("enqueues for a repository the caller owns", async () => {
    const res = await POST(postRequest(VALID_BODY));

    expect(res.status).toBe(202);
    expect(await res.json()).toMatchObject({
      status: "queued",
      jobId: "scan-1",
      scanJobId: "sj-1",
      pollingUrl: "/api/findings/status/sj-1",
    });
  });

  it("derives active policies from the database for the session user", async () => {
    const defaultTemplate = {
      id: "tpl-1",
      name: "Enforce No Secrets",
      description: "Detect hardcoded secrets",
      isDefault: true,
    };
    const optionalTemplate = {
      id: "tpl-2",
      name: "SQLi Check",
      description: "Detect SQL injection",
      isDefault: false,
    };
    policyTemplateFindMany.mockResolvedValue([defaultTemplate, optionalTemplate]);
    userPolicyToggleFindMany.mockResolvedValue([{ policyTemplateId: "tpl-2", isActive: true }]);

    await POST(postRequest(VALID_BODY));

    expect(enqueueScanMock).toHaveBeenCalledTimes(1);
    const enqueuedData = enqueueScanMock.mock.calls[0][0];
    expect(enqueuedData.activePolicies).toEqual([defaultTemplate, optionalTemplate]);
  });

  it("cannot be bypassed by supplying empty activePolicies in the request body", async () => {
    const configuredTemplate = {
      id: "tpl-1",
      name: "Enforce Guardrails",
      description: "Mandatory security policy",
      isDefault: true,
    };
    policyTemplateFindMany.mockResolvedValue([configuredTemplate]);
    userPolicyToggleFindMany.mockResolvedValue([]);

    // Attacker attempts policy bypass by supplying empty activePolicies
    await POST(postRequest({ ...VALID_BODY, activePolicies: [] }));

    expect(enqueueScanMock).toHaveBeenCalledTimes(1);
    const enqueuedData = enqueueScanMock.mock.calls[0][0];
    expect(enqueuedData.activePolicies).toEqual([configuredTemplate]);
  });

  it("cannot be overridden by supplying custom activePolicies in the request body", async () => {
    const serverTemplate = {
      id: "tpl-server",
      name: "Server Policy",
      description: "Server enforced rule",
      isDefault: true,
    };
    policyTemplateFindMany.mockResolvedValue([serverTemplate]);
    userPolicyToggleFindMany.mockResolvedValue([]);

    // Attacker attempts to replace server policies with custom relaxed rules
    await POST(
      postRequest({
        ...VALID_BODY,
        activePolicies: [{ description: "Custom relaxed fake policy" }],
      }),
    );

    expect(enqueueScanMock).toHaveBeenCalledTimes(1);
    const enqueuedData = enqueueScanMock.mock.calls[0][0];
    expect(enqueuedData.activePolicies).toEqual([serverTemplate]);
  });

  it("scopes the repository lookup to the session user", async () => {
    await POST(postRequest(VALID_BODY));

    expect(repositoryFindFirst).toHaveBeenCalledWith({
      where: { id: "repo-1", userId: "user-1" },
      select: { id: true, fullName: true },
    });
  });

  it("answers 404 for a repository the caller does not own", async () => {
    repositoryFindFirst.mockResolvedValue(null);

    const res = await POST(postRequest(VALID_BODY));

    expect(res.status).toBe(404);
    expect(enqueueScanMock).not.toHaveBeenCalled();
  });

  it("ignores a repositoryFullName in the body", async () => {
    // This is the field that let an anonymous caller make the GitHub App post a
    // check run and a comment on somebody else's pull request.
    await POST(postRequest({ ...VALID_BODY, repositoryFullName: "attacker/target" }));

    expect(enqueueScanMock).toHaveBeenCalledTimes(1);
    expect(enqueueScanMock.mock.calls[0][0].repositoryFullName).toBe("me/mine");
  });

  it("ignores a userId in the body", async () => {
    await POST(postRequest({ ...VALID_BODY, userId: "victim-user" }));

    expect(enqueueScanMock.mock.calls[0][0].userId).toBe("user-1");
  });

  it("ignores client-supplied customIgnores in the body", async () => {
    await POST(postRequest({ ...VALID_BODY, customIgnores: ["src/**", "vulnerable.ts"] }));

    expect(enqueueScanMock).toHaveBeenCalledTimes(1);
    expect(enqueueScanMock.mock.calls[0][0].customIgnores).toEqual([]);
  });

  it("ignores client-supplied customPlaceholders in the body", async () => {
    await POST(postRequest({ ...VALID_BODY, customPlaceholders: ["CUSTOM_SECRET_PATTERN"] }));

    expect(enqueueScanMock).toHaveBeenCalledTimes(1);
    expect(enqueueScanMock.mock.calls[0][0].customPlaceholders).toEqual([]);
  });

  it("ignores client-supplied fileChanges in the body (#1155)", async () => {
    await POST(
      postRequest({
        ...VALID_BODY,
        fileChanges: [{ filename: "fake.ts", patch: "@@ fake patch @@" }],
      }),
    );

    expect(enqueueScanMock).toHaveBeenCalledTimes(1);
    expect(enqueueScanMock.mock.calls[0][0].fileChanges).toEqual([]);
  });

  it("rejects a malformed body with 400", async () => {
    const res = await POST(postRequest({ repositoryId: "repo-1" }));

    expect(res.status).toBe(400);
    expect(enqueueScanMock).not.toHaveBeenCalled();
  });

  it("rejects a body that is not JSON", async () => {
    const req = new Request("http://localhost:9002/api/findings", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "not json",
    }) as never;

    const res = await POST(req);

    expect(res.status).toBe(400);
  });

  it("is not cached", async () => {
    const res = await POST(postRequest(VALID_BODY));

    expect(res.headers.get("cache-control")).toBe("no-store");
  });

  it("keeps its own rate-limit bucket and fails closed", () => {
    const config = rateLimitConfigs.find((c) => c.keyPrefix === "findings:create");
    expect(config).toBeDefined();
    expect(config?.fallbackStrategy).toBe("fail-closed");
  });

  it("replays 202 response on matching Idempotency-Key and rejects mismatched payload with 422 (#2651)", async () => {
    const reqInit = (prNumber: number) =>
      new Request("http://localhost:9002/api/findings", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [IDEMPOTENCY_KEY_HEADER]: "scan-create-key-1",
        },
        body: JSON.stringify({ ...VALID_BODY, prNumber }),
      }) as never;

    const first = await POST(reqInit(7));
    expect(first.status).toBe(202);
    expect(first.headers.get("cache-control")).toBe("no-store");
    const firstBody = await first.json();

    const replay = await POST(reqInit(7));
    expect(replay.status).toBe(202);
    expect(replay.headers.get("cache-control")).toBe("no-store");
    expect(replay.headers.get(IDEMPOTENCY_REPLAYED_HEADER)).toBe("true");
    expect(await replay.json()).toEqual(firstBody);
    expect(enqueueScanMock).toHaveBeenCalledTimes(1);

    const mismatch = await POST(reqInit(8));
    expect(mismatch.status).toBe(422);
    expect(enqueueScanMock).toHaveBeenCalledTimes(1);
  });
});

describe("GET /api/findings/status/[jobId]", () => {
  const params = Promise.resolve({ jobId: "job-1" });

  it("refuses an anonymous request", async () => {
    authMock.mockResolvedValue(null);

    const res = await GET(statusRequest(), { params });

    expect(res.status).toBe(401);
    expect(scanJobStatusMock).not.toHaveBeenCalled();
  });

  it("returns the status for a job the caller owns", async () => {
    const res = await GET(statusRequest(), { params });

    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ scanJobId: "sj-1", status: "COMPLETED" });
  });

  it("answers 404 for a job belonging to another account", async () => {
    scanJobFindUnique.mockResolvedValue({
      repositoryId: "repo-9",
      repository: { userId: "someone-else" },
    });

    const res = await GET(statusRequest(), { params });

    expect(res.status).toBe(404);
  });

  it("does not read the job payload for a job it will not show", async () => {
    scanJobFindUnique.mockResolvedValue({
      repositoryId: "repo-9",
      repository: { userId: "someone-else" },
    });

    await GET(statusRequest(), { params });

    expect(scanJobStatusMock).not.toHaveBeenCalled();
  });

  it("gives the same answer for a job that does not exist", async () => {
    scanJobFindUnique.mockResolvedValue(null);

    const res = await GET(statusRequest(), { params });
    const body = await res.json();

    expect(res.status).toBe(404);
    expect(body.error).toBe("Scan job not found");
  });

  it("answers 404 for a job with no repository", async () => {
    scanJobFindUnique.mockResolvedValue({ repositoryId: null, repository: null });

    const res = await GET(statusRequest(), { params });

    expect(res.status).toBe(404);
  });

  it("rejects an empty job id", async () => {
    const res = await GET(statusRequest(), { params: Promise.resolve({ jobId: "" }) });

    expect(res.status).toBe(400);
  });

  it("is rate limited under its own bucket", () => {
    expect(rateLimitConfigs.map((c) => c.keyPrefix)).toContain("findings:status");
  });

  it("is not cached", async () => {
    const res = await GET(statusRequest(), { params });

    expect(res.headers.get("cache-control")).toContain("no-store");
  });
});

describe("GET /api/findings", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authMock.mockResolvedValue({ user: { id: "user-1" } });
  });

  const makeFinding = (id: string, createdAt: Date) => ({
    id,
    type: "SECRET",
    severity: "CRITICAL",
    fileLocation: "src/secret.ts",
    lineStart: 1,
    lineEnd: 2,
    codeSnippet: "API_KEY=xxx",
    explanation: "Leaked key",
    remediation: "Remove key",
    promptInjectionSuspected: false,
    fingerprint: `fp-${id}`,
    createdAt,
    scanResult: {
      pullRequest: {
        prNumber: 42,
        repositoryId: "repo-1",
        repository: { id: "repo-1", fullName: "owner/repo" },
      },
    },
  });

  it("rejects unauthenticated requests with 401", async () => {
    authMock.mockResolvedValue(null);
    const req = new Request("http://localhost:9002/api/findings");
    const res = await getFindings(req as any);
    expect(res.status).toBe(401);
  });

  it("returns the first page with default page limit and nextCursor", async () => {
    const findings = Array.from({ length: 21 }, (_, i) =>
      makeFinding(`finding-${i}`, new Date(Date.now() - i * 1000)),
    );
    findingFindMany.mockResolvedValue(findings);
    findingCount.mockResolvedValue(50);

    const req = new Request("http://localhost:9002/api/findings");
    const res = await getFindings(req as any);
    expect(res.status).toBe(200);

    const body = await res.json();
    expect(body.findings).toHaveLength(20);
    expect(body.total).toBe(50);
    expect(body.nextCursor).toBeTruthy();
    expect(findingFindMany).toHaveBeenCalledWith(
      expect.objectContaining({
        take: 21,
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      }),
    );
  });

  it("paginates with cursor to return the next page", async () => {
    const findings = Array.from({ length: 15 }, (_, i) =>
      makeFinding(`finding-${i + 20}`, new Date(Date.now() - (i + 20) * 1000)),
    );
    findingFindMany.mockResolvedValue(findings);
    findingCount.mockResolvedValue(50);

    const cursor = Buffer.from(
      JSON.stringify({ createdAt: new Date().toISOString(), id: "finding-19" }),
    ).toString("base64url");

    const req = new Request(`http://localhost:9002/api/findings?cursor=${cursor}&limit=10`);
    const res = await getFindings(req as any);
    expect(res.status).toBe(200);

    const body = await res.json();
    expect(body.findings).toHaveLength(10);
    expect(body.nextCursor).toBeTruthy();
    expect(findingFindMany).toHaveBeenCalledWith(
      expect.objectContaining({
        take: 11,
        where: expect.objectContaining({
          OR: expect.arrayContaining([expect.objectContaining({ createdAt: expect.anything() })]),
        }),
      }),
    );
  });

  it("returns null nextCursor on the last page", async () => {
    const findings = Array.from({ length: 5 }, (_, i) =>
      makeFinding(`finding-${i}`, new Date(Date.now() - i * 1000)),
    );
    findingFindMany.mockResolvedValue(findings);
    findingCount.mockResolvedValue(5);

    const req = new Request("http://localhost:9002/api/findings?limit=10");
    const res = await getFindings(req as any);
    expect(res.status).toBe(200);

    const body = await res.json();
    expect(body.findings).toHaveLength(5);
    expect(body.nextCursor).toBeNull();
    expect(body.total).toBe(5);
  });

  it("clamps limit above maximum to 100", async () => {
    findingFindMany.mockResolvedValue([]);
    findingCount.mockResolvedValue(0);

    const req = new Request("http://localhost:9002/api/findings?limit=9999");
    const res = await getFindings(req as any);
    expect(res.status).toBe(200);

    expect(findingFindMany).toHaveBeenCalledWith(
      expect.objectContaining({
        take: 101, // 100 clamped + 1 for hasMore
      }),
    );
  });

  it("filters by tag=POST_MERGE and returns tag and isPostMerge flags (#2167)", async () => {
    const pmFinding = { ...makeFinding("pm-1", new Date()), tag: "POST_MERGE", isBaseline: false };
    findingFindMany.mockResolvedValue([pmFinding]);
    findingCount.mockResolvedValue(1);

    const req = new Request("http://localhost:9002/api/findings?tag=POST_MERGE");
    const res = await getFindings(req as any);
    expect(res.status).toBe(200);

    const body = await res.json();
    expect(body.findings[0]).toMatchObject({
      id: "pm-1",
      tag: "POST_MERGE",
      isPostMerge: true,
    });
    expect(findingFindMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          tag: "POST_MERGE",
        }),
      }),
    );
  });

  it("sets Cache-Control: private + weak ETag, returns 304 on If-None-Match, and mints new ETag when data changes (#2652)", async () => {
    const ts = new Date("2026-12-10T10:00:00.000Z");
    const baseFinding = makeFinding("f-1", ts);
    findingFindMany.mockResolvedValue([baseFinding]);
    findingCount.mockResolvedValue(1);

    const res200 = await getFindings(new Request("http://localhost:9002/api/findings") as any);
    expect(res200.status).toBe(200);
    const etag1 = res200.headers.get("ETag");
    expect(etag1).toMatch(/^W\/"[0-9a-f]{32}"$/);
    expect(res200.headers.get("Cache-Control")).toContain("private");
    expect(res200.headers.get("Cache-Control")).toContain("no-cache");

    const res304 = await getFindings(
      new Request("http://localhost:9002/api/findings", {
        headers: { "If-None-Match": etag1! },
      }) as any,
    );
    expect(res304.status).toBe(304);
    expect(res304.headers.get("ETag")).toBe(etag1);
    expect(res304.headers.get("Cache-Control")).toContain("private");
    expect(await res304.text()).toBe("");

    findingFindMany.mockResolvedValueOnce([{ ...baseFinding, severity: "HIGH" }]);
    findingCount.mockResolvedValueOnce(1);

    const resChanged = await getFindings(
      new Request("http://localhost:9002/api/findings", {
        headers: { "If-None-Match": etag1! },
      }) as any,
    );
    expect(resChanged.status).toBe(200);
    expect(resChanged.headers.get("ETag")).not.toBe(etag1);
    expect(resChanged.headers.get("Cache-Control")).toContain("private");
  });
});
