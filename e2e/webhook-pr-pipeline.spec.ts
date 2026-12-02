import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "@prisma/client";
import { Pool } from "pg";
import { expect, setMockSession, test } from "./fixtures";
import {
  startMockGitHubAndGroqServer,
  type MockUpstreamHandle,
} from "./helpers/mock-github-groq-server";
import { GITHUB_SECRET, signGithub } from "./helpers/webhook-fixtures";

const TEST_USER_ID = "mock-user-id";
const TEST_REPO_GITHUB_ID = BigInt(99123456);
const TEST_REPO_NAME = "secureflow-e2e-repo";
const TEST_REPO_FULL_NAME = "acme/secureflow-e2e-repo";
const TEST_PR_NUMBER = 77;
const TEST_PR_GITHUB_ID = BigInt(77007700);
const TEST_INSTALLATION_ID = 771122;
const TEST_HEAD_SHA = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
const TEST_BASE_SHA = "0102030405060102030405060102030405060102";

const TEST_DATABASE_URL =
  process.env.DATABASE_URL || "postgresql://ci:ci@localhost:5432/secureflow_e2e";
const MOCK_UPSTREAM_PORT = Number(process.env.MOCK_UPSTREAM_PORT || 4199);

function buildPullRequestPayload(deliveryNumber: number) {
  return {
    action: "opened",
    number: TEST_PR_NUMBER,
    pull_request: {
      id: Number(TEST_PR_GITHUB_ID) + deliveryNumber,
      number: TEST_PR_NUMBER,
      state: "open",
      title: "E2E full webhook to dashboard pipeline verification",
      user: {
        login: "e2e-contributor",
        id: 888999,
      },
      head: {
        ref: "feat/e2e-security-check",
        sha: TEST_HEAD_SHA,
      },
      base: {
        ref: "main",
        sha: TEST_BASE_SHA,
      },
      changed_files: 1,
    },
    repository: {
      id: Number(TEST_REPO_GITHUB_ID),
      name: TEST_REPO_NAME,
      full_name: TEST_REPO_FULL_NAME,
      owner: {
        login: "acme",
      },
    },
    installation: {
      id: TEST_INSTALLATION_ID,
    },
  };
}

test.describe
  .serial("GitHub Webhook -> Scan -> Postgres -> PR Outputs -> Dashboard (#2370)", () => {
  let pool: Pool;
  let prisma: PrismaClient;
  let mockServer: MockUpstreamHandle;
  let testRepoId: string;

  test.beforeAll(async () => {
    mockServer = await startMockGitHubAndGroqServer({
      port: MOCK_UPSTREAM_PORT,
    });

    pool = new Pool({ connectionString: TEST_DATABASE_URL });
    const adapter = new PrismaPg(pool);
    prisma = new PrismaClient({ adapter });

    // Clean any leftovers from previous runs for this test repository
    const existingRepo = await prisma.repository.findUnique({
      where: { githubId: TEST_REPO_GITHUB_ID },
    });
    if (existingRepo) {
      await prisma.finding.deleteMany({
        where: { scanResult: { pullRequest: { repositoryId: existingRepo.id } } },
      });
      await prisma.scanResult.deleteMany({
        where: { pullRequest: { repositoryId: existingRepo.id } },
      });
      await prisma.webhookEvent.deleteMany({
        where: { repositoryId: existingRepo.id },
      });
      await prisma.pullRequest.deleteMany({
        where: { repositoryId: existingRepo.id },
      });
    }

    await prisma.auditLog.deleteMany({
      where: { userId: TEST_USER_ID, resource: `${TEST_REPO_FULL_NAME}#${TEST_PR_NUMBER}` },
    });

    await prisma.user.upsert({
      where: { id: TEST_USER_ID },
      update: { name: "Mock User", email: "user@secureflow.test" },
      create: {
        id: TEST_USER_ID,
        name: "Mock User",
        email: "user@secureflow.test",
      },
    });

    const repo = await prisma.repository.upsert({
      where: { githubId: TEST_REPO_GITHUB_ID },
      update: {
        fullName: TEST_REPO_FULL_NAME,
        owner: "acme",
        userId: TEST_USER_ID,
        isActive: true,
      },
      create: {
        githubId: TEST_REPO_GITHUB_ID,
        fullName: TEST_REPO_FULL_NAME,
        owner: "acme",
        userId: TEST_USER_ID,
        isActive: true,
      },
    });
    testRepoId = repo.id;
  });

  test.afterAll(async () => {
    await prisma?.$disconnect().catch(() => {});
    await pool?.end().catch(() => {});
    await mockServer?.stop().catch(() => {});
  });

  test.beforeEach(() => {
    mockServer.reset();
  });

  test("rejects pull_request webhook with invalid HMAC signature (401)", async ({ request }) => {
    const payload = JSON.stringify(buildPullRequestPayload(1));
    const deliveryId = `e2e-invalid-sig-${Date.now()}`;

    const res = await request.post("/api/webhooks/github", {
      headers: {
        "content-type": "application/json",
        "x-github-event": "pull_request",
        "x-github-delivery": deliveryId,
        "x-hub-signature-256":
          "sha256=0000000000000000000000000000000000000000000000000000000000000000",
      },
      data: Buffer.from(payload),
    });

    expect(res.status()).toBe(401);
    const json = await res.json();
    expect(json.error).toMatch(/signature/i);

    expect(mockServer.commentCreates).toHaveLength(0);
    expect(mockServer.checkRunCreates).toHaveLength(0);
    expect(mockServer.groqScanRequests).toHaveLength(0);

    const dbFindingsCount = await prisma.finding.count({
      where: { scanResult: { pullRequest: { repositoryId: testRepoId } } },
    });
    expect(dbFindingsCount).toBe(0);
  });

  test("ignores unsupported webhook event cleanly without scanning or commenting", async ({
    request,
  }) => {
    const unsupportedPayload = JSON.stringify({
      action: "started",
      repository: { id: Number(TEST_REPO_GITHUB_ID), full_name: TEST_REPO_FULL_NAME },
      sender: { login: "alice" },
    });
    const deliveryId = `e2e-unsupported-${Date.now()}`;

    const res = await request.post("/api/webhooks/github", {
      headers: {
        "content-type": "application/json",
        "x-github-event": "watch",
        "x-github-delivery": deliveryId,
        "x-hub-signature-256": signGithub(unsupportedPayload, GITHUB_SECRET),
      },
      data: Buffer.from(unsupportedPayload),
    });

    expect(res.status()).toBe(200);
    const json = await res.json();
    expect(json.message).toMatch(/event not tracked/i);

    expect(mockServer.commentCreates).toHaveLength(0);
    expect(mockServer.checkRunCreates).toHaveLength(0);
    expect(mockServer.groqScanRequests).toHaveLength(0);

    const dbFindingsCount = await prisma.finding.count({
      where: { scanResult: { pullRequest: { repositoryId: testRepoId } } },
    });
    expect(dbFindingsCount).toBe(0);
  });

  test("processes signed pull_request webhook, persists findings in Postgres, posts PR comment & check run, and renders findings on dashboard", async ({
    request,
    page,
    baseURL,
  }) => {
    const deliveryId = `e2e-valid-pr-${Date.now()}`;
    const body = JSON.stringify(buildPullRequestPayload(0));

    const webhookRes = await request.post("/api/webhooks/github", {
      headers: {
        "content-type": "application/json",
        "x-github-event": "pull_request",
        "x-github-delivery": deliveryId,
        "x-hub-signature-256": signGithub(body, GITHUB_SECRET),
      },
      data: Buffer.from(body),
    });

    expect(webhookRes.status()).toBe(202);
    const webhookJson = await webhookRes.json();
    expect(webhookJson.status).toBe("queued");

    // 1. Assert zero unmocked external HTTP requests
    expect(mockServer.unhandledRequests).toEqual([]);

    // 2. Assert mocked Groq scanner endpoint was invoked
    expect(mockServer.groqScanRequests.length).toBeGreaterThanOrEqual(1);

    // 3. Assert exactly one logical PR comment was created & updated with the final scan report
    expect(mockServer.commentCreates).toHaveLength(1);
    expect(mockServer.commentUpdates).toHaveLength(1);
    const prComments = mockServer.getCommentsForPr(TEST_PR_NUMBER);
    expect(prComments).toHaveLength(1);
    expect(prComments[0]!.body).toContain("<!-- secureflow-report -->");
    expect(prComments[0]!.body).toContain("### 🛡️ SecureFlow AI Security Report");
    expect(prComments[0]!.body).toContain("⚠️ Detected **");

    // 4. Assert one Check Run was created with expected failure status for CRITICAL finding
    expect(mockServer.checkRunCreates).toHaveLength(1);
    expect(mockServer.checkRunCreates[0]).toMatchObject({
      owner: "acme",
      repo: TEST_REPO_NAME,
      name: "SecureFlow Scan",
      head_sha: TEST_HEAD_SHA,
      status: "completed",
      conclusion: "failure",
    });

    // 5. Assert findings and webhook idempotency record are persisted in PostgreSQL
    const storedFindings = await prisma.finding.findMany({
      where: {
        scanResult: {
          pullRequest: {
            repositoryId: testRepoId,
            prNumber: TEST_PR_NUMBER,
          },
        },
      },
      orderBy: { createdAt: "desc" },
    });
    expect(storedFindings.length).toBeGreaterThanOrEqual(1);
    expect(storedFindings.some((f) => f.fileLocation === "src/vulnerable-e2e.ts")).toBe(true);
    expect(storedFindings.some((f) => f.severity === "CRITICAL")).toBe(true);

    const processedEvent = await prisma.webhookEvent.findUnique({
      where: { deliveryId },
    });
    expect(processedEvent).not.toBeNull();

    // 6. Verify persisted findings are visible on the authenticated dashboard page
    await setMockSession(page, "user", baseURL);
    await page.goto("/dashboard/findings");
    await expect(page.getByTestId("findings-table")).toBeVisible({ timeout: 15_000 });
    await expect(
      page.getByTestId("finding-file").filter({ hasText: "src/vulnerable-e2e.ts" }).first(),
    ).toBeVisible({
      timeout: 15_000,
    });
    await expect(
      page.getByTestId("finding-severity").filter({ hasText: "CRITICAL" }).first(),
    ).toBeVisible();
  });
});
