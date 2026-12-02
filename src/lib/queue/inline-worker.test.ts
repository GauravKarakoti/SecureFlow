import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { isInlineWebhookWorkerEnabled } from "./inline-worker-flag";

vi.mock("./redis", () => ({
  redis: {
    set: vi.fn(),
    eval: vi.fn(),
  },
}));

import { acquireLock, extendLock, releaseLock } from "./lock";
import { startMockGitHubAndGroqServer } from "../../../e2e/helpers/mock-github-groq-server";

describe("E2E inline webhook worker & mock server seams (#2370)", () => {
  const prevInline = process.env.E2E_INLINE_WEBHOOK_WORKER;
  const prevAllow = process.env.ALLOW_INLINE_WEBHOOK_WORKER;
  const prevMockDb = process.env.NEXT_PUBLIC_MOCK_DB;

  beforeEach(() => {
    delete process.env.E2E_INLINE_WEBHOOK_WORKER;
    delete process.env.ALLOW_INLINE_WEBHOOK_WORKER;
    delete process.env.NEXT_PUBLIC_MOCK_DB;
  });

  afterEach(() => {
    if (prevInline !== undefined) process.env.E2E_INLINE_WEBHOOK_WORKER = prevInline;
    else delete process.env.E2E_INLINE_WEBHOOK_WORKER;
    if (prevAllow !== undefined) process.env.ALLOW_INLINE_WEBHOOK_WORKER = prevAllow;
    else delete process.env.ALLOW_INLINE_WEBHOOK_WORKER;
    if (prevMockDb !== undefined) process.env.NEXT_PUBLIC_MOCK_DB = prevMockDb;
    else delete process.env.NEXT_PUBLIC_MOCK_DB;
  });

  it("requires both E2E_INLINE_WEBHOOK_WORKER and ALLOW_INLINE_WEBHOOK_WORKER flags", async () => {
    expect(isInlineWebhookWorkerEnabled()).toBe(false);

    process.env.E2E_INLINE_WEBHOOK_WORKER = "true";
    expect(isInlineWebhookWorkerEnabled()).toBe(false);

    process.env.ALLOW_INLINE_WEBHOOK_WORKER = "true";
    expect(isInlineWebhookWorkerEnabled()).toBe(true);

    const token = await acquireLock("e2e:lock", 1000);
    expect(token).toMatch(/^mock-lock-token-/);
    expect(await extendLock("e2e:lock", token!, 1000)).toBe(true);
    expect(await releaseLock("e2e:lock", token!)).toBe(true);
  });

  it("records Octokit PR comments, check runs, and Groq completions cleanly on local mock server", async () => {
    const server = await startMockGitHubAndGroqServer({ port: 0 });
    try {
      const tokenRes = await fetch(`${server.url}/app/installations/77/access_tokens`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      expect(tokenRes.status).toBe(201);

      const filesRes = await fetch(`${server.url}/repos/acme/demo/pulls/10/files`);
      expect(filesRes.status).toBe(200);
      const files = await filesRes.json();
      expect(files[0].filename).toBe("src/vulnerable-e2e.ts");

      const commentCreateRes = await fetch(`${server.url}/repos/acme/demo/issues/10/comments`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ body: "pending" }),
      });
      expect(commentCreateRes.status).toBe(201);
      const created = await commentCreateRes.json();

      const commentPatchRes = await fetch(
        `${server.url}/repos/acme/demo/issues/comments/${created.id}`,
        {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            body: "<!-- secureflow-report -->\n### 🛡️ SecureFlow AI Security Report",
          }),
        },
      );
      expect(commentPatchRes.status).toBe(200);
      expect(server.commentCreates).toHaveLength(1);
      expect(server.commentUpdates).toHaveLength(1);
      expect(server.getCommentsForPr(10)[0]?.body).toContain(
        "### 🛡️ SecureFlow AI Security Report",
      );

      const checkRunRes = await fetch(`${server.url}/repos/acme/demo/check-runs`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "SecureFlow Scan",
          head_sha: "abc123",
          status: "completed",
          conclusion: "failure",
        }),
      });
      expect(checkRunRes.status).toBe(201);
      expect(server.checkRunCreates).toHaveLength(1);

      const groqRes = await fetch(`${server.url}/openai/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          model: "test-model",
          messages: [{ role: "user", content: "Scan diff" }],
        }),
      });
      expect(groqRes.status).toBe(200);
      expect(server.groqScanRequests).toHaveLength(1);
      expect(server.unhandledRequests).toEqual([]);
    } finally {
      await server.stop();
    }
  });
});
