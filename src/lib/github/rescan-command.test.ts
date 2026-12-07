import { beforeEach, describe, expect, it, vi } from "vitest";
import { resetMemoryStore } from "@/lib/redis";
import { upsertSecureFlowComment, SECUREFLOW_COMMENT_MARKER } from "@/lib/github/sticky-comment";
import {
  handleIssueCommentRescan,
  hasWriteCollaboratorAccess,
  isRescanCommandBody,
  parseIssueCommentRescanPayload,
} from "./rescan-command";

const mockRecordWebhookDelivery = vi.hoisted(() => vi.fn().mockResolvedValue(true));

vi.mock("@/lib/webhooks/delivery-recorder", () => ({
  recordWebhookDelivery: mockRecordWebhookDelivery,
  WEBHOOK_REASON_CODES: {
    REPO_DISABLED: "REPO_DISABLED",
    RATE_LIMITED: "RATE_LIMITED",
    UNTRACKED_ACTION: "UNTRACKED_ACTION",
  },
}));

function makePrCommentPayload(overrides: Record<string, any> = {}) {
  return {
    action: "created",
    issue: {
      number: 42,
      pull_request: { url: "https://api.github.com/repos/acme/app/pulls/42" },
    },
    comment: {
      id: 9001,
      body: "/secureflow rescan",
      user: { login: "alice-dev", type: "User" },
    },
    repository: {
      id: 100,
      name: "app",
      full_name: "acme/app",
      owner: { login: "acme" },
    },
    installation: { id: 777 },
    ...overrides,
  };
}

function makeOctokit(permission: string = "write") {
  return {
    rest: {
      repos: {
        getCollaboratorPermissionLevel: vi.fn().mockResolvedValue({
          data: { permission },
        }),
      },
      pulls: {
        get: vi.fn().mockResolvedValue({
          data: {
            id: 4200,
            number: 42,
            head: { sha: "deadbeef42" },
            base: { ref: "main" },
            user: { login: "pr-author" },
          },
        }),
      },
      issues: {
        listComments: vi.fn().mockResolvedValue({
          data: [
            {
              id: 555,
              body: `${SECUREFLOW_COMMENT_MARKER}\n### Old Scan Result`,
            },
          ],
        }),
        createComment: vi.fn().mockResolvedValue({ data: { id: 556 } }),
        updateComment: vi.fn().mockResolvedValue({ data: { id: 555 } }),
      },
    },
  };
}

function makePrismaMock() {
  return {
    repository: {
      findUnique: vi.fn().mockResolvedValue({
        id: "repo-1",
        userId: "user-owner-1",
        isActive: true,
      }),
    },
    auditLog: {
      create: vi.fn().mockResolvedValue({ id: "audit-1" }),
    },
  };
}

describe("issue_comment /secureflow rescan command (#2500)", () => {
  const log = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };

  beforeEach(() => {
    vi.clearAllMocks();
    resetMemoryStore();
  });

  describe("command parsing", () => {
    it("matches /secureflow rescan command invocations and ignores non-commands", () => {
      expect(isRescanCommandBody("/secureflow rescan")).toBe(true);
      expect(isRescanCommandBody("  /SecureFlow   rescan  ")).toBe(true);
      expect(isRescanCommandBody("Updated `.secureflow.json`\n/secureflow rescan")).toBe(true);
      expect(isRescanCommandBody("Please ignore /secureflow rescan in prose")).toBe(false);
      expect(isRescanCommandBody("/secureflow status")).toBe(false);
      expect(isRescanCommandBody("")).toBe(false);
    });

    it("ignores non-PR issue comments and non-created actions", () => {
      expect(parseIssueCommentRescanPayload(makePrCommentPayload({ action: "edited" }))).toBeNull();
      expect(
        parseIssueCommentRescanPayload(
          makePrCommentPayload({
            issue: { number: 42 }, // no pull_request key -> plain GitHub issue
          }),
        ),
      ).toBeNull();
      expect(parseIssueCommentRescanPayload(makePrCommentPayload())).toEqual({
        repositoryFullName: "acme/app",
        owner: "acme",
        repo: "app",
        prNumber: 42,
        commentId: 9001,
        commenterLogin: "alice-dev",
        commenterType: "User",
        installationId: 777,
      });
    });
  });

  describe("collaborator authorization", () => {
    it.each(["admin", "maintain", "write"])(
      "authorizes collaborators with %s access and triggers rescan updating existing PR comment",
      async (perm) => {
        const octokit = makeOctokit(perm);
        const prismaClient = makePrismaMock();
        const triggerScan = vi.fn(async (pr) => {
          // Verify rescan updates the existing sticky comment on the PR rather than creating a second one
          await upsertSecureFlowComment(octokit as any, {
            owner: "acme",
            repo: "app",
            issueNumber: pr.number,
            body: `${SECUREFLOW_COMMENT_MARKER}\n### Updated Rescan Report`,
          });
          return { dbRepoId: "repo-1", dbPrId: "pr-1" };
        });

        const result = await handleIssueCommentRescan({
          payload: makePrCommentPayload(),
          deliveryId: `del-${perm}`,
          correlationId: `corr-${perm}`,
          log,
          octokit,
          prismaClient,
          triggerScan,
        });

        expect(result).toEqual({
          status: "triggered",
          permission: perm,
          dbRepoId: "repo-1",
          dbPrId: "pr-1",
        });
        expect(octokit.rest.repos.getCollaboratorPermissionLevel).toHaveBeenCalledWith({
          owner: "acme",
          repo: "app",
          username: "alice-dev",
        });
        expect(octokit.rest.pulls.get).toHaveBeenCalledWith({
          owner: "acme",
          repo: "app",
          pull_number: 42,
        });
        expect(triggerScan).toHaveBeenCalledTimes(1);
        expect(octokit.rest.issues.updateComment).toHaveBeenCalledWith(
          expect.objectContaining({
            owner: "acme",
            repo: "app",
            comment_id: 555,
            body: expect.stringContaining("Updated Rescan Report"),
          }),
        );
        expect(octokit.rest.issues.createComment).not.toHaveBeenCalled();
      },
    );

    it.each(["read", "triage", "none"])(
      "rejects unauthorized user with %s permission without triggering rescan",
      async (perm) => {
        const octokit = makeOctokit(perm);
        const prismaClient = makePrismaMock();
        const triggerScan = vi.fn();

        const result = await handleIssueCommentRescan({
          payload: makePrCommentPayload({
            comment: {
              id: 9002,
              body: "/secureflow rescan",
              user: { login: "outsider", type: "User" },
            },
          }),
          deliveryId: `del-unauth-${perm}`,
          correlationId: `corr-unauth-${perm}`,
          log,
          octokit,
          prismaClient,
          triggerScan,
        });

        expect(result.status).toBe("unauthorized");
        expect(result.permission).toBe(perm);
        expect(triggerScan).not.toHaveBeenCalled();
        expect(octokit.rest.pulls.get).not.toHaveBeenCalled();
        expect(prismaClient.auditLog.create).toHaveBeenCalledWith({
          data: expect.objectContaining({
            userId: "user-owner-1",
            action: "PR RESCAN DENIED (UNAUTHORIZED)",
            resource: "acme/app#42",
            decision: "DENIED",
          }),
        });
        expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
          expect.objectContaining({
            deliveryId: `del-unauth-${perm}`,
            outcome: "rejected",
            reasonCode: "UNAUTHORIZED_COMMENT_COMMAND",
          }),
        );
      },
    );

    it("rejects bots and fails closed when collaborator lookup throws", async () => {
      const octokit = makeOctokit("write");
      const botRes = await hasWriteCollaboratorAccess(octokit, {
        owner: "acme",
        repo: "app",
        username: "dependabot[bot]",
        userType: "Bot",
      });
      expect(botRes).toEqual({ authorized: false, permission: "bot" });
      expect(octokit.rest.repos.getCollaboratorPermissionLevel).not.toHaveBeenCalled();

      octokit.rest.repos.getCollaboratorPermissionLevel.mockRejectedValueOnce(
        new Error("404 Not Found"),
      );
      const errRes = await hasWriteCollaboratorAccess(octokit, {
        owner: "acme",
        repo: "app",
        username: "unknown-user",
      });
      expect(errRes).toEqual({ authorized: false, permission: "none" });
    });
  });

  describe("per-PR rate limiting", () => {
    it("rate limits repeated /secureflow rescan commands per PR independently", async () => {
      const octokit = makeOctokit("write");
      const prismaClient = makePrismaMock();
      const triggerScan = vi.fn().mockResolvedValue({ dbRepoId: "repo-1", dbPrId: "pr-1" });

      // First 2 requests for PR #42 succeed
      for (let i = 1; i <= 2; i++) {
        const res = await handleIssueCommentRescan({
          payload: makePrCommentPayload(),
          deliveryId: `del-rl-${i}`,
          correlationId: `corr-rl-${i}`,
          log,
          octokit,
          prismaClient,
          triggerScan,
          rateLimitOptions: { limit: 2, windowSeconds: 300 },
        });
        expect(res.status).toBe("triggered");
      }

      // 3rd request for PR #42 is rate-limited
      const blocked = await handleIssueCommentRescan({
        payload: makePrCommentPayload(),
        deliveryId: "del-rl-3",
        correlationId: "corr-rl-3",
        log,
        octokit,
        prismaClient,
        triggerScan,
        rateLimitOptions: { limit: 2, windowSeconds: 300 },
      });

      expect(blocked.status).toBe("rate_limited");
      expect(triggerScan).toHaveBeenCalledTimes(2);
      expect(prismaClient.auditLog.create).toHaveBeenCalledWith({
        data: expect.objectContaining({
          action: "PR RESCAN RATE LIMITED",
          resource: "acme/app#42",
          decision: "RATE_LIMITED",
        }),
      });
      expect(mockRecordWebhookDelivery).toHaveBeenCalledWith(
        expect.objectContaining({
          deliveryId: "del-rl-3",
          outcome: "rejected",
          reasonCode: "RATE_LIMITED",
        }),
      );

      // A different PR (#43) still succeeds under its own per-PR bucket
      const otherPr = await handleIssueCommentRescan({
        payload: makePrCommentPayload({
          issue: {
            number: 43,
            pull_request: { url: "https://api.github.com/repos/acme/app/pulls/43" },
          },
        }),
        deliveryId: "del-rl-other",
        correlationId: "corr-rl-other",
        log,
        octokit,
        prismaClient,
        triggerScan,
        rateLimitOptions: { limit: 2, windowSeconds: 300 },
      });
      expect(otherPr.status).toBe("triggered");
      expect(triggerScan).toHaveBeenCalledTimes(3);
    });
  });
});
