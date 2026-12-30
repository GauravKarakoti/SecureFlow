import fs from "node:fs";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { SECUREFLOW_COMMENT_MARKER } from "./sticky-comment";
import {
  buildCheckRunRequestedActions,
  CHECK_RUN_ACTION_IDS,
  handleCheckRunRequestedAction,
  parseCheckRunRequestedActionPayload,
} from "./check-run-actions";

const FIXTURES_DIR = path.resolve(__dirname, "../../app/api/webhooks/github/__fixtures__");

function loadFixture(name: string): Record<string, any> {
  return JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, name), "utf8"));
}

function createHarness(overrides?: {
  collaboratorPermission?: string;
  userRole?: string;
  openFindings?: Array<Record<string, any>>;
  initialTriages?: Array<{ fingerprint: string; status: string }>;
  existingCommentBody?: string;
}) {
  const triages = new Map<string, { fingerprint: string; status: string }>(
    (overrides?.initialTriages ?? []).map((t) => [t.fingerprint, t]),
  );
  const findings = (
    overrides?.openFindings ?? [
      {
        id: "finding-1",
        type: "SQL Injection",
        severity: "CRITICAL",
        fileLocation: "src/db/query.ts",
        lineStart: 14,
        lineEnd: 14,
        codeSnippet: "const token = 'sk_live_' + '9xK4mQ2pR7vN8wZ3jL5tB6yC1hD0fG2';",
        explanation: "Unsanitized SQL query built from user input",
        remediation: "Use parameterized queries.",
        fingerprint: "fp-sql-1",
        issueUrl: null,
        isShadow: false,
      },
      {
        id: "finding-2",
        type: "XSS",
        severity: "HIGH",
        fileLocation: "src/components/View.tsx",
        lineStart: 22,
        lineEnd: 22,
        codeSnippet: "div.innerHTML = rawInput;",
        explanation: "Unescaped HTML rendering",
        remediation: "Sanitize HTML before rendering.",
        fingerprint: "fp-xss-2",
        issueUrl: null,
        isShadow: false,
      },
    ]
  ).map((f) => ({ ...f }));

  const auditLogs: Array<Record<string, any>> = [];
  const idempStore = new Map<string, any>();

  const prismaClient = {
    repository: {
      findUnique: vi.fn(async () => ({
        id: "repo-1",
        fullName: "example-org/sample-app",
        userId: "owner-1",
      })),
    },
    pullRequest: {
      findUnique: vi.fn(async () => ({ id: "pr-1", prNumber: 101 })),
    },
    user: {
      findFirst: vi.fn(async () => ({
        id: "reviewer-1",
        role: overrides?.userRole ?? "TRIAGER",
        roles: [overrides?.userRole ?? "TRIAGER"],
        organizationRole: null,
      })),
    },
    scanResult: {
      findFirst: vi.fn(async () => ({
        id: "scan-1",
        findings,
      })),
    },
    finding: {
      update: vi.fn(async ({ where, data }: any) => {
        const target = findings.find((f) => f.id === where.id);
        if (target) Object.assign(target, data);
        return target;
      }),
    },
    findingTriage: {
      findMany: vi.fn(async () => [...triages.values()]),
      upsert: vi.fn(async ({ where, create, update }: any) => {
        const fp = where.repositoryId_fingerprint.fingerprint;
        const next = triages.has(fp) ? { ...triages.get(fp), ...update } : { ...create };
        triages.set(fp, next);
        return next;
      }),
    },
    idempotencyKey: {
      findUnique: vi.fn(async ({ where }: any) => {
        const k = `${where.userId_scope_key.scope}::${where.userId_scope_key.key}`;
        return idempStore.get(k) ?? null;
      }),
      create: vi.fn(async ({ data }: any) => {
        const k = `${data.scope}::${data.key}`;
        idempStore.set(k, data);
        return data;
      }),
    },
    auditLog: {
      create: vi.fn(async ({ data }: any) => {
        auditLogs.push(data);
        return { id: `audit-${auditLogs.length}`, ...data };
      }),
    },
  };

  const existingComments = overrides?.existingCommentBody
    ? [{ id: 501, body: overrides.existingCommentBody }]
    : [];

  const octokit = {
    rest: {
      repos: {
        getCollaboratorPermissionLevel: vi.fn(async () => ({
          data: { permission: overrides?.collaboratorPermission ?? "write" },
        })),
      },
      checks: {
        update: vi.fn(async (params: any) => ({ data: { id: params.check_run_id } })),
      },
      issues: {
        create: vi.fn(async () => ({
          data: {
            html_url: "https://github.com/example-org/sample-app/issues/77",
            number: 77,
          },
        })),
        listComments: vi.fn(async () => ({ data: existingComments })),
        createComment: vi.fn(async ({ body }: any) => ({ data: { id: 601, body } })),
        updateComment: vi.fn(async ({ comment_id, body }: any) => ({
          data: { id: comment_id, body },
        })),
      },
    },
  };

  return { prismaClient, octokit, findings, triages, auditLogs };
}

describe("Check Run requested_actions permission gating and handlers (#3273)", () => {
  it("builds requested_actions buttons only for roles allowed to act and hides them for viewers or clean scans", () => {
    const triagerButtons = buildCheckRunRequestedActions({
      findingsCount: 2,
      repositoryId: "repo-1",
      actor: { id: "u1", role: "TRIAGER" },
    });
    expect(triagerButtons.map((a) => a.identifier)).toEqual([
      CHECK_RUN_ACTION_IDS.DISMISS_FINDINGS,
      CHECK_RUN_ACTION_IDS.CREATE_ISSUE,
    ]);
    for (const btn of triagerButtons) {
      expect(btn.label.length).toBeLessThanOrEqual(20);
      expect(btn.description.length).toBeLessThanOrEqual(40);
      expect(btn.identifier.length).toBeLessThanOrEqual(20);
    }

    expect(
      buildCheckRunRequestedActions({
        findingsCount: 2,
        repositoryId: "repo-1",
        actor: { id: "u2", role: "VIEWER" },
      }),
    ).toEqual([]);

    expect(
      buildCheckRunRequestedActions({
        findingsCount: 2,
        repositoryId: "repo-1",
        collaboratorPermission: "read",
      }),
    ).toEqual([]);

    expect(
      buildCheckRunRequestedActions({
        findingsCount: 0,
        repositoryId: "repo-1",
        actor: { id: "u1", role: "ADMIN" },
      }),
    ).toEqual([]);
  });

  it("parses requested_action event fixtures accurately", () => {
    const dismissFixture = loadFixture("check_run.requested_action.dismiss.json");
    const parsedDismiss = parseCheckRunRequestedActionPayload(dismissFixture);
    expect(parsedDismiss).toMatchObject({
      actionIdentifier: "dismiss_findings",
      checkRunId: 950011,
      prNumber: 101,
      repositoryFullName: "example-org/sample-app",
      senderLogin: "octo-reviewer",
    });

    const issueFixture = loadFixture("check_run.requested_action.create_issue.json");
    const parsedIssue = parseCheckRunRequestedActionPayload(issueFixture);
    expect(parsedIssue).toMatchObject({
      actionIdentifier: "create_issue",
      checkRunId: 950012,
      prNumber: 101,
      senderLogin: "octo-reviewer",
    });
  });

  it("dismisses open findings idempotently, audits, and updates Check Run output and PR comment", async () => {
    const fixture = loadFixture("check_run.requested_action.dismiss.json");
    const { prismaClient, octokit, triages, auditLogs } = createHarness({
      collaboratorPermission: "write",
      userRole: "TRIAGER",
      existingCommentBody: `${SECUREFLOW_COMMENT_MARKER}\n### Report`,
    });

    const first = await handleCheckRunRequestedAction({
      payload: fixture,
      octokit,
      prismaClient: prismaClient as any,
      deliveryId: "del-dismiss-1",
    });

    expect(first).toMatchObject({
      status: "applied",
      actionIdentifier: "dismiss_findings",
      dismissedCount: 2,
    });
    expect(triages.get("fp-sql-1")?.status).toBe("FALSE_POSITIVE");
    expect(triages.get("fp-xss-2")?.status).toBe("FALSE_POSITIVE");
    expect(auditLogs).toHaveLength(1);
    expect(auditLogs[0]).toMatchObject({
      action: "CHECK_RUN_ACTION_DISMISS_FINDINGS",
      decision: "DISMISSED",
    });
    expect(octokit.rest.checks.update).toHaveBeenCalledWith(
      expect.objectContaining({
        check_run_id: 950011,
        conclusion: "success",
        actions: [],
      }),
    );
    expect(octokit.rest.issues.updateComment).toHaveBeenCalledTimes(1);
    expect(octokit.rest.issues.updateComment.mock.calls[0]?.[0]?.body).toContain(
      "@octo-reviewer dismissed 2 finding(s)",
    );

    // Replaying the same requested_action must be a safe idempotent no-op
    const replay = await handleCheckRunRequestedAction({
      payload: fixture,
      octokit,
      prismaClient: prismaClient as any,
      deliveryId: "del-dismiss-2",
    });
    expect(replay).toMatchObject({
      status: "idempotent_replay",
      actionIdentifier: "dismiss_findings",
      dismissedCount: 2,
    });
    expect(auditLogs).toHaveLength(1);
    expect(octokit.rest.checks.update).toHaveBeenCalledTimes(1);
  });

  it("creates a masked GitHub tracking issue idempotently, audits, and updates Check Run output", async () => {
    const fixture = loadFixture("check_run.requested_action.create_issue.json");
    const { prismaClient, octokit, findings, auditLogs } = createHarness({
      collaboratorPermission: "admin",
      userRole: "ADMIN",
    });

    const res = await handleCheckRunRequestedAction({
      payload: fixture,
      octokit,
      prismaClient: prismaClient as any,
      deliveryId: "del-issue-1",
    });

    expect(res).toMatchObject({
      status: "applied",
      actionIdentifier: "create_issue",
      issueUrl: "https://github.com/example-org/sample-app/issues/77",
      issueNumber: 77,
    });
    expect(findings[0]?.issueUrl).toBe("https://github.com/example-org/sample-app/issues/77");
    expect(findings[1]?.issueUrl).toBe("https://github.com/example-org/sample-app/issues/77");
    expect(auditLogs[0]).toMatchObject({
      action: "CHECK_RUN_ACTION_CREATE_ISSUE",
      decision: "CREATED",
    });
    const checkUpdateCall = octokit.rest.checks.update.mock.calls[0]?.[0];
    expect(checkUpdateCall.check_run_id).toBe(950012);
    expect(checkUpdateCall.output.summary).toContain(
      "https://github.com/example-org/sample-app/issues/77",
    );
    expect(checkUpdateCall.actions.map((a: any) => a.identifier)).toEqual(["dismiss_findings"]);
    expect(octokit.rest.issues.createComment).toHaveBeenCalledTimes(1);

    const replay = await handleCheckRunRequestedAction({
      payload: fixture,
      octokit,
      prismaClient: prismaClient as any,
      deliveryId: "del-issue-2",
    });
    expect(replay.status).toBe("idempotent_replay");
    expect(octokit.rest.issues.create).toHaveBeenCalledTimes(1);
  });

  it("denies and audits requested_action when sender lacks repository write access or is RBAC VIEWER", async () => {
    const fixture = loadFixture("check_run.requested_action.dismiss.json");
    const readOnlyHarness = createHarness({
      collaboratorPermission: "read",
      userRole: "TRIAGER",
    });

    const deniedRead = await handleCheckRunRequestedAction({
      payload: fixture,
      octokit: readOnlyHarness.octokit,
      prismaClient: readOnlyHarness.prismaClient as any,
      deliveryId: "del-denied-read",
    });

    expect(deniedRead.status).toBe("unauthorized");
    expect(readOnlyHarness.triages.size).toBe(0);
    expect(readOnlyHarness.octokit.rest.checks.update).not.toHaveBeenCalled();
    expect(readOnlyHarness.auditLogs[0]).toMatchObject({
      action: "CHECK_RUN_ACTION_DENIED",
      decision: "DENIED",
    });

    const viewerHarness = createHarness({
      collaboratorPermission: "write",
      userRole: "VIEWER",
    });
    const deniedViewer = await handleCheckRunRequestedAction({
      payload: fixture,
      octokit: viewerHarness.octokit,
      prismaClient: viewerHarness.prismaClient as any,
      deliveryId: "del-denied-viewer",
    });
    expect(deniedViewer.status).toBe("unauthorized");
    expect(viewerHarness.auditLogs[0]).toMatchObject({
      action: "CHECK_RUN_ACTION_DENIED",
      decision: "DENIED",
    });
  });
});
