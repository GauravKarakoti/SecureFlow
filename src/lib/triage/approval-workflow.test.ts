import { describe, expect, it, vi, beforeEach } from "vitest";
import {
  canUserApproveDismissal,
  createOrUpdatePendingDismissalRequest,
  DEFAULT_DISMISSAL_APPROVAL_POLICY,
  getDismissalApprovalPolicy,
  requiresDismissalApproval,
  reviewDismissalApprovalRequest,
  updateDismissalApprovalPolicy,
} from "./approval-workflow";
import { triagedVerdict } from "./verdict";
import { SUPPRESSED_STATUSES, isSuppressedStatus } from "./statuses";

function createInMemoryApprovalDb(initial?: {
  policy?: Record<string, unknown> | null;
  requests?: Record<string, unknown>[];
  triages?: Record<string, unknown>[];
}) {
  let policyRow: any = initial?.policy ?? null;
  const requests = new Map<string, any>(
    (initial?.requests ?? []).map((r: any) => [r.id, { ...r }]),
  );
  const triages = new Map<string, any>(
    (initial?.triages ?? []).map((t: any) => [`${t.repositoryId}:${t.fingerprint}`, { ...t }]),
  );
  const auditLogs: any[] = [];
  let seq = 1;

  const db: any = {
    auditLogs,
    triages,
    requests,
    dismissalApprovalPolicy: {
      findUnique: vi.fn(async () => (policyRow ? { ...policyRow } : null)),
      upsert: vi.fn(async ({ create, update }: any) => {
        policyRow = policyRow
          ? { ...policyRow, ...update, updatedAt: new Date() }
          : { id: "pol-1", createdAt: new Date(), updatedAt: new Date(), ...create };
        return { ...policyRow };
      }),
    },
    dismissalApprovalRequest: {
      findFirst: vi.fn(async ({ where }: any) => {
        for (const row of requests.values()) {
          if (
            (!where.repositoryId || row.repositoryId === where.repositoryId) &&
            (!where.fingerprint || row.fingerprint === where.fingerprint) &&
            (!where.state || row.state === where.state)
          ) {
            return { ...row };
          }
        }
        return null;
      }),
      findUnique: vi.fn(async ({ where }: any) => {
        const row = requests.get(where.id);
        return row ? { ...row } : null;
      }),
      create: vi.fn(async ({ data }: any) => {
        const id = `req-${seq++}`;
        const row = { id, createdAt: new Date(), updatedAt: new Date(), ...data };
        requests.set(id, row);
        return { ...row };
      }),
      update: vi.fn(async ({ where, data }: any) => {
        const existing = requests.get(where.id);
        if (!existing) throw new Error("Not found");
        const updated = { ...existing, ...data, updatedAt: new Date() };
        requests.set(where.id, updated);
        return { ...updated };
      }),
    },
    findingTriage: {
      upsert: vi.fn(async ({ where, create, update }: any) => {
        const key = `${where.repositoryId_fingerprint.repositoryId}:${where.repositoryId_fingerprint.fingerprint}`;
        const existing = triages.get(key);
        const next = existing ? { ...existing, ...update } : { id: `tr-${seq++}`, ...create };
        triages.set(key, next);
        return { ...next };
      }),
    },
    organizationMember: {
      findMany: vi.fn(async () => [{ organizationSlug: "default" }]),
    },
    auditLog: {
      findFirst: vi.fn(async () => (auditLogs.length > 0 ? auditLogs[auditLogs.length - 1] : null)),
      create: vi.fn(async ({ data }: any) => {
        const entry = { id: `audit-${seq++}`, ...data };
        auditLogs.push(entry);
        return entry;
      }),
    },
    $transaction: async (fn: (tx: any) => Promise<any>) => fn(db),
  };

  return db;
}

describe("Dismissal Approval Workflow (#3004)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("is off by default and does not require approval unless enabled", async () => {
    const db = createInMemoryApprovalDb({ policy: null });
    const policy = await getDismissalApprovalPolicy(db);

    expect(policy.enabled).toBe(false);
    expect(DEFAULT_DISMISSAL_APPROVAL_POLICY.enabled).toBe(false);
    expect(requiresDismissalApproval(policy, "CRITICAL")).toBe(false);
    expect(requiresDismissalApproval(policy, "HIGH")).toBe(false);
  });

  it("allows admins to configure severity triggers and designated approvers with audit log", async () => {
    const db = createInMemoryApprovalDb();

    const viewerRes = await updateDismissalApprovalPolicy(
      { id: "viewer-1", organizationRole: "VIEWER" },
      { enabled: true, requiredSeverities: ["CRITICAL", "HIGH"] },
      db,
    );
    expect(viewerRes.ok).toBe(false);
    expect(viewerRes.status).toBe(403);

    const adminRes = await updateDismissalApprovalPolicy(
      { id: "admin-1", organizationRole: "ADMIN" },
      {
        enabled: true,
        requiredSeverities: ["CRITICAL", "HIGH"],
        approverRoles: ["OWNER", "ADMIN"],
        approverUserIds: ["sec-lead-1"],
      },
      db,
    );

    expect(adminRes.ok).toBe(true);
    expect(adminRes.policy?.enabled).toBe(true);
    expect(adminRes.policy?.requiredSeverities).toEqual(["CRITICAL", "HIGH"]);
    expect(adminRes.policy?.approverUserIds).toEqual(["sec-lead-1"]);
    expect(db.auditLogs).toHaveLength(1);
    expect(db.auditLogs[0].action).toBe("DISMISSAL_APPROVAL_POLICY_UPDATED");
    expect(db.auditLogs[0].decision).toBe("ENABLED");
  });

  it("keeps high-severity dismissal in PENDING_APPROVAL so the gate continues to BLOCK", async () => {
    const db = createInMemoryApprovalDb({
      policy: {
        id: "pol-1",
        scopeKey: "default",
        enabled: true,
        requiredSeverities: ["CRITICAL", "HIGH"],
        approverRoles: ["OWNER", "ADMIN"],
        approverUserIds: [],
      },
    });

    const policy = await getDismissalApprovalPolicy(db);
    expect(requiresDismissalApproval(policy, "HIGH")).toBe(true);
    expect(requiresDismissalApproval(policy, "LOW")).toBe(false);

    const req = await createOrUpdatePendingDismissalRequest(
      {
        repositoryId: "repo-1",
        repoFullName: "acme/api",
        fingerprint: "fp-high-1",
        findingId: "finding-1",
        findingSeverity: "HIGH",
        requestedStatus: "DISMISSED",
        dismissalReason: "ACCEPTED_RISK",
        requestNote: "Mitigated at WAF layer",
        requestedById: "triager-1",
      },
      db,
    );

    expect(req.state).toBe("PENDING");
    const triage = db.triages.get("repo-1:fp-high-1");
    expect(triage.status).toBe("PENDING_APPROVAL");
    expect(triage.dismissedAt).toBeNull();

    // PENDING_APPROVAL must NOT count as suppressed for gate enforcement
    expect(isSuppressedStatus(triage.status)).toBe(false);
    const suppressedSet = new Set<string>(
      [...db.triages.values()]
        .filter((t: any) => SUPPRESSED_STATUSES.includes(t.status))
        .map((t: any) => t.fingerprint),
    );
    const verdict = triagedVerdict(
      [
        {
          fingerprint: "fp-high-1",
          type: "VULNERABILITY",
          severity: "HIGH",
          fileLocation: "src/server.ts",
          codeSnippet: "eval(req.body)",
          explanation: "Dangerous eval",
          lineStart: 12,
          lineEnd: 12,
        },
      ],
      suppressedSet,
      { blockOn: "HIGH", reviewOn: "MEDIUM", includeDefaults: true },
    );
    expect(verdict.decision).toBe("BLOCKED");
    expect(verdict.active).toHaveLength(1);
    expect(db.auditLogs[0].action).toBe("DISMISSAL_APPROVAL_REQUESTED");
  });

  it("prevents users from approving or rejecting their own dismissal request", async () => {
    const db = createInMemoryApprovalDb({
      policy: {
        id: "pol-1",
        scopeKey: "default",
        enabled: true,
        requiredSeverities: ["CRITICAL", "HIGH"],
        approverRoles: ["OWNER", "ADMIN"],
        approverUserIds: ["admin-1"],
      },
      requests: [
        {
          id: "req-self",
          repositoryId: "repo-1",
          repository: { id: "repo-1", fullName: "acme/api", userId: "admin-1" },
          fingerprint: "fp-crit-1",
          findingId: "finding-crit-1",
          findingSeverity: "CRITICAL",
          requestedStatus: "DISMISSED",
          dismissalReason: "WONT_FIX",
          requestNote: "Need temporary exception",
          expiresAt: null,
          state: "PENDING",
          requestedById: "admin-1",
          requestedBy: { id: "admin-1", name: "Alice", email: "alice@acme.test", codename: null },
          reviewedById: null,
          reviewedBy: null,
          reviewComment: null,
          reviewedAt: null,
          createdAt: new Date(),
          updatedAt: new Date(),
        },
      ],
      triages: [
        {
          repositoryId: "repo-1",
          fingerprint: "fp-crit-1",
          status: "PENDING_APPROVAL",
        },
      ],
    });

    const selfApprove = await reviewDismissalApprovalRequest(
      { id: "admin-1", organizationRole: "OWNER" },
      { requestId: "req-self", decision: "APPROVE", comment: "Self approving" },
      db,
    );
    expect(selfApprove.ok).toBe(false);
    expect(selfApprove.status).toBe(403);
    expect(selfApprove.error).toMatch(/own dismissal request/i);
    expect(db.requests.get("req-self").state).toBe("PENDING");
    expect(db.triages.get("repo-1:fp-crit-1").status).toBe("PENDING_APPROVAL");

    const selfReject = await reviewDismissalApprovalRequest(
      { id: "admin-1", organizationRole: "OWNER" },
      { requestId: "req-self", decision: "REJECT", comment: "Self reject" },
      db,
    );
    expect(selfReject.ok).toBe(false);
    expect(selfReject.status).toBe(403);
  });

  it("blocks non-approvers and lets designated approvers approve or reject with audit logs", async () => {
    const baseRequest = {
      repositoryId: "repo-1",
      repository: { id: "repo-1", fullName: "acme/api", userId: "owner-1" },
      fingerprint: "fp-high-2",
      findingId: "finding-2",
      findingSeverity: "HIGH",
      requestedStatus: "DISMISSED",
      dismissalReason: "FALSE_POSITIVE",
      requestNote: "Sanitized upstream",
      expiresAt: null,
      state: "PENDING",
      requestedById: "triager-1",
      requestedBy: { id: "triager-1", name: "Bob", email: "bob@acme.test", codename: null },
      reviewedById: null,
      reviewedBy: null,
      reviewComment: null,
      reviewedAt: null,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const dbApprove = createInMemoryApprovalDb({
      policy: {
        id: "pol-1",
        scopeKey: "default",
        enabled: true,
        requiredSeverities: ["CRITICAL", "HIGH"],
        approverRoles: ["OWNER", "ADMIN"],
        approverUserIds: ["sec-lead-1"],
      },
      requests: [{ ...baseRequest, id: "req-approve" }],
      triages: [{ repositoryId: "repo-1", fingerprint: "fp-high-2", status: "PENDING_APPROVAL" }],
    });

    // Non-approver TRIAGER cannot approve
    const nonApproverRes = await reviewDismissalApprovalRequest(
      { id: "triager-2", role: "TRIAGER" },
      { requestId: "req-approve", decision: "APPROVE", comment: "LGTM" },
      dbApprove,
    );
    expect(nonApproverRes.ok).toBe(false);
    expect(nonApproverRes.status).toBe(403);

    // Explicitly designated approver approves with comment
    const approveRes = await reviewDismissalApprovalRequest(
      { id: "sec-lead-1", role: "TRIAGER" },
      { requestId: "req-approve", decision: "APPROVE", comment: "Verified sanitizer in gateway" },
      dbApprove,
    );
    expect(approveRes.ok).toBe(true);
    expect(approveRes.request?.state).toBe("APPROVED");
    expect(approveRes.request?.reviewComment).toBe("Verified sanitizer in gateway");
    expect(dbApprove.triages.get("repo-1:fp-high-2").status).toBe("DISMISSED");
    expect(dbApprove.triages.get("repo-1:fp-high-2").dismissedAt).toBeInstanceOf(Date);
    expect(dbApprove.auditLogs).toHaveLength(1);
    expect(dbApprove.auditLogs[0].action).toBe("DISMISSAL_APPROVAL_APPROVED");
    expect(dbApprove.auditLogs[0].metadata.reviewComment).toBe("Verified sanitizer in gateway");

    // Designated admin rejects another request with comment -> finding returns to OPEN & stays blocking
    const dbReject = createInMemoryApprovalDb({
      policy: {
        id: "pol-1",
        scopeKey: "default",
        enabled: true,
        requiredSeverities: ["CRITICAL", "HIGH"],
        approverRoles: ["OWNER", "ADMIN"],
        approverUserIds: [],
      },
      requests: [{ ...baseRequest, id: "req-reject" }],
      triages: [{ repositoryId: "repo-1", fingerprint: "fp-high-2", status: "PENDING_APPROVAL" }],
    });

    const rejectRes = await reviewDismissalApprovalRequest(
      { id: "admin-1", organizationRole: "ADMIN" },
      { requestId: "req-reject", decision: "REJECT", comment: "Fix required before merge" },
      dbReject,
    );
    expect(rejectRes.ok).toBe(true);
    expect(rejectRes.request?.state).toBe("REJECTED");
    expect(dbReject.triages.get("repo-1:fp-high-2").status).toBe("OPEN");
    expect(dbReject.triages.get("repo-1:fp-high-2").note).toContain("Fix required before merge");
    expect(dbReject.auditLogs).toHaveLength(1);
    expect(dbReject.auditLogs[0].action).toBe("DISMISSAL_APPROVAL_REJECTED");
    expect(dbReject.auditLogs[0].metadata.reviewComment).toBe("Fix required before merge");
  });

  it("canUserApproveDismissal enforces role, explicit approver list, and self-review prohibition", () => {
    const policy = {
      approverRoles: ["ADMIN"] as ("OWNER" | "ADMIN" | "TRIAGER")[],
      approverUserIds: ["custom-approver"],
    };

    expect(
      canUserApproveDismissal({ id: "user-a", organizationRole: "ADMIN" }, policy, {
        requestedById: "user-a",
      }).allowed,
    ).toBe(false);

    expect(
      canUserApproveDismissal({ id: "custom-approver", role: "TRIAGER" }, policy, {
        requestedById: "user-a",
      }).allowed,
    ).toBe(true);

    expect(
      canUserApproveDismissal({ id: "triager-other", role: "TRIAGER" }, policy, {
        requestedById: "user-a",
      }).allowed,
    ).toBe(false);
  });
});
