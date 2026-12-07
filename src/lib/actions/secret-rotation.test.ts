import { describe, it, expect, vi, beforeEach } from "vitest";

/**
 * End-to-end lifecycle for #2466 against an in-memory database. The resolution
 * (`autoResolveFixedFindings`), confirmation (`confirmSecretRotation`) and
 * reintroduction (`reopenReintroducedSecrets`) code under test is the real code.
 */

const mockAuth = vi.fn();
vi.mock("@/auth", () => ({ auth: () => mockAuth() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("@/lib/audit/user-filter-cache", () => ({ invalidateCachedUserFilters: vi.fn() }));

type Triage = Record<string, any>;
const state = {
  triage: new Map<string, Triage>(),
  audits: [] as any[],
  findings: [] as Array<{ fingerprint: string; type: string; repositoryId: string }>,
  scans: [] as any[],
  repos: [{ id: "repo-1", fullName: "acme/app", userId: "owner-1" }],
};
const key = (r: string, f: string) => `${r}:${f}`;
const matchStatus = (row: Triage, where: any) =>
  (where.status === undefined || row.status === where.status) &&
  (where.rotationConfirmedAt === undefined ||
    (row.rotationConfirmedAt ?? null) === where.rotationConfirmedAt);

vi.mock("@/lib/prisma", () => {
  const fake = {
    repository: {
      findFirst: async ({ where }: any) =>
        state.repos.find((r) => r.id === where.id && r.userId === where.userId) ?? null,
    },
    finding: {
      findFirst: async ({ where }: any) =>
        state.findings.find(
          (f) =>
            f.fingerprint === where.fingerprint &&
            f.type === where.type &&
            f.repositoryId === where.scanResult.pullRequest.repositoryId,
        ) ?? null,
    },
    scanResult: { findMany: async () => state.scans },
    findingTriage: {
      findUnique: async ({ where }: any) => {
        const k = where.repositoryId_fingerprint;
        return state.triage.get(key(k.repositoryId, k.fingerprint)) ?? null;
      },
      findMany: async ({ where }: any) =>
        [...state.triage.values()].filter(
          (r) =>
            r.repositoryId === where.repositoryId &&
            (!where.fingerprint?.in || where.fingerprint.in.includes(r.fingerprint)) &&
            (where.status === undefined || r.status === where.status),
        ),
      upsert: async ({ where, create, update }: any) => {
        const k = where.repositoryId_fingerprint;
        const id = key(k.repositoryId, k.fingerprint);
        const existing = state.triage.get(id);
        state.triage.set(id, existing ? { ...existing, ...update } : { ...create });
      },
      updateMany: async ({ where, data }: any) => {
        const id = key(where.repositoryId, where.fingerprint);
        const row = state.triage.get(id);
        if (!row || !matchStatus(row, where)) return { count: 0 };
        state.triage.set(id, { ...row, ...data });
        return { count: 1 };
      },
    },
    auditLog: {
      create: async ({ data }: any) => {
        state.audits.push(data);
      },
    },
  };
  return { default: fake };
});

import { confirmSecretRotation } from "@/lib/actions/secret-rotation";
import { autoResolveFixedFindings } from "@/lib/findings/auto-resolve";
import { getRotationState, reopenReintroducedSecrets } from "@/lib/findings/secret-rotation";

const REPO = "repo-1";
const FP = "f".repeat(64);
const FAKE_TOKEN = "ghp_" + "Zy9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe9Dc8";
const triager = { user: { id: "owner-1", roles: ["TRIAGER"] } };

function row(): Triage | undefined {
  return state.triage.get(key(REPO, FP));
}
function rotation() {
  const r = row();
  return getRotationState({
    type: "SECRET",
    status: r?.status ?? "OPEN",
    rotationConfirmedAt: r?.rotationConfirmedAt,
  });
}

/** A scan of the PR in which the secret was present, then a later scan without it. */
async function removeSecretInLaterCommit(type = "SECRET") {
  state.scans = [
    {
      id: "scan-1",
      findings: [{ fingerprint: FP, fileLocation: "src/config.ts:3", createdAt: new Date() }],
    },
  ];
  state.findings = [{ fingerprint: FP, type, repositoryId: REPO }];
  return autoResolveFixedFindings({
    repositoryId: REPO,
    pullRequestId: "pr-1",
    headSha: "abcdef1234567",
    currentFindings: [],
    fileChanges: [{ filename: "src/config.ts" }],
    userId: "owner-1",
    repoFullName: "acme/app",
    currentScanResultId: "scan-2",
  });
}

describe("secret rotation confirmation (#2466)", () => {
  beforeEach(() => {
    state.triage.clear();
    state.audits = [];
    state.findings = [];
    state.scans = [];
    mockAuth.mockResolvedValue(triager);
  });

  it("happy path: removed -> Rotation pending -> confirmed with actor, time and note", async () => {
    const resolved = await removeSecretInLaterCommit();
    expect(resolved.resolvedFingerprints).toEqual([FP]);
    expect(row()?.status).toBe("RESOLVED");
    expect(rotation()).toBe("pending");

    const before = Date.now();
    const res = await confirmSecretRotation({
      repositoryId: REPO,
      fingerprint: FP,
      note: "Rotated in AWS console, ticket SEC-42",
    });
    expect(res).toEqual({ ok: true });

    const r = row()!;
    expect(rotation()).toBe("confirmed");
    expect(r.rotationConfirmedById).toBe("owner-1");
    expect(r.rotationConfirmedAt.getTime()).toBeGreaterThanOrEqual(before);
    expect(r.rotationNote).toBe("Rotated in AWS console, ticket SEC-42");
    // The resolution itself is unchanged.
    expect(r.status).toBe("RESOLVED");

    const audit = state.audits.find((a) => a.action === "SECRET ROTATION CONFIRMED");
    expect(audit).toBeTruthy();
    expect(audit.userId).toBe("owner-1");
    expect(audit.metadata.fingerprint).toBe(FP);
    expect(audit.metadata.note).toBe("Rotated in AWS console, ticket SEC-42");
  });

  it("reintroduced secret: detected again after confirmation -> Open, confirmation cleared", async () => {
    await removeSecretInLaterCommit();
    await confirmSecretRotation({ repositoryId: REPO, fingerprint: FP, note: "Revoked the key" });
    expect(rotation()).toBe("confirmed");

    const res = await reopenReintroducedSecrets({
      repositoryId: REPO,
      currentFindings: [{ fingerprint: FP, type: "SECRET" }],
      userId: "owner-1",
      repoFullName: "acme/app",
    });
    expect(res.reopenedFingerprints).toEqual([FP]);

    const r = row()!;
    expect(r.status).toBe("OPEN");
    expect(r.rotationConfirmedAt).toBeNull();
    expect(r.rotationConfirmedById).toBeNull();
    expect(r.rotationNote).toBeNull();
    expect(r.resolvedCommitSha).toBeNull();
    expect(rotation()).toBeNull();
    expect(state.audits.some((a) => a.action === "SECRET REINTRODUCED")).toBe(true);
  });

  it("is idempotent: reintroducing twice reopens once and a second confirm is refused", async () => {
    await removeSecretInLaterCommit();
    expect(
      (await confirmSecretRotation({ repositoryId: REPO, fingerprint: FP, note: "done ok" })).ok,
    ).toBe(true);
    const again = await confirmSecretRotation({
      repositoryId: REPO,
      fingerprint: FP,
      note: "again ok",
    });
    expect(again).toEqual({ ok: false, error: "Rotation is already confirmed" });
    expect(row()?.rotationNote).toBe("done ok");

    const args = {
      repositoryId: REPO,
      currentFindings: [{ fingerprint: FP, type: "SECRET" }],
      userId: "owner-1",
    };
    expect((await reopenReintroducedSecrets(args)).reopenedCount).toBe(1);
    expect((await reopenReintroducedSecrets(args)).reopenedCount).toBe(0);
    expect(state.audits.filter((a) => a.action === "SECRET REINTRODUCED")).toHaveLength(1);
  });

  it("a removed secret after reintroduction goes back to pending, not confirmed", async () => {
    await removeSecretInLaterCommit();
    await confirmSecretRotation({ repositoryId: REPO, fingerprint: FP, note: "Revoked the key" });
    await reopenReintroducedSecrets({
      repositoryId: REPO,
      currentFindings: [{ fingerprint: FP, type: "SECRET" }],
    });
    await removeSecretInLaterCommit();
    expect(row()?.status).toBe("RESOLVED");
    expect(rotation()).toBe("pending");
  });

  describe("refused requests change nothing", () => {
    async function expectRefused(input: any, error: string | RegExp) {
      const snapshot = JSON.stringify([...state.triage.entries()]);
      const auditCount = state.audits.length;
      const res = await confirmSecretRotation(input);
      expect(res.ok).toBe(false);
      expect(res.error).toMatch(error);
      expect(JSON.stringify([...state.triage.entries()])).toBe(snapshot);
      expect(state.audits).toHaveLength(auditCount);
    }

    it("without a session", async () => {
      await removeSecretInLaterCommit();
      mockAuth.mockResolvedValue(null);
      await expectRefused(
        { repositoryId: REPO, fingerprint: FP, note: "rotated" },
        "Not authenticated",
      );
    });

    it("without the triage permission (viewer)", async () => {
      await removeSecretInLaterCommit();
      mockAuth.mockResolvedValue({ user: { id: "owner-1", roles: ["VIEWER"] } });
      await expectRefused(
        { repositoryId: REPO, fingerprint: FP, note: "rotated" },
        /Permission denied/,
      );
    });

    it("in a repository the caller does not own", async () => {
      await removeSecretInLaterCommit();
      mockAuth.mockResolvedValue({ user: { id: "someone-else", roles: ["TRIAGER"] } });
      await expectRefused(
        { repositoryId: REPO, fingerprint: FP, note: "rotated" },
        "Repository not found",
      );
    });

    it("on a non-secret finding", async () => {
      await removeSecretInLaterCommit("VULNERABILITY");
      expect(row()?.status).toBe("RESOLVED");
      await expectRefused(
        { repositoryId: REPO, fingerprint: FP, note: "rotated" },
        /secret finding/,
      );
    });

    it("on an unresolved finding (no triage row, or open)", async () => {
      state.findings = [{ fingerprint: FP, type: "SECRET", repositoryId: REPO }];
      await expectRefused({ repositoryId: REPO, fingerprint: FP, note: "rotated" }, /resolved/);
      state.triage.set(key(REPO, FP), { repositoryId: REPO, fingerprint: FP, status: "OPEN" });
      await expectRefused({ repositoryId: REPO, fingerprint: FP, note: "rotated" }, /resolved/);
    });

    it("on a dismissed secret", async () => {
      state.findings = [{ fingerprint: FP, type: "SECRET", repositoryId: REPO }];
      state.triage.set(key(REPO, FP), { repositoryId: REPO, fingerprint: FP, status: "DISMISSED" });
      await expectRefused({ repositoryId: REPO, fingerprint: FP, note: "rotated" }, /resolved/);
    });

    it.each(["", "    ", "abcd", "  ab  "])(
      "with a note shorter than 5 characters (%j)",
      async (note) => {
        await removeSecretInLaterCommit();
        await expectRefused({ repositoryId: REPO, fingerprint: FP, note }, /at least 5/);
      },
    );

    it("without a finding reference or with a non-string note", async () => {
      await removeSecretInLaterCommit();
      await expectRefused(
        { repositoryId: "", fingerprint: FP, note: "rotated" },
        "Missing finding reference",
      );
      await expectRefused({ repositoryId: REPO, fingerprint: FP, note: undefined }, /at least 5/);
    });
  });

  it("accepts a note of exactly 5 characters", async () => {
    await removeSecretInLaterCommit();
    expect(
      (await confirmSecretRotation({ repositoryId: REPO, fingerprint: FP, note: "  12345 " })).ok,
    ).toBe(true);
    expect(row()?.rotationNote).toBe("12345");
  });

  it("unsafe note: a pasted token is neither stored nor logged in clear text", async () => {
    await removeSecretInLaterCommit();
    const consoleSpies = (["log", "info", "warn", "error"] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => {}),
    );
    const res = await confirmSecretRotation({
      repositoryId: REPO,
      fingerprint: FP,
      note: `Rotated, old token was ${FAKE_TOKEN} and it is dead`,
    });
    expect(res.ok).toBe(true);

    expect(JSON.stringify([...state.triage.values()])).not.toContain(FAKE_TOKEN);
    expect(JSON.stringify(state.audits)).not.toContain(FAKE_TOKEN);
    expect(row()?.rotationNote).toContain("Rotated, old token was");
    for (const spy of consoleSpies) {
      expect(JSON.stringify(spy.mock.calls)).not.toContain(FAKE_TOKEN);
      spy.mockRestore();
    }
  });

  it("the audit entry holds the fingerprint and metadata only, never a secret value", async () => {
    await removeSecretInLaterCommit();
    await confirmSecretRotation({
      repositoryId: REPO,
      fingerprint: FP,
      note: `password=${FAKE_TOKEN}`,
    });
    const audit = state.audits.find((a) => a.action === "SECRET ROTATION CONFIRMED");
    expect(JSON.stringify(audit)).not.toContain(FAKE_TOKEN);
  });

  describe("regression", () => {
    it("a resolved non-secret finding gets no rotation label", async () => {
      await removeSecretInLaterCommit("VULNERABILITY");
      expect(row()?.status).toBe("RESOLVED");
      expect(getRotationState({ type: "VULNERABILITY", status: row()?.status })).toBeNull();
    });

    it("a dismissed secret keeps its status, gets no label, and is not reopened by re-detection", async () => {
      state.triage.set(key(REPO, FP), {
        repositoryId: REPO,
        fingerprint: FP,
        status: "DISMISSED",
      });
      expect(rotation()).toBeNull();
      const res = await reopenReintroducedSecrets({
        repositoryId: REPO,
        currentFindings: [{ fingerprint: FP, type: "SECRET" }],
        userId: "owner-1",
      });
      expect(res.reopenedCount).toBe(0);
      expect(row()?.status).toBe("DISMISSED");
    });

    it("a resolved non-secret finding is not reopened when detected again", async () => {
      await removeSecretInLaterCommit("VULNERABILITY");
      const res = await reopenReintroducedSecrets({
        repositoryId: REPO,
        currentFindings: [{ fingerprint: FP, type: "VULNERABILITY" }],
        userId: "owner-1",
      });
      expect(res.reopenedCount).toBe(0);
      expect(row()?.status).toBe("RESOLVED");
    });

    it("auto-resolve of a still-present secret is unchanged (nothing resolved)", async () => {
      state.scans = [
        {
          id: "scan-1",
          findings: [{ fingerprint: FP, fileLocation: "a.ts", createdAt: new Date() }],
        },
      ];
      const res = await autoResolveFixedFindings({
        repositoryId: REPO,
        pullRequestId: "pr-1",
        headSha: "abcdef1234567",
        currentFindings: [{ fingerprint: FP, fileLocation: "a.ts" }],
        currentScanResultId: "scan-2",
      });
      expect(res.resolvedCount).toBe(0);
      expect(row()).toBeUndefined();
    });
  });
});
