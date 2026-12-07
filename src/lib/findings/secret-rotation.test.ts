import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("@/lib/prisma", () => ({ default: {} }));
vi.mock("@/lib/audit/user-filter-cache", () => ({ invalidateCachedUserFilters: vi.fn() }));

import {
  CLEAR_ROTATION_FIELDS,
  MAX_ROTATION_NOTE_LENGTH,
  getRotationState,
  redactRotationNote,
  reopenReintroducedSecrets,
  rotationFieldsForStatus,
} from "@/lib/findings/secret-rotation";

// Fake credentials only.
const FAKE_GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
const FAKE_STRIPE = "sk_live_" + "51HxFakeFakeFakeFake1234567890";
const FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE";

describe("getRotationState", () => {
  it("is pending for a resolved SECRET with no confirmation", () => {
    expect(getRotationState({ type: "SECRET", status: "RESOLVED" })).toBe("pending");
    expect(
      getRotationState({ type: "SECRET", status: "RESOLVED", rotationConfirmedAt: null }),
    ).toBe("pending");
  });

  it("is confirmed once a confirmation time exists", () => {
    expect(
      getRotationState({ type: "SECRET", status: "RESOLVED", rotationConfirmedAt: new Date() }),
    ).toBe("confirmed");
  });

  it("has no label for open, dismissed or other statuses of a secret", () => {
    for (const status of ["OPEN", "DISMISSED", "FALSE_POSITIVE", "IGNORED", undefined, null]) {
      expect(getRotationState({ type: "SECRET", status })).toBeNull();
    }
  });

  it("has no label for non-secret findings, resolved or not", () => {
    expect(getRotationState({ type: "VULNERABILITY", status: "RESOLVED" })).toBeNull();
    expect(getRotationState({ type: "MISCONFIG", status: "RESOLVED" })).toBeNull();
    expect(getRotationState({ type: undefined, status: "RESOLVED" })).toBeNull();
  });
});

describe("redactRotationNote", () => {
  it.each([
    ["GitHub token", FAKE_GH],
    ["Stripe key", FAKE_STRIPE],
    ["AWS access key", FAKE_AWS],
  ])("removes a %s from the note", (_label, token) => {
    const out = redactRotationNote(`Rotated in the vault, old value was ${token} ok`);
    expect(out).not.toContain(token);
    expect(out).toContain("Rotated in the vault");
  });

  it("removes assignments, bearer tokens and private key blocks", () => {
    const out = redactRotationNote(
      "api_key=hunter2hunter2 and Bearer abcdefghijklmnop1234 -----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----",
    );
    expect(out).not.toContain("hunter2hunter2");
    expect(out).not.toContain("abcdefghijklmnop1234");
    expect(out).not.toContain("MIIabc");
  });

  it("leaves an ordinary note alone", () => {
    const note = "Revoked in AWS console, ticket SEC-42, new key issued";
    expect(redactRotationNote(note)).toBe(note);
  });

  it("caps the stored length", () => {
    expect(redactRotationNote("x ".repeat(2000)).length).toBeLessThanOrEqual(
      MAX_ROTATION_NOTE_LENGTH,
    );
  });
});

describe("rotationFieldsForStatus", () => {
  it("clears the confirmation for every status except RESOLVED", () => {
    for (const status of ["OPEN", "DISMISSED", "FALSE_POSITIVE", "IGNORED"]) {
      expect(rotationFieldsForStatus(status)).toEqual(CLEAR_ROTATION_FIELDS);
    }
    expect(rotationFieldsForStatus("RESOLVED")).toEqual({});
  });
});

describe("reopenReintroducedSecrets", () => {
  const REPO = "repo-1";
  let findMany: ReturnType<typeof vi.fn>;
  let updateMany: ReturnType<typeof vi.fn>;
  let auditCreate: ReturnType<typeof vi.fn>;
  let db: any;

  beforeEach(() => {
    findMany = vi.fn().mockResolvedValue([]);
    updateMany = vi.fn().mockResolvedValue({ count: 1 });
    auditCreate = vi.fn().mockResolvedValue({});
    db = {
      findingTriage: { findMany, updateMany },
      auditLog: { create: auditCreate },
    };
  });

  it("reopens a resolved secret, clears the confirmation and writes an audit entry", async () => {
    findMany.mockResolvedValue([{ fingerprint: "fp-1", rotationConfirmedAt: new Date() }]);
    const res = await reopenReintroducedSecrets({
      repositoryId: REPO,
      currentFindings: [{ fingerprint: "fp-1", type: "SECRET" }],
      userId: "u1",
      repoFullName: "acme/app",
      db,
    });

    expect(res).toEqual({ reopenedCount: 1, reopenedFingerprints: ["fp-1"] });
    expect(findMany.mock.calls[0][0].where).toEqual({
      repositoryId: REPO,
      fingerprint: { in: ["fp-1"] },
      status: "RESOLVED",
    });
    const call = updateMany.mock.calls[0][0];
    expect(call.where).toEqual({ repositoryId: REPO, fingerprint: "fp-1", status: "RESOLVED" });
    expect(call.data).toMatchObject({
      status: "OPEN",
      resolvedAt: null,
      resolvedCommitSha: null,
      rotationConfirmedAt: null,
      rotationConfirmedById: null,
      rotationNote: null,
    });
    const audit = auditCreate.mock.calls[0][0].data;
    expect(audit.action).toBe("SECRET REINTRODUCED");
    expect(audit.metadata).toMatchObject({
      fingerprint: "fp-1",
      rotationWasConfirmed: true,
      rotationConfirmationCleared: true,
    });
  });

  it("reopens a pending (unconfirmed) secret too", async () => {
    findMany.mockResolvedValue([{ fingerprint: "fp-1", rotationConfirmedAt: null }]);
    const res = await reopenReintroducedSecrets({
      repositoryId: REPO,
      currentFindings: [{ fingerprint: "fp-1", type: "SECRET" }],
      userId: "u1",
      db,
    });
    expect(res.reopenedCount).toBe(1);
    expect(auditCreate.mock.calls[0][0].data.metadata.rotationWasConfirmed).toBe(false);
  });

  it("normalises the scanner's type string (e.g. 'secret')", async () => {
    findMany.mockResolvedValue([{ fingerprint: "fp-1", rotationConfirmedAt: null }]);
    const res = await reopenReintroducedSecrets({
      repositoryId: REPO,
      currentFindings: [{ fingerprint: "fp-1", type: "secret" }],
      db,
    });
    expect(res.reopenedCount).toBe(1);
  });

  it("does not look at non-secret findings or findings without a fingerprint", async () => {
    const res = await reopenReintroducedSecrets({
      repositoryId: REPO,
      currentFindings: [
        { fingerprint: "fp-v", type: "VULNERABILITY" },
        { fingerprint: "fp-m", type: "MISCONFIG" },
        { type: "SECRET" },
        { fingerprint: "", type: "SECRET" },
      ],
      userId: "u1",
      db,
    });
    expect(res).toEqual({ reopenedCount: 0, reopenedFingerprints: [] });
    expect(findMany).not.toHaveBeenCalled();
    expect(updateMany).not.toHaveBeenCalled();
    expect(auditCreate).not.toHaveBeenCalled();
  });

  it("only queries RESOLVED rows, so a dismissed secret is untouched", async () => {
    // The status filter is part of the query: a dismissed row never comes back.
    await reopenReintroducedSecrets({
      repositoryId: REPO,
      currentFindings: [{ fingerprint: "fp-d", type: "SECRET" }],
      userId: "u1",
      db,
    });
    expect(findMany.mock.calls[0][0].where.status).toBe("RESOLVED");
    expect(updateMany).not.toHaveBeenCalled();
  });

  it("is idempotent: a concurrent change (count 0) is skipped and not audited", async () => {
    findMany.mockResolvedValue([{ fingerprint: "fp-1", rotationConfirmedAt: null }]);
    updateMany.mockResolvedValue({ count: 0 });
    const res = await reopenReintroducedSecrets({
      repositoryId: REPO,
      currentFindings: [{ fingerprint: "fp-1", type: "SECRET" }],
      userId: "u1",
      db,
    });
    expect(res.reopenedCount).toBe(0);
    expect(auditCreate).not.toHaveBeenCalled();
  });

  it("de-duplicates repeated fingerprints and skips the audit entry without a user", async () => {
    findMany.mockResolvedValue([{ fingerprint: "fp-1", rotationConfirmedAt: null }]);
    const res = await reopenReintroducedSecrets({
      repositoryId: REPO,
      currentFindings: [
        { fingerprint: "fp-1", type: "SECRET" },
        { fingerprint: "fp-1", type: "SECRET" },
      ],
      db,
    });
    expect(findMany.mock.calls[0][0].where.fingerprint).toEqual({ in: ["fp-1"] });
    expect(res.reopenedCount).toBe(1);
    expect(auditCreate).not.toHaveBeenCalled();
  });

  it("does nothing without a repository id", async () => {
    const res = await reopenReintroducedSecrets({
      repositoryId: "",
      currentFindings: [{ fingerprint: "fp-1", type: "SECRET" }],
      db,
    });
    expect(res.reopenedCount).toBe(0);
    expect(findMany).not.toHaveBeenCalled();
  });
});
