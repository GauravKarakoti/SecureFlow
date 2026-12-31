import crypto from "node:crypto";
import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import {
  resolveCascadeLegalHoldExclusions,
  verifyArchiveIntegrityBeforePurge,
} from "./legal-hold-archive-reconciler";
import { cleanupDataRetention } from "./cleanup";
import { verifyRetentionArchivePayload, writeVerifiedRetentionArchiveFile } from "./archive";

describe("legal-hold-archive-reconciler (#3384)", () => {
  it("excludes rows cascading from active ORG/INSTALLATION/REPOSITORY/FINDING holds while allowing expired holds", () => {
    const nowMs = 5_000_000;
    const res = resolveCascadeLegalHoldExclusions({
      candidates: [
        { id: "f-org-held", organizationId: "org-frozen", repositoryId: "r-1" },
        { id: "f-repo-held", organizationId: "org-ok", repositoryId: "r-held" },
        { id: "f-expired-hold", organizationId: "org-expired", repositoryId: "r-2" },
        { id: "f-free", organizationId: "org-ok", repositoryId: "r-free" },
      ],
      activeHolds: [
        { id: "hold-org", scope: "ORG", targetId: "org-frozen", expiresAtMs: null },
        { id: "hold-repo", scope: "REPOSITORY", targetId: "r-held", expiresAtMs: nowMs + 60_000 },
        { id: "hold-exp", scope: "ORG", targetId: "org-expired", expiresAtMs: nowMs - 1_000 },
        { id: "hold-rel", scope: "REPOSITORY", targetId: "r-free", released: true },
      ],
      nowMs,
    });

    expect(res.skippedDueToLegalHoldCount).toBe(2);
    expect(res.heldIds).toEqual(["f-org-held", "f-repo-held"]);
    expect(res.eligibleIds).toEqual(["f-expired-hold", "f-free"]);
  });

  it("aborts purge if archive checksum mismatches or expected row IDs are truncated", () => {
    const jsonl = [
      JSON.stringify({ recordType: "finding", data: { id: "f-1" } }),
      JSON.stringify({ recordType: "finding", data: { id: "f-2" } }),
    ].join("\n");
    const gz = gzipSync(Buffer.from(jsonl, "utf8"));
    const goodSha = crypto.createHash("sha256").update(gz).digest("hex");

    const ok = verifyArchiveIntegrityBeforePurge({
      expectedRowIds: ["f-1", "f-2"],
      archivedPayload: gz,
      expectedSha256: goodSha,
    });
    expect(ok.authorized).toBe(true);
    expect(ok.status).toBe("VERIFIED");

    const badSha = verifyArchiveIntegrityBeforePurge({
      expectedRowIds: ["f-1", "f-2"],
      archivedPayload: gz,
      expectedSha256: "0".repeat(64),
    });
    expect(badSha.authorized).toBe(false);
    expect(badSha.status).toBe("ABORTED_ARCHIVE_MISMATCH");

    const truncated = verifyArchiveIntegrityBeforePurge({
      expectedRowIds: ["f-1", "f-2", "f-3"],
      archivedPayload: gz,
      expectedSha256: goodSha,
    });
    expect(truncated.authorized).toBe(false);
    expect(truncated.missingRowIds).toEqual(["f-3"]);
  });

  it("wires legal holds and verified archiving directly into cleanup and archive modules", async () => {
    const writtenPayloads: Buffer[] = [];
    const verified = await writeVerifiedRetentionArchiveFile({
      archiveDir: "/tmp/nonexistent-test-dir",
      filePrefix: "ret",
      records: [
        {
          recordType: "finding",
          retentionCutoff: "2026-01-01T00:00:00.000Z",
          data: { id: "row-1", severity: "LOW" },
        },
      ],
      writer: async (_filePath, data) => {
        writtenPayloads.push(data);
      },
    });
    expect(verified).not.toBeNull();
    expect(verified!.verification.authorized).toBe(true);
    expect(
      verifyRetentionArchivePayload({
        expectedRowIds: ["row-1"],
        archivedPayload: writtenPayloads[0]!,
        expectedSha256: verified!.sha256,
      }).authorized,
    ).toBe(true);

    const oldDate = new Date("2025-01-01T00:00:00.000Z");
    const findingsStore = [
      { id: "f-held", repositoryId: "repo-held", createdAt: oldDate },
      { id: "f-delete", repositoryId: "repo-open", createdAt: oldDate },
    ];
    const deleteManyFinding = vi.fn(async ({ where }: any) => {
      const ids: string[] = where.id.in;
      for (let i = findingsStore.length - 1; i >= 0; i--) {
        if (ids.includes(findingsStore[i]!.id)) findingsStore.splice(i, 1);
      }
      return { count: ids.length };
    });

    const db: any = {
      finding: {
        count: vi.fn(async () => findingsStore.length),
        findMany: vi.fn(async () => [...findingsStore]),
        deleteMany: deleteManyFinding,
      },
      auditLog: {
        count: vi.fn(async () => 0),
        findMany: vi.fn(async () => []),
        deleteMany: vi.fn(async () => ({ count: 0 })),
        create: vi.fn(async () => ({})),
      },
    };

    const result = await cleanupDataRetention(db, {
      days: 90,
      now: new Date("2026-12-30T00:00:00.000Z"),
      archiveDir: "/tmp/virtual-archive",
      archiveWriter: async () => {},
      activeLegalHolds: [{ id: "lh-1", scope: "REPOSITORY", targetId: "repo-held" }],
    });

    expect(result.findingsDeleted).toBe(1);
    expect(result.skippedDueToLegalHoldCount).toBe(1);
    expect(findingsStore.map((r) => r.id)).toEqual(["f-held"]);
  });
});
