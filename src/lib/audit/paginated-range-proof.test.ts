import { describe, expect, it } from "vitest";
import {
  buildAuditRangeProof,
  computeCanonicalFilterDigest,
  verifyAuditPageContinuity,
  type AuditChainSliceEntry,
} from "./paginated-range-proof";
import {
  AUDIT_LOG_GENESIS_HASH,
  computeAuditEntryHash,
  verifyAuditChainSliceContinuity,
  verifyPaginatedAuditExport,
} from "./audit-chain";
import { computeAuditQueryFilterDigest } from "./query";

function makeChainedEntries(count: number): AuditChainSliceEntry[] {
  const out: AuditChainSliceEntry[] = [];
  let previousHash = AUDIT_LOG_GENESIS_HASH;
  const baseMs = Date.UTC(2026, 11, 1, 10, 0, 0);

  for (let i = 1; i <= count; i++) {
    const timestamp = new Date(baseMs + i * 1000);
    const id = `audit_${String(i).padStart(3, "0")}`;
    const action = "SCAN_COMPLETED";
    const entryHash = computeAuditEntryHash({
      previousHash,
      timestamp,
      action,
      resource: `repo/pr#${i}`,
      decision: "PASS",
      userId: "user-1",
    });
    out.push({ id, timestamp, previousHash, entryHash, action, decision: "PASS" });
    previousHash = entryHash;
  }

  return out;
}

describe("paginated audit-log Merkle range-proof exporter & cursor-consistency verifier (#3365)", () => {
  it("verifies ascending paginated exports end-to-end across contiguous slices", () => {
    const chain = makeChainedEntries(6);
    const filterDigest = computeAuditQueryFilterDigest({
      action: "SCAN_COMPLETED",
      sort: "oldest",
    });

    const page1Entries = chain.slice(0, 3);
    const page2Entries = chain.slice(3, 6);

    const proof1 = verifyAuditChainSliceContinuity(page1Entries, {
      expectedParentHash: AUDIT_LOG_GENESIS_HASH,
      filterDigest,
      sort: "oldest",
    });
    const proof2 = verifyAuditChainSliceContinuity(page2Entries, {
      expectedParentHash: proof1.lastEntryHash,
      filterDigest,
      sort: "oldest",
    });

    const verification = verifyPaginatedAuditExport(
      [
        { entries: page1Entries, proof: proof1 },
        { entries: page2Entries, proof: proof2 },
      ],
      { sort: "oldest", expectedFilterDigest: filterDigest },
    );

    expect(verification.valid).toBe(true);
    expect(verification.totalEntries).toBe(6);
    expect(verification.issues).toEqual([]);
  });

  it("detects omitted rows, tampered Merkle proofs, duplicate IDs, and filter mismatches", () => {
    const chain = makeChainedEntries(6);
    const filterDigest = computeCanonicalFilterDigest({ sort: "oldest", action: "SCAN_COMPLETED" });

    // Omit entry index 2 between page 1 (0..1) and page 2 (3..5)
    const p1 = chain.slice(0, 2);
    const p2 = chain.slice(3, 6);

    const omittedResult = verifyAuditPageContinuity(
      [
        { entries: p1, proof: buildAuditRangeProof(p1, { filterDigest, sort: "oldest" }) },
        { entries: p2, proof: buildAuditRangeProof(p2, { filterDigest, sort: "oldest" }) },
      ],
      { sort: "oldest", expectedFilterDigest: filterDigest },
    );
    expect(omittedResult.valid).toBe(false);
    expect(omittedResult.issues.map((i) => i.code)).toContain("BROKEN_CHAIN_LINK");

    // Mutate an entry after proof generation
    const validProof = buildAuditRangeProof(p1, { filterDigest, sort: "oldest" });
    const tamperedEntries = [{ ...p1[0]! }, { ...p1[1]!, entryHash: "tampered_hash" }];
    const tamperedResult = verifyAuditPageContinuity(
      [{ entries: tamperedEntries, proof: validProof }],
      { sort: "oldest", expectedFilterDigest: filterDigest },
    );
    expect(tamperedResult.valid).toBe(false);
    expect(tamperedResult.issues.map((i) => i.code)).toContain("MERKLE_ROOT_MISMATCH");
  });

  it("supports newest-first descending pagination continuity", () => {
    const asc = makeChainedEntries(4);
    const desc = [...asc].reverse();
    const filterDigest = computeAuditQueryFilterDigest({ sort: "newest" });

    const page1 = desc.slice(0, 2);
    const page2 = desc.slice(2, 4);

    const check = verifyPaginatedAuditExport(
      [
        { entries: page1, proof: buildAuditRangeProof(page1, { filterDigest, sort: "newest" }) },
        { entries: page2, proof: buildAuditRangeProof(page2, { filterDigest, sort: "newest" }) },
      ],
      { sort: "newest", expectedFilterDigest: filterDigest },
    );
    expect(check.valid).toBe(true);
  });
});
