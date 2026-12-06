import { describe, expect, it } from "vitest";
import {
  buildAuditMerkleCheckpoint,
  computeAuditEntryHash,
  getAuditMerkleProof,
  verifyAuditBatchWithCheckpoint,
  verifyAuditMerkleProof,
  type AuditChainRecord,
} from "./audit-chain";

function buildSignedChain(count: number): AuditChainRecord[] {
  const records: AuditChainRecord[] = [];
  let prevHash = "GENESIS";
  for (let i = 0; i < count; i++) {
    const base = {
      id: `aud-${i}`,
      action: i % 2 === 0 ? "POLICY_UPDATED" : "FINDING_TRIAGED",
      userId: "user-1",
      timestamp: `2026-12-05T10:0${i}:00Z`,
      metadata: { seq: i },
      prevHash,
    };
    const hash = computeAuditEntryHash(base, prevHash);
    records.push({ ...base, hash });
    prevHash = hash;
  }
  return records;
}

describe("audit-chain (#2446)", () => {
  it("verifies valid hash chain and Merkle inclusion proofs", () => {
    const chain = buildSignedChain(5);
    const res = verifyAuditBatchWithCheckpoint(chain);

    expect(res.valid).toBe(true);
    expect(res.checkedCount).toBe(5);
    expect(res.offendingIndex).toBeNull();
    expect(res.checkpoint.leafCount).toBe(5);

    const proof = getAuditMerkleProof(res.checkpoint.leafHashes, 2);
    expect(
      verifyAuditMerkleProof(res.checkpoint.leafHashes[2]!, proof, res.checkpoint.merkleRoot),
    ).toBe(true);
    expect(verifyAuditMerkleProof("0".repeat(64), proof, res.checkpoint.merkleRoot)).toBe(false);
  });

  it("detects payload tampering and broken prevHash links with exact offending index", () => {
    const chain = buildSignedChain(4);
    chain[2] = { ...chain[2]!, action: "TAMPERED_ACTION" };

    const tamperedRes = verifyAuditBatchWithCheckpoint(chain);
    expect(tamperedRes.valid).toBe(false);
    expect(tamperedRes.offendingIndex).toBe(2);
    expect(tamperedRes.offendingEntryId).toBe("aud-2");

    const reordered = buildSignedChain(3);
    reordered[1] = { ...reordered[1]!, prevHash: "bad-prev-hash" };
    const brokenLinkRes = verifyAuditBatchWithCheckpoint(reordered);
    expect(brokenLinkRes.valid).toBe(false);
    expect(brokenLinkRes.offendingIndex).toBe(1);
    expect(buildAuditMerkleCheckpoint([]).leafCount).toBe(0);
  });
});
