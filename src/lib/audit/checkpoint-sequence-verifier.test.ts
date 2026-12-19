import { describe, expect, it } from "vitest";
import { buildMerkleTree, generateMerkleInclusionProof } from "./merkle-checkpoint";
import {
  verifyCheckpointSequence,
  type AuditCheckpointRecord,
} from "./checkpoint-sequence-verifier";
import { createPortableAuditProofBundle, verifyCheckpointChainAndProofs } from "./merkle-proof";

function makeCheckpoint(
  sequence: number,
  previousRoot: string | null,
  leaves: string[],
): AuditCheckpointRecord {
  const tree = buildMerkleTree(leaves);
  return {
    sequence,
    previousRoot,
    merkleRoot: tree.root!,
    leafHashes: leaves,
  };
}

describe("checkpoint-sequence-verifier", () => {
  it("validates a contiguous Merkle checkpoint chain and wired proof bundles", () => {
    const cp1 = makeCheckpoint(1, null, ["aa".repeat(32), "bb".repeat(32)]);
    const cp2 = makeCheckpoint(2, cp1.merkleRoot, ["cc".repeat(32), "dd".repeat(32)]);

    const seqResult = verifyCheckpointSequence([cp1, cp2]);
    expect(seqResult.valid).toBe(true);
    expect(seqResult.checkedCount).toBe(2);
    expect(seqResult.missingSequences).toEqual([]);

    const bundle = createPortableAuditProofBundle(
      [
        { id: "evt-1", entryHash: "cc".repeat(32) },
        { id: "evt-2", entryHash: "dd".repeat(32) },
      ],
      "evt-1",
    );
    expect(bundle).not.toBeNull();

    const combined = verifyCheckpointChainAndProofs([cp1, cp2], [bundle!]);
    expect(combined.valid).toBe(true);
    expect(combined.proofBatch.allValid).toBe(true);
  });

  it("detects missing checkpoint sequence numbers and broken previousRoot links", () => {
    const cp1 = makeCheckpoint(1, null, ["aa".repeat(32)]);
    const cp3 = makeCheckpoint(3, "ff".repeat(32), ["bb".repeat(32)]);

    const res = verifyCheckpointSequence([cp1, cp3]);
    expect(res.valid).toBe(false);
    expect(res.missingSequences).toEqual([2]);
    expect(res.diagnostics.map((d) => d.code)).toContain("SEQUENCE_GAP");
    expect(res.diagnostics.map((d) => d.code)).toContain("BROKEN_ROOT_LINK");
  });

  it("pinpoints exact tampered leaf inclusion proof and root mismatch", () => {
    const leaves = ["11".repeat(32), "22".repeat(32), "33".repeat(32)];
    const tree = buildMerkleTree(leaves);
    const cp1 = makeCheckpoint(1, null, leaves);
    const proof = generateMerkleInclusionProof(tree, 1)!;
    const tamperedProof = {
      ...proof,
      steps: proof.steps.map((s, idx) => (idx === 0 ? { ...s, hash: "99".repeat(32) } : s)),
    };

    const res = verifyCheckpointSequence([
      {
        ...cp1,
        inclusionProofs: [tamperedProof],
      },
    ]);

    expect(res.valid).toBe(false);
    const forged = res.diagnostics.find((d) => d.code === "FORGED_LEAF_PROOF");
    expect(forged).toBeDefined();
    expect(forged!.tamperedLeafIndex).toBe(1);
  });
});
