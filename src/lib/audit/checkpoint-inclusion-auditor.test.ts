import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { verifyEventInclusionAgainstCheckpoint } from "./checkpoint-inclusion-auditor";
import { buildMerkleTree } from "./merkle-checkpoint";
import { verifyCheckpointSequenceWithForkDetection } from "./checkpoint-sequence-verifier";
import { createPortableAuditProofBundle, verifyPortableBundleWithForkAudit } from "./merkle-proof";

function sha256Pair(a: string, b: string): string {
  return crypto.createHash("sha256").update(`${a}:${b}`, "utf8").digest("hex");
}

describe("checkpoint-inclusion-auditor", () => {
  it("verifies standalone Merkle inclusion path and rejects tampered root", () => {
    const h0 = "aa".repeat(32);
    const h1 = "bb".repeat(32);
    const root = sha256Pair(h0, h1);

    expect(
      verifyEventInclusionAgainstCheckpoint(h0, [{ position: "right", hash: h1 }], root),
    ).toEqual({ verified: true, computedRoot: root });

    expect(
      verifyEventInclusionAgainstCheckpoint(
        h0,
        [{ position: "right", hash: "cc".repeat(32) }],
        root,
      ).verified,
    ).toBe(false);
  });

  it("detects split-brain checkpoint forks and sequence gaps via checkpoint-sequence-verifier", () => {
    const t1 = buildMerkleTree(["e1"]);
    const t2 = buildMerkleTree(["e2"]);
    const t2Fork = buildMerkleTree(["e2-tampered"]);

    const forked = verifyCheckpointSequenceWithForkDetection([
      { sequence: 1, previousRoot: null, merkleRoot: t1.root!, leafHashes: ["e1"] },
      { sequence: 2, previousRoot: t1.root!, merkleRoot: t2.root!, leafHashes: ["e2"] },
      {
        sequence: 2,
        previousRoot: t1.root!,
        merkleRoot: t2Fork.root!,
        leafHashes: ["e2-tampered"],
      },
    ]);
    expect(forked.valid).toBe(false);
    expect(forked.forkAudit.forkCount).toBe(1);
    expect(forked.forkAudit.findings[0].code).toBe("FORK_DETECTED");

    const gapped = verifyCheckpointSequenceWithForkDetection([
      { sequence: 1, previousRoot: null, merkleRoot: t1.root!, leafHashes: ["e1"] },
      { sequence: 3, previousRoot: t1.root!, merkleRoot: t2.root!, leafHashes: ["e2"] },
    ]);
    expect(gapped.forkAudit.gapCount).toBe(1);
  });

  it("wires verifyPortableBundleWithForkAudit into merkle-proof", () => {
    const bundle = createPortableAuditProofBundle(
      [
        { id: "ev-1", entryHash: "11".repeat(32) },
        { id: "ev-2", entryHash: "22".repeat(32) },
      ],
      "ev-1",
    );
    const cp = {
      sequence: 1,
      previousRoot: null,
      merkleRoot: bundle.root,
      leafHashes: ["11".repeat(32), "22".repeat(32)],
    };
    const res = verifyPortableBundleWithForkAudit([cp], [bundle]);
    expect(res.valid).toBe(true);
    expect(res.forkAudit.contiguousAndForkFree).toBe(true);
  });
});
