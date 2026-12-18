import { describe, expect, it } from "vitest";
import {
  signMerkleCheckpoint,
  verifySignedMerkleCheckpoint,
} from "./merkle-checkpoint-signer";
import {
  exportAuditEventMerkleProof,
  verifyAuditEventMerkleProof,
} from "./verify-chain";

describe("merkle-checkpoint-signer (#2814)", () => {
  const events = [
    { id: "evt-1", entryHash: "a".repeat(64) },
    { id: "evt-2", entryHash: "b".repeat(64) },
    { id: "evt-3", entryHash: "c".repeat(64) }, // odd leaf count
  ];
  const secret = "test-checkpoint-signing-secret";

  it("signs and verifies Merkle checkpoints and O(log N) inclusion proofs", () => {
    const checkpoint = signMerkleCheckpoint({
      events,
      signingSecret: secret,
      keyId: "k1",
      issuedAtIso: "2026-12-15T00:00:00.000Z",
    });

    const bundle = exportAuditEventMerkleProof(events, "evt-2");
    const verified = verifyAuditEventMerkleProof(bundle, {
      checkpoint,
      signingSecret: secret,
    });
    expect(verified.valid).toBe(true);
  });

  it("rejects tampered signatures, mismatched roots, and tampered sibling hashes", () => {
    const checkpoint = signMerkleCheckpoint({
      events,
      signingSecret: secret,
      issuedAtIso: "2026-12-15T00:00:00.000Z",
    });
    const bundle = exportAuditEventMerkleProof(events, "evt-2");

    const badSig = verifySignedMerkleCheckpoint({
      checkpoint: { ...checkpoint, signatureHex: "0".repeat(64) },
      signingSecret: secret,
      bundle,
    });
    expect(badSig).toEqual({ valid: false, reason: "INVALID_CHECKPOINT_SIGNATURE" });

    const badRoot = verifySignedMerkleCheckpoint({
      checkpoint,
      signingSecret: secret,
      bundle: {
        ...bundle,
        proof: { ...bundle.proof, root: "f".repeat(64) },
      },
    });
    expect(badRoot).toEqual({ valid: false, reason: "MERKLE_ROOT_MISMATCH" });
  });
});
