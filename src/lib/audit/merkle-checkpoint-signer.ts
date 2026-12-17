/**
 * Merkle-tree audit log checkpoint signer & O(log N) inclusion-proof verifier (#2814).
 */
import { createHmac, timingSafeEqual } from "node:crypto";
import { buildMerkleTree } from "./merkle-checkpoint";
import {
  verifyPortableAuditProofBundle,
  type AuditProofEventInput,
  type PortableAuditProofBundle,
} from "./merkle-proof";

export interface SignedMerkleCheckpoint {
  root: string;
  leafCount: number;
  keyId: string;
  issuedAtIso: string;
  signatureHex: string;
}

export interface CheckpointVerificationResult {
  valid: boolean;
  reason: string | null;
}

function computeCheckpointHmac(
  payload: Omit<SignedMerkleCheckpoint, "signatureHex">,
  signingSecret: string,
): string {
  const canonical = `${payload.keyId}:${payload.leafCount}:${payload.issuedAtIso}:${payload.root}`;
  return createHmac("sha256", signingSecret).update(canonical, "utf8").digest("hex");
}

export function signMerkleCheckpoint(input: {
  events: readonly AuditProofEventInput[];
  signingSecret: string;
  keyId?: string;
  issuedAtIso?: string;
}): SignedMerkleCheckpoint {
  const tree = buildMerkleTree(input.events.map((e) => e.entryHash));
  if (!tree.root) {
    throw new Error("Cannot sign Merkle checkpoint from an empty event set.");
  }
  const keyId = input.keyId ?? "audit-v1";
  const issuedAtIso = input.issuedAtIso ?? new Date().toISOString();
  const signatureHex = computeCheckpointHmac(
    {
      root: tree.root,
      leafCount: input.events.length,
      keyId,
      issuedAtIso,
    },
    input.signingSecret,
  );

  return {
    root: tree.root,
    leafCount: input.events.length,
    keyId,
    issuedAtIso,
    signatureHex,
  };
}

export function verifySignedMerkleCheckpoint(input: {
  checkpoint: SignedMerkleCheckpoint;
  signingSecret: string;
  bundle?: PortableAuditProofBundle;
}): CheckpointVerificationResult {
  const expectedHex = computeCheckpointHmac(
    {
      root: input.checkpoint.root,
      leafCount: input.checkpoint.leafCount,
      keyId: input.checkpoint.keyId,
      issuedAtIso: input.checkpoint.issuedAtIso,
    },
    input.signingSecret,
  );

  const actualBuf = Buffer.from(input.checkpoint.signatureHex.trim().toLowerCase(), "utf8");
  const expectedBuf = Buffer.from(expectedHex, "utf8");

  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    return { valid: false, reason: "INVALID_CHECKPOINT_SIGNATURE" };
  }

  if (input.bundle) {
    if (input.bundle.proof.root !== input.checkpoint.root) {
      return { valid: false, reason: "MERKLE_ROOT_MISMATCH" };
    }
    const proofRes = verifyPortableAuditProofBundle(input.bundle);
    if (!proofRes.valid) {
      return { valid: false, reason: proofRes.reason ?? "INVALID_INCLUSION_PROOF" };
    }
  }

  return { valid: true, reason: null };
}
