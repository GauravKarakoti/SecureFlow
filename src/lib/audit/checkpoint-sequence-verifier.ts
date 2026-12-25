import {
  buildMerkleTree,
  verifyMerkleInclusionProof,
  type MerkleInclusionProof,
} from "./merkle-checkpoint";
import {
  auditCheckpointContinuity,
  type CheckpointForkAuditResult,
} from "./checkpoint-inclusion-auditor";

export interface AuditCheckpointRecord {
  sequence: number;
  previousRoot: string | null;
  merkleRoot: string;
  leafHashes: readonly string[];
  inclusionProofs?: readonly MerkleInclusionProof[];
}

export type CheckpointFailureCode =
  | "EMPTY_CHAIN"
  | "SEQUENCE_GAP"
  | "DUPLICATE_SEQUENCE"
  | "BROKEN_ROOT_LINK"
  | "ROOT_MISMATCH"
  | "FORGED_LEAF_PROOF";

export interface CheckpointDiagnostic {
  code: CheckpointFailureCode;
  checkpointIndex: number;
  sequence: number;
  tamperedLeafIndex?: number;
  message: string;
}

export interface CheckpointSequenceVerificationResult {
  valid: boolean;
  checkedCount: number;
  missingSequences: number[];
  diagnostics: CheckpointDiagnostic[];
}

/**
 * Verifies a contiguous sequence of audit Merkle checkpoints, detecting
 * missing sequence numbers, broken previous-root links, root hash mismatches,
 * and tampered leaf inclusion proofs.
 */
export function verifyCheckpointSequence(
  checkpoints: readonly AuditCheckpointRecord[],
): CheckpointSequenceVerificationResult {
  if (!Array.isArray(checkpoints) || checkpoints.length === 0) {
    return {
      valid: false,
      checkedCount: 0,
      missingSequences: [],
      diagnostics: [
        {
          code: "EMPTY_CHAIN",
          checkpointIndex: -1,
          sequence: -1,
          message: "No checkpoints provided for sequence verification",
        },
      ],
    };
  }

  const diagnostics: CheckpointDiagnostic[] = [];
  const missingSequences: number[] = [];

  for (let i = 0; i < checkpoints.length; i++) {
    const cp = checkpoints[i]!;

    if (i > 0) {
      const prev = checkpoints[i - 1]!;
      const expectedSeq = prev.sequence + 1;
      if (cp.sequence === prev.sequence) {
        diagnostics.push({
          code: "DUPLICATE_SEQUENCE",
          checkpointIndex: i,
          sequence: cp.sequence,
          message: `Duplicate checkpoint sequence ${cp.sequence} at index ${i}`,
        });
      } else if (cp.sequence > expectedSeq) {
        for (let missing = expectedSeq; missing < cp.sequence; missing++) {
          missingSequences.push(missing);
        }
        diagnostics.push({
          code: "SEQUENCE_GAP",
          checkpointIndex: i,
          sequence: cp.sequence,
          message: `Expected sequence ${expectedSeq} after ${prev.sequence}, got ${cp.sequence}`,
        });
      } else if (cp.sequence < expectedSeq) {
        diagnostics.push({
          code: "SEQUENCE_GAP",
          checkpointIndex: i,
          sequence: cp.sequence,
          message: `Out-of-order sequence ${cp.sequence} after ${prev.sequence}`,
        });
      }

      if (cp.previousRoot !== prev.merkleRoot) {
        diagnostics.push({
          code: "BROKEN_ROOT_LINK",
          checkpointIndex: i,
          sequence: cp.sequence,
          message: `Checkpoint ${cp.sequence} previousRoot does not match prior merkleRoot`,
        });
      }
    }

    const rebuilt = buildMerkleTree(cp.leafHashes);
    if (rebuilt.root !== cp.merkleRoot) {
      diagnostics.push({
        code: "ROOT_MISMATCH",
        checkpointIndex: i,
        sequence: cp.sequence,
        message: `Checkpoint ${cp.sequence} Merkle root mismatch (expected ${cp.merkleRoot}, computed ${rebuilt.root})`,
      });
    }

    if (Array.isArray(cp.inclusionProofs)) {
      for (const proof of cp.inclusionProofs) {
        const entryHash = cp.leafHashes[proof.leafIndex] ?? "";
        const proofRes = verifyMerkleInclusionProof(entryHash, proof);
        if (!proofRes.valid || proof.root !== cp.merkleRoot) {
          diagnostics.push({
            code: "FORGED_LEAF_PROOF",
            checkpointIndex: i,
            sequence: cp.sequence,
            tamperedLeafIndex: proof.leafIndex,
            message: `Invalid inclusion proof for leafIndex=${proof.leafIndex} in checkpoint ${cp.sequence}`,
          });
        }
      }
    }
  }

  return {
    valid: diagnostics.length === 0,
    checkedCount: checkpoints.length,
    missingSequences,
    diagnostics,
  };
}

export function verifyCheckpointSequenceWithForkDetection(
  checkpoints: readonly AuditCheckpointRecord[],
): CheckpointSequenceVerificationResult & { forkAudit: CheckpointForkAuditResult } {
  const base = verifyCheckpointSequence(checkpoints);
  const forkAudit = auditCheckpointContinuity(checkpoints);
  return {
    ...base,
    valid: base.valid && forkAudit.contiguousAndForkFree,
    forkAudit,
  };
}
