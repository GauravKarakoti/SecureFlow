import crypto from "node:crypto";
import type { AuditCheckpointRecord } from "./checkpoint-sequence-verifier";

export interface MerkleSiblingStep {
  position: "left" | "right";
  hash: string;
}

export interface InclusionPathResult {
  verified: boolean;
  computedRoot: string;
  reason?: "EMPTY_HASH" | "ROOT_MISMATCH";
}

export interface ForkAuditFinding {
  sequence: number;
  code: "FORK_DETECTED" | "SEQUENCE_GAP" | "BROKEN_PREVIOUS_ROOT";
  roots: string[];
  message: string;
}

export interface CheckpointForkAuditResult {
  contiguousAndForkFree: boolean;
  forkCount: number;
  gapCount: number;
  findings: ForkAuditFinding[];
}

function sha256Pair(left: string, right: string): string {
  return crypto.createHash("sha256").update(`${left}:${right}`, "utf8").digest("hex");
}

export function verifyEventInclusionAgainstCheckpoint(
  eventHash: string,
  proofSiblings: readonly MerkleSiblingStep[],
  expectedRoot: string,
): InclusionPathResult {
  const leaf = eventHash.trim();
  const root = expectedRoot.trim();
  if (!leaf || !root) {
    return { verified: false, computedRoot: "", reason: "EMPTY_HASH" };
  }

  let current = leaf;
  for (const step of proofSiblings) {
    current =
      step.position === "left"
        ? sha256Pair(step.hash, current)
        : sha256Pair(current, step.hash);
  }

  if (current !== root) {
    return { verified: false, computedRoot: current, reason: "ROOT_MISMATCH" };
  }
  return { verified: true, computedRoot: current };
}

export function auditCheckpointContinuity(
  checkpoints: readonly AuditCheckpointRecord[],
): CheckpointForkAuditResult {
  const findings: ForkAuditFinding[] = [];
  const rootsBySeq = new Map<number, Set<string>>();

  for (const cp of checkpoints) {
    const set = rootsBySeq.get(cp.sequence) ?? new Set<string>();
    set.add(cp.merkleRoot);
    rootsBySeq.set(cp.sequence, set);
  }

  let forkCount = 0;
  for (const [seq, roots] of rootsBySeq) {
    if (roots.size > 1) {
      forkCount += 1;
      findings.push({
        sequence: seq,
        code: "FORK_DETECTED",
        roots: Array.from(roots),
        message: `Split-brain fork detected at sequence ${seq} across ${roots.size} distinct roots`,
      });
    }
  }

  let gapCount = 0;
  const sorted = [...checkpoints].sort((a, b) => a.sequence - b.sequence);
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1]!;
    const curr = sorted[i]!;
    if (curr.sequence === prev.sequence) continue;
    if (curr.sequence !== prev.sequence + 1) {
      gapCount += 1;
      findings.push({
        sequence: curr.sequence,
        code: "SEQUENCE_GAP",
        roots: [prev.merkleRoot, curr.merkleRoot],
        message: `Sequence gap between ${prev.sequence} and ${curr.sequence}`,
      });
    } else if (curr.previousRoot !== prev.merkleRoot) {
      findings.push({
        sequence: curr.sequence,
        code: "BROKEN_PREVIOUS_ROOT",
        roots: [prev.merkleRoot, curr.previousRoot ?? ""],
        message: `Checkpoint ${curr.sequence} previousRoot does not match ${prev.sequence} merkleRoot`,
      });
    }
  }

  return {
    contiguousAndForkFree: findings.length === 0 && checkpoints.length > 0,
    forkCount,
    gapCount,
    findings,
  };
}
