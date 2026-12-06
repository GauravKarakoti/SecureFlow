import { createHash } from "node:crypto";

export interface AuditChainRecord {
  id: string;
  action: string;
  userId?: string | null;
  timestamp: string;
  metadata?: unknown;
  prevHash?: string | null;
  hash?: string | null;
}

export interface MerkleProofStep {
  position: "left" | "right";
  hash: string;
}

export interface AuditMerkleCheckpoint {
  merkleRoot: string;
  leafCount: number;
  leafHashes: string[];
}

export interface AuditChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  offendingIndex: number | null;
  offendingEntryId: string | null;
  reason: string | null;
  checkpoint: AuditMerkleCheckpoint;
}

function canonicalize(value: unknown): string {
  if (value === null || value === undefined || typeof value !== "object") {
    return JSON.stringify(value ?? null);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(",")}}`;
}

function sha256Hex(input: string): string {
  return createHash("sha256").update(input).digest("hex");
}

export function computeAuditEntryHash(
  entry: Omit<AuditChainRecord, "hash">,
  prevHash: string = "GENESIS",
): string {
  const payload = canonicalize({
    id: entry.id,
    action: entry.action,
    userId: entry.userId ?? null,
    timestamp: entry.timestamp,
    metadata: entry.metadata ?? null,
    prevHash,
  });
  return sha256Hex(payload);
}

export function buildAuditMerkleCheckpoint(leafHashes: readonly string[]): AuditMerkleCheckpoint {
  if (leafHashes.length === 0) {
    return {
      merkleRoot: sha256Hex("EMPTY_AUDIT_MERKLE_TREE"),
      leafCount: 0,
      leafHashes: [],
    };
  }

  let level = [...leafHashes];
  while (level.length > 1) {
    const nextLevel: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      nextLevel.push(sha256Hex(`${left}:${right}`));
    }
    level = nextLevel;
  }

  return {
    merkleRoot: level[0]!,
    leafCount: leafHashes.length,
    leafHashes: [...leafHashes],
  };
}

export function getAuditMerkleProof(
  leafHashes: readonly string[],
  targetIndex: number,
): MerkleProofStep[] {
  if (targetIndex < 0 || targetIndex >= leafHashes.length) {
    throw new RangeError(
      `Target index ${targetIndex} out of bounds for ${leafHashes.length} leaves`,
    );
  }

  const proof: MerkleProofStep[] = [];
  let idx = targetIndex;
  let level = [...leafHashes];

  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    const siblingHash = level[siblingIdx] ?? level[idx]!;
    proof.push({
      position: isRight ? "left" : "right",
      hash: siblingHash,
    });

    const nextLevel: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      nextLevel.push(sha256Hex(`${left}:${right}`));
    }
    level = nextLevel;
    idx = Math.floor(idx / 2);
  }

  return proof;
}

export function verifyAuditMerkleProof(
  leafHash: string,
  proof: readonly MerkleProofStep[],
  expectedRoot: string,
): boolean {
  let current = leafHash;
  for (const step of proof) {
    current =
      step.position === "left"
        ? sha256Hex(`${step.hash}:${current}`)
        : sha256Hex(`${current}:${step.hash}`);
  }
  return current === expectedRoot;
}

export function verifyAuditBatchWithCheckpoint(
  entries: readonly AuditChainRecord[],
): AuditChainVerificationResult {
  const leafHashes: string[] = [];
  let expectedPrevHash = "GENESIS";

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    const actualPrev = entry.prevHash ?? "GENESIS";
    if (i > 0 && actualPrev !== expectedPrevHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        offendingIndex: i,
        offendingEntryId: entry.id,
        reason: `Broken prevHash link at index ${i} (expected ${expectedPrevHash}, got ${actualPrev})`,
        checkpoint: buildAuditMerkleCheckpoint(leafHashes),
      };
    }

    const computed = computeAuditEntryHash(entry, actualPrev);
    if (entry.hash && entry.hash !== computed) {
      return {
        valid: false,
        checkedCount: i + 1,
        offendingIndex: i,
        offendingEntryId: entry.id,
        reason: `Payload hash mismatch at index ${i} (entry ${entry.id})`,
        checkpoint: buildAuditMerkleCheckpoint(leafHashes),
      };
    }

    const effectiveHash = entry.hash || computed;
    leafHashes.push(effectiveHash);
    expectedPrevHash = effectiveHash;
  }

  return {
    valid: true,
    checkedCount: entries.length,
    offendingIndex: null,
    offendingEntryId: null,
    reason: null,
    checkpoint: buildAuditMerkleCheckpoint(leafHashes),
  };
}
