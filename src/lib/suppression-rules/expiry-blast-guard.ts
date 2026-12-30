export interface InlinePragmaEntry {
  id: string;
  ruleId: string;
  untilIso?: string | null;
}

export interface PragmaReapResult {
  active: InlinePragmaEntry[];
  expired: Array<{
    pragma: InlinePragmaEntry;
    reason: "EXPIRED" | "MISSING_EXPIRY" | "INVALID_EXPIRY";
  }>;
}

export interface BlastCapResult {
  allowed: boolean;
  matchedRatio: number;
  code: "OK" | "WILDCARD_BLOCKED" | "BLAST_CAP_EXCEEDED";
}

export function reapExpiredInlinePragmas(
  pragmas: readonly InlinePragmaEntry[],
  options: { nowMs?: number; requireExpiry?: boolean } = {},
): PragmaReapResult {
  const nowMs = options.nowMs ?? Date.now();
  const requireExpiry = options.requireExpiry ?? false;

  const active: InlinePragmaEntry[] = [];
  const expired: PragmaReapResult["expired"] = [];

  for (const pragma of pragmas) {
    const rawUntil = pragma.untilIso?.trim();
    if (!rawUntil) {
      if (requireExpiry) {
        expired.push({ pragma, reason: "MISSING_EXPIRY" });
      } else {
        active.push(pragma);
      }
      continue;
    }

    const parsedMs = Date.parse(rawUntil);
    if (!Number.isFinite(parsedMs)) {
      expired.push({ pragma, reason: "INVALID_EXPIRY" });
      continue;
    }

    if (parsedMs <= nowMs) {
      expired.push({ pragma, reason: "EXPIRED" });
      continue;
    }

    active.push(pragma);
  }

  return { active, expired };
}

export function evaluateSuppressionBlastCap(
  rulePattern: string,
  matchedFileCount: number,
  totalRepoFiles: number,
  maxRatio = 0.25,
): BlastCapResult {
  const norm = rulePattern.trim();
  if (norm === "*" || norm === "**" || norm === "**/*") {
    return { allowed: false, matchedRatio: 1, code: "WILDCARD_BLOCKED" };
  }
  const safeTotal = Math.max(1, totalRepoFiles);
  const ratio = Number((Math.max(0, matchedFileCount) / safeTotal).toFixed(4));
  if (ratio > maxRatio) {
    return { allowed: false, matchedRatio: ratio, code: "BLAST_CAP_EXCEEDED" };
  }
  return { allowed: true, matchedRatio: ratio, code: "OK" };
}
