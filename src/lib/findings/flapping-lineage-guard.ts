export interface RenameEdge {
  from: string;
  to: string;
}

export interface FindingTransitionPoint {
  commitSha: string;
  present: boolean;
  timestampMs: number;
}

export interface FlappingStateEvaluation {
  isFlapping: boolean;
  flapCount: number;
  consecutiveCleanScans: number;
  eligibleForAutoResolve: boolean;
  preservedFirstDetectedAtMs: number | null;
  reason: string;
}

function normalizePathSlashes(raw: string): string {
  return raw.trim().replace(/\\/g, "/").replace(/^(?:\.\/|\/)+/, "");
}

/**
 * Resolves a chain of file renames across commits (`a.ts -> b.ts -> c.ts`) onto its
 * final destination path, breaking safely if a rename cycle (`a -> b -> a`) occurs.
 */
export function resolveTransitiveRenamePath(
  pathHistory: ReadonlyArray<RenameEdge>,
  originalPath: string,
): { finalPath: string; hops: number; cycleDetected: boolean } {
  const initial = normalizePathSlashes(originalPath);
  if (!initial || pathHistory.length === 0) {
    return { finalPath: initial, hops: 0, cycleDetected: false };
  }

  let current = initial;
  const visited = new Set<string>([current]);
  let hops = 0;
  let cycleDetected = false;

  for (const edge of pathHistory) {
    const fromNorm = normalizePathSlashes(edge.from);
    const toNorm = normalizePathSlashes(edge.to);
    if (!fromNorm || !toNorm) continue;

    if (fromNorm === current) {
      if (visited.has(toNorm)) {
        cycleDetected = true;
        current = toNorm;
        hops += 1;
        break;
      }
      visited.add(toNorm);
      current = toNorm;
      hops += 1;
    }
  }

  return {
    finalPath: current,
    hops,
    cycleDetected,
  };
}

/**
 * Analyzes chronological scan transitions for a finding to detect oscillation
 * (`OPEN <-> RESOLVED`), preserve earliest exposure timestamps across flaps, and
 * damp premature auto-resolution until consecutive clean scans confirm remediation.
 */
export function detectFindingFlappingState(
  transitions: readonly FindingTransitionPoint[],
  options: {
    flapThreshold?: number;
    cooldownWindowMs?: number;
    minConsecutiveCleanScans?: number;
    nowMs?: number;
  } = {},
): FlappingStateEvaluation {
  const flapThreshold = Math.max(2, Math.floor(options.flapThreshold ?? 2));
  const minConsecutiveCleanScans = Math.max(1, Math.floor(options.minConsecutiveCleanScans ?? 2));
  const cooldownWindowMs = Math.max(1_000, options.cooldownWindowMs ?? 7 * 24 * 60 * 60 * 1000);

  if (transitions.length === 0) {
    return {
      isFlapping: false,
      flapCount: 0,
      consecutiveCleanScans: 0,
      eligibleForAutoResolve: false,
      preservedFirstDetectedAtMs: null,
      reason: "No transition history available.",
    };
  }

  // Chronological order; preserve earliest occurrence when SHAs deduplicate
  const sorted = [...transitions].sort((a, b) => a.timestampMs - b.timestampMs);
  const latestMs = options.nowMs ?? sorted[sorted.length - 1]!.timestampMs;
  const windowCutoffMs = latestMs - cooldownWindowMs;

  let preservedFirstDetectedAtMs: number | null = null;
  for (const pt of sorted) {
    if (pt.present) {
      preservedFirstDetectedAtMs =
        preservedFirstDetectedAtMs === null
          ? pt.timestampMs
          : Math.min(preservedFirstDetectedAtMs, pt.timestampMs);
    }
  }

  // Collapse identical consecutive commitSha reruns
  const collapsed: FindingTransitionPoint[] = [];
  for (const pt of sorted) {
    const prev = collapsed[collapsed.length - 1];
    if (prev && prev.commitSha === pt.commitSha) {
      collapsed[collapsed.length - 1] = pt;
    } else {
      collapsed.push(pt);
    }
  }

  let flapCount = 0;
  for (let i = 1; i < collapsed.length; i++) {
    const prev = collapsed[i - 1]!;
    const cur = collapsed[i]!;
    if (cur.timestampMs >= windowCutoffMs && prev.present !== cur.present) {
      flapCount += 1;
    }
  }

  let consecutiveCleanScans = 0;
  for (let i = collapsed.length - 1; i >= 0; i--) {
    if (!collapsed[i]!.present) {
      consecutiveCleanScans += 1;
    } else {
      break;
    }
  }

  const latestPresent = collapsed[collapsed.length - 1]!.present;
  const isFlapping = flapCount >= flapThreshold;
  const eligibleForAutoResolve =
    !latestPresent && (!isFlapping || consecutiveCleanScans >= minConsecutiveCleanScans);

  const reason = latestPresent
    ? "Finding is still present in latest commit."
    : !isFlapping
      ? "Stable absence confirmed without oscillation."
      : eligibleForAutoResolve
        ? `Oscillating finding (${flapCount} flaps) stabilized with ${consecutiveCleanScans} consecutive clean scans.`
        : `Suppressing premature auto-resolve: finding flapped ${flapCount} times and has ${consecutiveCleanScans}/${minConsecutiveCleanScans} consecutive clean scans.`;

  return {
    isFlapping,
    flapCount,
    consecutiveCleanScans,
    eligibleForAutoResolve,
    preservedFirstDetectedAtMs,
    reason,
  };
}
