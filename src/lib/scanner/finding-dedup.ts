import { createHash } from "node:crypto";
import { resolveCwe } from "@/lib/cwe";
import { severityRank } from "@/lib/severity";
import {
  DEFAULT_DEDUP_PROXIMITY_LINES,
  MIN_DEDUP_PROXIMITY_LINES,
} from "@/lib/scanner/gate-config";
import type { EnrichedScanFinding } from "./scan-persistence";
import { deduplicateCrossPassFindings } from "./cross-pass-dedup";

export type FindingSource = "deterministic" | "model";

export interface FindingMergeDecision {
  fileLocation: string;
  cwe: string;
  proximityLines: number;
  primarySource: FindingSource;
  primaryLine: number | null;
  mergedSources: FindingSource[];
  mergedLines: Array<number | null>;
  attachedModelExplanation?: string;
  reason: string;
  collapsedCount: number;
}

export interface FindingDedupTelemetry {
  inputCount: number;
  outputCount: number;
  collapsedCount: number;
  groupsMerged: number;
}

export interface DeduplicateFindingsResult<T extends EnrichedScanFinding> {
  findings: T[];
  telemetry: FindingDedupTelemetry;
  mergeDecisions: FindingMergeDecision[];
}

export interface DeduplicateFindingsOptions {
  repositoryId?: string;
  /** Line proximity window for near-duplicate (CWE + file + nearby lines) clustering (#2926). */
  proximityLines?: number;
  /** Set false to run only exact cross-commit fingerprint deduplication. */
  enableNearDuplicateMerge?: boolean;
  enableCrossPass?: boolean;
  crossPassLineWindow?: number;
}

export interface NearDuplicateMergeOptions {
  proximityLines?: number;
}

export function normalizeFindingPath(fileLocation: string | null | undefined): string {
  if (!fileLocation) return "";
  const withoutLine = String(fileLocation).replace(/:\d+(?:-\d+)?$/, "");
  return withoutLine
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/|\/)+/, "")
    .replace(/\/+/g, "/")
    .trim();
}

export function normalizeFindingSnippet(snippet: string | null | undefined): string {
  if (!snippet) return "";
  return String(snippet).replace(/\r\n?/g, "\n").replace(/\s+/g, " ").trim();
}

export function extractCanonicalCwe(finding: {
  cwe?: string | null;
  title?: string | null;
  description?: string | null;
  type?: string | null;
}): string {
  if (finding.cwe) {
    const match = String(finding.cwe)
      .toUpperCase()
      .match(/CWE-(\d+)/);
    if (match) return `CWE-${match[1]}`;
  }
  const resolved = resolveCwe({
    cwe: finding.cwe ?? undefined,
    title: finding.title ?? "",
    description: finding.description ?? "",
    type: finding.type ?? "",
  });
  return resolved ? resolved.toUpperCase() : "";
}

export function computeCrossCommitKey(
  finding: Pick<
    EnrichedScanFinding,
    "fileLocation" | "type" | "codeSnippet" | "cwe" | "title" | "description"
  >,
  repositoryId?: string,
): string {
  const normPath = normalizeFindingPath(finding.fileLocation);
  const normSnippet = normalizeFindingSnippet(finding.codeSnippet);
  const cweKey = extractCanonicalCwe(finding);
  const typeKey = String(finding.type ?? "")
    .trim()
    .toUpperCase();
  const identity =
    cweKey ||
    typeKey ||
    String(finding.title ?? "")
      .trim()
      .toLowerCase();
  const payload = [repositoryId ?? "", normPath, identity, normSnippet].join("\0");
  return createHash("sha256").update(payload).digest("hex");
}

/**
 * Classifies a finding as originating from a deterministic rule engine or the LLM model (#2926).
 * Explicit `detectionSource` takes precedence; otherwise deterministic rule signatures and reasons
 * are distinguished from dynamic zero-day (`SIG-ZDAY-*`) signatures attached during LLM parsing.
 */
export function classifyFindingSource(finding: EnrichedScanFinding): FindingSource {
  if (finding.detectionSource === "deterministic" || finding.detectionSource === "model") {
    return finding.detectionSource;
  }

  if (Array.isArray(finding.matchedSignatures)) {
    const hasDeterministicSig = finding.matchedSignatures.some(
      (sig) => typeof sig === "string" && sig.trim().length > 0 && !/^SIG-ZDAY-/i.test(sig.trim()),
    );
    if (hasDeterministicSig) {
      return "deterministic";
    }
  }

  if (
    typeof finding.confidenceReason === "string" &&
    /\b(?:deterministic|static\s+rule)\b/i.test(finding.confidenceReason)
  ) {
    return "deterministic";
  }

  return "model";
}

export interface LineSpan {
  start: number;
  end: number;
}

/**
 * Extracts a positive 1-indexed line span from `lineStart`/`lineEnd` or trailing `:line[-end]` in `fileLocation`.
 */
export function extractLineSpan(
  finding: Pick<EnrichedScanFinding, "fileLocation" | "lineStart" | "lineEnd">,
): LineSpan | null {
  if (
    typeof finding.lineStart === "number" &&
    Number.isFinite(finding.lineStart) &&
    finding.lineStart > 0
  ) {
    const start = Math.floor(finding.lineStart);
    const end =
      typeof finding.lineEnd === "number" &&
      Number.isFinite(finding.lineEnd) &&
      finding.lineEnd >= start
        ? Math.floor(finding.lineEnd)
        : start;
    return { start, end };
  }

  if (typeof finding.fileLocation === "string") {
    const match = finding.fileLocation.match(/:(\d+)(?:-(\d+))?$/);
    if (match) {
      const start = Number(match[1]);
      if (Number.isInteger(start) && start > 0) {
        const parsedEnd = match[2] ? Number(match[2]) : start;
        const end = Number.isInteger(parsedEnd) && parsedEnd >= start ? parsedEnd : start;
        return { start, end };
      }
    }
  }

  return null;
}

/**
 * Computes line distance between two line intervals (0 when overlapping).
 */
export function lineIntervalDistance(a: LineSpan, b: LineSpan): number {
  if (a.end >= b.start && b.end >= a.start) {
    return 0;
  }
  return Math.max(a.start, b.start) - Math.min(a.end, b.end);
}

function confidenceValue(finding: EnrichedScanFinding): number {
  if (typeof finding.confidenceScore === "number" && Number.isFinite(finding.confidenceScore)) {
    return finding.confidenceScore;
  }
  const tier = String(finding.confidence ?? "").toUpperCase();
  if (tier === "HIGH") return 0.9;
  if (tier === "MEDIUM") return 0.6;
  if (tier === "LOW") return 0.3;
  return 0;
}

function narrativeLength(finding: EnrichedScanFinding): number {
  return (
    (finding.remediation?.trim().length ?? 0) +
    (finding.explanation?.trim().length ?? 0) +
    (finding.modelExplanation?.trim().length ?? 0) +
    (finding.description?.trim().length ?? 0)
  );
}

function extractModelExplanation(finding: EnrichedScanFinding): string | undefined {
  const candidate =
    finding.modelExplanation?.trim() ||
    finding.explanation?.trim() ||
    finding.description?.trim() ||
    "";
  return candidate.length > 0 ? candidate : undefined;
}

function collectSources<T extends EnrichedScanFinding>(
  entries: ReadonlyArray<{ item: T; source: FindingSource }>,
): FindingSource[] {
  const seen = new Set<FindingSource>();
  for (const entry of entries) {
    if (Array.isArray(entry.item.sources) && entry.item.sources.length > 0) {
      for (const s of entry.item.sources) {
        if (s === "deterministic" || s === "model") seen.add(s);
      }
    } else {
      seen.add(entry.source);
    }
  }
  const ordered: FindingSource[] = [];
  if (seen.has("deterministic")) ordered.push("deterministic");
  if (seen.has("model")) ordered.push("model");
  return ordered;
}

function mergeTwoFindings<T extends EnrichedScanFinding>(primary: T, secondary: T): T {
  const primarySource = classifyFindingSource(primary);
  const secondarySource = classifyFindingSource(secondary);

  let pickSecondaryAsBase = false;
  if (primarySource !== secondarySource) {
    pickSecondaryAsBase = secondarySource === "deterministic";
  } else {
    const primarySev = severityRank(primary.severity);
    const secondarySev = severityRank(secondary.severity);
    const primaryConf = confidenceValue(primary);
    const secondaryConf = confidenceValue(secondary);
    pickSecondaryAsBase =
      secondarySev < primarySev || (secondarySev === primarySev && secondaryConf > primaryConf);
  }

  const winner = pickSecondaryAsBase ? secondary : primary;
  const loser = pickSecondaryAsBase ? primary : secondary;

  const mergedComplianceTags = Array.from(
    new Set([
      ...(Array.isArray(primary.complianceTags) ? primary.complianceTags : []),
      ...(Array.isArray(secondary.complianceTags) ? secondary.complianceTags : []),
    ]),
  );

  const mergedMatchedSignatures = Array.from(
    new Set([
      ...(Array.isArray(primary.matchedSignatures) ? primary.matchedSignatures : []),
      ...(Array.isArray(secondary.matchedSignatures) ? secondary.matchedSignatures : []),
    ]),
  );

  const mergedSources = collectSources([
    { item: primary, source: primarySource },
    { item: secondary, source: secondarySource },
  ]);

  const modelDonor =
    primarySource === "model" ? primary : secondarySource === "model" ? secondary : null;
  const attachedModelExp =
    winner.modelExplanation ??
    loser.modelExplanation ??
    (modelDonor ? extractModelExplanation(modelDonor) : undefined);

  const mergedExplanation = winner.explanation ?? loser.explanation ?? attachedModelExp;
  const mergedRemediation = winner.remediation ?? loser.remediation;
  const mergedNote =
    winner.note && loser.note && winner.note !== loser.note
      ? `${winner.note}; ${loser.note}`
      : (winner.note ?? loser.note);

  return {
    ...winner,
    cwe: winner.cwe || loser.cwe,
    fingerprint: primary.fingerprint ?? secondary.fingerprint,
    confidenceScore:
      Math.max(confidenceValue(primary), confidenceValue(secondary)) || winner.confidenceScore,
    ...(mergedSources.length > 1 ? { sources: mergedSources } : {}),
    ...(winner.detectionSource ? { detectionSource: winner.detectionSource } : {}),
    ...(attachedModelExp !== undefined && mergedSources.includes("model")
      ? { modelExplanation: attachedModelExp }
      : {}),
    ...(mergedMatchedSignatures.length > 0 ? { matchedSignatures: mergedMatchedSignatures } : {}),
    ...(mergedExplanation !== undefined ? { explanation: mergedExplanation } : {}),
    ...(mergedRemediation !== undefined ? { remediation: mergedRemediation } : {}),
    ...(mergedNote !== undefined ? { note: mergedNote } : {}),
    ...(mergedComplianceTags.length > 0 ? { complianceTags: mergedComplianceTags } : {}),
  };
}

interface IndexedClusterMember<T extends EnrichedScanFinding> {
  item: T;
  index: number;
  source: FindingSource;
  span: LineSpan | null;
  cwe: string;
  normPath: string;
}

/**
 * Tie-breaking comparator deciding which member of a near-duplicate cluster is kept as primary:
 * 1. Deterministic findings always take precedence over model findings.
 * 2. Higher severity rank wins (CRITICAL before HIGH before MEDIUM before LOW).
 * 3. Higher numeric/categorical confidence wins.
 * 4. Richer explanatory/remediation text wins.
 * 5. Narrower or earlier line span wins, then lower original array index for deterministic ties.
 */
function compareClusterPriority<T extends EnrichedScanFinding>(
  a: IndexedClusterMember<T>,
  b: IndexedClusterMember<T>,
): number {
  const sourceA = a.source === "deterministic" ? 0 : 1;
  const sourceB = b.source === "deterministic" ? 0 : 1;
  if (sourceA !== sourceB) return sourceA - sourceB;

  const sevDiff = severityRank(a.item.severity) - severityRank(b.item.severity);
  if (sevDiff !== 0) return sevDiff;

  const confDiff = confidenceValue(b.item) - confidenceValue(a.item);
  if (confDiff !== 0) return confDiff;

  const lenDiff = narrativeLength(b.item) - narrativeLength(a.item);
  if (lenDiff !== 0) return lenDiff;

  const spanSizeA = a.span ? a.span.end - a.span.start : Number.MAX_SAFE_INTEGER;
  const spanSizeB = b.span ? b.span.end - b.span.start : Number.MAX_SAFE_INTEGER;
  if (spanSizeA !== spanSizeB) return spanSizeA - spanSizeB;

  const startA = a.span?.start ?? Number.MAX_SAFE_INTEGER;
  const startB = b.span?.start ?? Number.MAX_SAFE_INTEGER;
  if (startA !== startB) return startA - startB;

  return a.index - b.index;
}

function normalizeProximityLines(value?: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return DEFAULT_DEDUP_PROXIMITY_LINES;
  }
  const floored = Math.floor(value);
  return floored >= MIN_DEDUP_PROXIMITY_LINES ? floored : MIN_DEDUP_PROXIMITY_LINES;
}

function mergeCluster<T extends EnrichedScanFinding>(
  members: IndexedClusterMember<T>[],
  proximityLines: number,
  decisions: FindingMergeDecision[],
): { item: T; orderIndex: number; collapsedInCluster: number } {
  const earliestOrder = Math.min(...members.map((m) => m.index));

  if (members.length === 1) {
    return {
      item: members[0]!.item,
      orderIndex: earliestOrder,
      collapsedInCluster: 0,
    };
  }

  const prioritized = [...members].sort(compareClusterPriority);
  const primaryMember = prioritized[0]!;
  const secondaries = prioritized.slice(1);
  const winner = primaryMember.item;

  const mergedSources = collectSources(prioritized);

  // Pick richest model explanation from any model member (already prioritized by severity/conf/length)
  const modelMembers = prioritized.filter((m) => m.source === "model");
  let modelExplanation: string | undefined;
  for (const m of modelMembers) {
    const candidate = extractModelExplanation(m.item);
    if (candidate) {
      modelExplanation = candidate;
      break;
    }
  }
  if (!modelExplanation) {
    modelExplanation = prioritized.map((m) => m.item.modelExplanation).find(Boolean);
  }

  const mergedMatchedSignatures = Array.from(
    new Set(prioritized.flatMap((m) => m.item.matchedSignatures ?? [])),
  );
  const mergedComplianceTags = Array.from(
    new Set(prioritized.flatMap((m) => m.item.complianceTags ?? [])),
  );

  const bestSecondaryRemediation = secondaries
    .map((m) => m.item.remediation?.trim())
    .find((r): r is string => Boolean(r));
  const bestRemediation = winner.remediation?.trim()
    ? winner.remediation
    : bestSecondaryRemediation;

  const mergedExplanation = winner.explanation?.trim() ? winner.explanation : modelExplanation;

  const notes = Array.from(
    new Set(prioritized.map((m) => m.item.note?.trim()).filter((n): n is string => Boolean(n))),
  );
  const mergedNote = notes.length > 0 ? notes.join("; ") : undefined;

  const mergedLines = prioritized.map((m) => m.span?.start ?? null);
  const primaryLine = primaryMember.span?.start ?? null;

  const mergedItem: T = {
    ...winner,
    cwe: winner.cwe || primaryMember.cwe,
    detectionSource: primaryMember.source,
    sources: mergedSources,
    ...(modelExplanation !== undefined ? { modelExplanation } : {}),
    ...(mergedExplanation !== undefined ? { explanation: mergedExplanation } : {}),
    ...(bestRemediation !== undefined ? { remediation: bestRemediation } : {}),
    ...(mergedNote !== undefined ? { note: mergedNote } : {}),
    ...(mergedMatchedSignatures.length > 0 ? { matchedSignatures: mergedMatchedSignatures } : {}),
    ...(mergedComplianceTags.length > 0 ? { complianceTags: mergedComplianceTags } : {}),
  };

  decisions.push({
    fileLocation: primaryMember.normPath || winner.fileLocation,
    cwe: primaryMember.cwe,
    proximityLines,
    primarySource: primaryMember.source,
    primaryLine,
    mergedSources,
    mergedLines,
    ...(modelExplanation !== undefined ? { attachedModelExplanation: modelExplanation } : {}),
    reason: `Merged ${members.length} near-duplicate ${primaryMember.cwe} finding(s) in ${primaryMember.normPath} within ${proximityLines} line(s) (primary: ${primaryMember.source} @ line ${primaryLine ?? "unknown"}, sources: ${mergedSources.join(" + ")})`,
    collapsedCount: members.length - 1,
  });

  return {
    item: mergedItem,
    orderIndex: earliestOrder,
    collapsedInCluster: members.length - 1,
  };
}

/**
 * Clusters near-duplicate findings sharing the same canonical CWE, normalized file path,
 * and nearby line numbers (within `proximityLines`), keeping deterministic rules primary,
 * attaching model explanations, noting all contributing sources, and recording merge decisions (#2926).
 */
export function mergeNearDuplicateFindings<T extends EnrichedScanFinding>(
  findings: readonly T[],
  options: NearDuplicateMergeOptions = {},
): DeduplicateFindingsResult<T> {
  if (!Array.isArray(findings) || findings.length === 0) {
    return {
      findings: [],
      telemetry: { inputCount: 0, outputCount: 0, collapsedCount: 0, groupsMerged: 0 },
      mergeDecisions: [],
    };
  }

  const proximityLines = normalizeProximityLines(options.proximityLines);
  const buckets = new Map<string, IndexedClusterMember<T>[]>();
  const unclusterable: Array<{ item: T; orderIndex: number }> = [];

  findings.forEach((item, index) => {
    const cwe = extractCanonicalCwe(item);
    const normPath = normalizeFindingPath(item.fileLocation);
    const span = extractLineSpan(item);
    const source = classifyFindingSource(item);

    // Require canonical CWE, normalized file path, and positive line number for proximity clustering.
    if (!cwe || !normPath || !span) {
      unclusterable.push({ item, orderIndex: index });
      return;
    }

    const bucketKey = `${normPath}\0${cwe}`;
    const list = buckets.get(bucketKey);
    const member: IndexedClusterMember<T> = {
      item,
      index,
      source,
      span,
      cwe,
      normPath,
    };
    if (list) {
      list.push(member);
    } else {
      buckets.set(bucketKey, [member]);
    }
  });

  const mergeDecisions: FindingMergeDecision[] = [];
  const mergedOutputs: Array<{ item: T; orderIndex: number }> = unclusterable.map((u) => ({
    item: u.item,
    orderIndex: u.orderIndex,
  }));

  for (const members of buckets.values()) {
    if (members.length === 1) {
      mergedOutputs.push({ item: members[0]!.item, orderIndex: members[0]!.index });
      continue;
    }

    // Sort by line span first so clustering is invariant to input permutation.
    const sorted = [...members].sort((a, b) => {
      const startDiff = a.span!.start - b.span!.start;
      if (startDiff !== 0) return startDiff;
      const endDiff = a.span!.end - b.span!.end;
      if (endDiff !== 0) return endDiff;
      return compareClusterPriority(a, b);
    });

    // Complete-linkage clustering: every pair within a cluster must be <= proximityLines apart
    // so distant lines are never chained together.
    const clusters: IndexedClusterMember<T>[][] = [];
    for (const member of sorted) {
      let placed = false;
      for (const cluster of clusters) {
        const fitsAll = cluster.every(
          (existing) => lineIntervalDistance(existing.span!, member.span!) <= proximityLines,
        );
        if (fitsAll) {
          cluster.push(member);
          placed = true;
          break;
        }
      }
      if (!placed) {
        clusters.push([member]);
      }
    }

    for (const cluster of clusters) {
      const merged = mergeCluster(cluster, proximityLines, mergeDecisions);
      mergedOutputs.push({ item: merged.item, orderIndex: merged.orderIndex });
    }
  }

  mergedOutputs.sort((a, b) => a.orderIndex - b.orderIndex);
  const finalFindings = mergedOutputs.map((entry) => entry.item);

  return {
    findings: finalFindings,
    telemetry: {
      inputCount: findings.length,
      outputCount: finalFindings.length,
      collapsedCount: findings.length - finalFindings.length,
      groupsMerged: mergeDecisions.length,
    },
    mergeDecisions,
  };
}

export function deduplicateFindings<T extends EnrichedScanFinding>(
  findings: readonly T[],
  options: DeduplicateFindingsOptions = {},
): DeduplicateFindingsResult<T> {
  if (!Array.isArray(findings) || findings.length === 0) {
    return {
      findings: [],
      telemetry: { inputCount: 0, outputCount: 0, collapsedCount: 0, groupsMerged: 0 },
      mergeDecisions: [],
    };
  }

  // Step 1: Exact cross-commit key deduplication (repository + path + identity + normalized snippet)
  const byKey = new Map<string, { item: T; count: number }>();
  const orderedKeys: string[] = [];

  for (const finding of findings) {
    const key = computeCrossCommitKey(finding, options.repositoryId);
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, { item: { ...finding }, count: 1 });
      orderedKeys.push(key);
    } else {
      existing.item = mergeTwoFindings(existing.item, finding);
      existing.count += 1;
    }
  }

  const step1MergedItems = new WeakSet<object>();
  const exactDeduped: T[] = [];
  for (const key of orderedKeys) {
    const entry = byKey.get(key)!;
    exactDeduped.push(entry.item);
    if (entry.count > 1) {
      step1MergedItems.add(entry.item);
    }
  }

  const step1GroupsMerged = exactDeduped.filter((item) => step1MergedItems.has(item)).length;

  if (options.enableNearDuplicateMerge === false) {
    return {
      findings: exactDeduped,
      telemetry: {
        inputCount: findings.length,
        outputCount: exactDeduped.length,
        collapsedCount: findings.length - exactDeduped.length,
        groupsMerged: step1GroupsMerged,
      },
      mergeDecisions: [],
    };
  }

  // Step 2: Near-duplicate merge by (CWE, normalized path, nearby lines)
  const lineWindow = options.proximityLines ?? options.crossPassLineWindow;
  const nearMerged = mergeNearDuplicateFindings(exactDeduped, {
    proximityLines: lineWindow,
  });

  const step2OverlapCount =
    nearMerged.mergeDecisions.length === 0
      ? 0
      : exactDeduped.filter(
          (item) => step1MergedItems.has(item) && nearMerged.findings.includes(item),
        ).length;

  const afterNearDuplicate = nearMerged.findings;
  const finalFindings = options.enableCrossPass
    ? deduplicateCrossPassFindings(afterNearDuplicate, {
        lineWindow,
      }).findings
    : afterNearDuplicate;

  const groupsMerged =
    nearMerged.mergeDecisions.length === 0
      ? step1GroupsMerged
      : nearMerged.mergeDecisions.length + step2OverlapCount;

  return {
    findings: finalFindings,
    telemetry: {
      inputCount: findings.length,
      outputCount: finalFindings.length,
      collapsedCount: findings.length - finalFindings.length,
      groupsMerged,
    },
    mergeDecisions: nearMerged.mergeDecisions,
  };
}
