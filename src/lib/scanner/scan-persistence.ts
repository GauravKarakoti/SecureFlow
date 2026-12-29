/**
 * The mapping between what a scan produces and what Prisma will accept (#747).
 *
 * `src/lib/scanner/scanEngine.ts` cannot be unit tested — it constructs an
 * Octokit app, talks to the LLM and writes through the shared Prisma client — so
 * every decision it makes about the *shape* of a database write lives here
 * instead, where it can be exercised directly.
 *
 * There is a specific reason this module exists rather than the engine simply
 * calling the normalizers inline. Three columns the engine writes are Postgres
 * enums, and `scanEngine.ts` was reaching all three of them with values that are
 * not members:
 *
 *  - `ScanResult.policyDecision` and `ScanJob.policyDecision` are
 *    `PolicyDecision` (`PASS | REVIEW | BLOCK`), and `iq.evaluateFindings`
 *    answers `'PASS' | 'REVIEW REQUIRED' | 'BLOCKED'`. Two of the three
 *    answers are rejected.
 *  - `Finding.type` is `FindingType` (`SECRET | VULNERABILITY | MISCONFIG`) and
 *    `scanner.ts` stores display labels — `'Secret'`, `'Vulnerability'`,
 *    `'Misconfig'` — via `normalizeFindingTypeLabel`. All three are rejected.
 *
 * `src/lib/queue/worker.ts` has been converting these since #633 with
 * `normalizePolicyDecisionEnum` and `normalizeFindingTypeEnum`; the async engine
 * added in #712 passed `as any` instead. `as any` silences the compiler and
 * changes nothing about what Postgres does with the value, and because the
 * engine's persistence phase is wrapped in a `catch` that only logs, the
 * rejection was invisible: the job reported `COMPLETED` and no row appeared.
 *
 * So the conversions are centralised, named, and covered.
 */

import type { ScanFinding } from "@/lib/armor/scanner";
import { normalizeFindingTypeEnum, normalizePolicyDecisionEnum } from "@/lib/finding-taxonomy";
import { toStoredSeverity, totalRiskScore } from "@/lib/severity";
import { isShadowFinding } from "@/lib/policies/enforcement-mode";
import { resolveFindingCategories } from "@/lib/owasp";
import { resolveCwe } from "@/lib/cwe";
import { type ConfidenceLevel, confidenceSchema, DEFAULT_CONFIDENCE } from "@/lib/confidence";
import {
  encryptText,
  getActiveKeyId,
  isFindingEncryptionEnabled,
} from "@/lib/security/finding-encryption";
import {
  riskContextComplianceTags,
  type RiskSignalContribution,
} from "@/lib/scanner/finding-risk-score";
import { deduplicateFindings } from "./finding-dedup";
import {
  computeScanDurationMs,
  normalizeTokenUsageFields,
  type RawTokenUsageInput,
} from "@/lib/scans/telemetry";
import { attachScanCacheMetadata, type ScanCacheStatsSummary } from "@/lib/scans/cache-status";

/** The `PolicyDecision` members, mirroring `prisma/schema.prisma`. */
export type StoredPolicyDecision = "PASS" | "REVIEW" | "BLOCK";

/** The `FindingType` members, mirroring `prisma/schema.prisma`. */
export type StoredFindingType = "SECRET" | "VULNERABILITY" | "MISCONFIG";

/**
 * A finding after the engine has been over it.
 *
 * `ScanFinding` is what the scanner returns. The engine then adds a fingerprint
 * in phase 3 and, for findings that survive suppression, an AI explanation and
 * remediation in phase 4 — none of which `ScanFinding` declares, which is why
 * `scanEngine.ts` produced eight `TS2339`/`TS7006` errors against it and why
 * `npm run typecheck` was red on `main`.
 *
 * The added fields are optional rather than required because the engine's
 * enrichment step has a `catch` that returns the un-enriched finding, and
 * suppressed findings skip enrichment entirely. A required field would be a
 * claim the pipeline does not make.
 */
export interface EnrichedScanFinding extends ScanFinding {
  /** Stable content hash, assigned in phase 3. See `computeFingerprint`. */
  fingerprint?: string;
  /** AI explanation, masked. Absent when enrichment failed or was skipped. */
  explanation?: string;
  /** AI remediation suggestion, masked. */
  remediation?: string;
  /** Whether the explanation flow suspected prompt injection in the snippet. */
  promptInjectionSuspected?: boolean;
  /** Explanatory note or previous dismissal expiry note (#1890). */
  note?: string;
  /** Previous dismissal expiry note (#1890). */
  expiryNote?: string;
  /** Attached LLM explanation when merged with a near-duplicate model finding (#2926). */
  modelExplanation?: string;
  /** Suppression status (e.g. "SUPPRESSED_BY_RULE") if suppressed by an installation rule. */
  suppressionStatus?: string;
  /** ID of the matching SuppressionRule if suppressed by an installation rule. */
  suppressionRuleId?: string;
  /** Framework policy preset identifier if detected by a framework preset (#2166). */
  presetId?: string | null;
  /** Human-readable framework policy preset name if detected by a framework preset (#2166). */
  presetName?: string | null;
  /** Optional classification tag, e.g. BASELINE (#2011) or POST_MERGE (#2167). */
  tag?: string | null;
  /** Origin of the finding: PR diff, default-branch BASELINE (#2404), or POST_MERGE. */
  source?: "PR" | "BASELINE" | "POST_MERGE";
  /** Contextual 0–100 risk score and contributing signals alongside original severity (#3265). */
  riskScore?: number;
  riskSignals?: RiskSignalContribution[];
  /** Optional compliance/category tags persisted alongside the finding. */
  complianceTags?: string[];
}

/**
 * Thrown when a job carries an installation id that cannot address GitHub.
 *
 * Distinguished from a generic `Error` so the worker can tell "this job is
 * malformed and will never succeed" from "GitHub was unreachable this time".
 */
export class InvalidInstallationIdError extends Error {
  constructor(value: unknown) {
    super(`Scan job carries an unusable GitHub installation id: ${JSON.stringify(value)}`);
    this.name = "InvalidInstallationIdError";
  }
}

/**
 * Thrown when the scan itself succeeded but its results could not be stored.
 *
 * The distinction matters to the worker: the GitHub check run and PR comment
 * have already been posted at this point, so a retry duplicates them. The engine
 * raises this only after finishing, and the worker treats it as terminal rather
 * than as a reason to re-run the scan.
 */
export class ScanPersistenceError extends Error {
  constructor(reason: string) {
    super(`Scan completed but its results could not be persisted: ${reason}`);
    this.name = "ScanPersistenceError";
  }
}

/**
 * Coerce `ScanJobData.installationId` to the number Octokit requires.
 *
 * The field is typed `number | string` because `/api/findings` accepts either
 * and BullMQ round-trips job data through JSON, where a large id supplied as a
 * string stays a string. `App.getInstallationOctokit` takes a `number` and
 * nothing narrowed it, which is the `TS2769` at `scanEngine.ts:86`.
 *
 * Parsed strictly. `Number('')` is `0` and `Number('12abc')` is `NaN`; both
 * would reach Octokit and produce a confusing 404 from the GitHub API rather
 * than a clear failure here. `parseInt` is avoided for the same reason — it
 * would accept `'123abc'`.
 */
export function parseInstallationId(value: number | string): number {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value <= 0) throw new InvalidInstallationIdError(value);
    return value;
  }

  if (typeof value !== "string") throw new InvalidInstallationIdError(value);

  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) throw new InvalidInstallationIdError(value);

  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) throw new InvalidInstallationIdError(value);

  return parsed;
}

/**
 * The stored `PolicyDecision` for a scanner verdict.
 *
 * A thin alias over `normalizePolicyDecisionEnum` so the engine reads as
 * converting rather than asserting, and so this module owns the one import.
 */
export function storedPolicyDecision(decision: unknown): StoredPolicyDecision {
  return normalizePolicyDecisionEnum(decision);
}

/**
 * The GitHub check-run conclusion for a scanner verdict.
 *
 * Was an inline ternary chained on the exact strings `'PASS'` and
 * `'REVIEW REQUIRED'`, so any change to `iq.evaluateFindings`' phrasing would
 * silently start reporting every scan as `failure`. Routing through the same
 * normalizer as the database write means the check run and the stored row can
 * no longer disagree.
 */
export function checkRunConclusion(decision: unknown): "success" | "action_required" | "failure" {
  switch (storedPolicyDecision(decision)) {
    case "PASS":
      return "success";
    case "BLOCK":
      return "failure";
    default:
      return "action_required";
  }
}

/** A `Finding` row as `scanResult.create` nests it. */
export interface FindingCreateInput {
  type: StoredFindingType;
  severity: ReturnType<typeof toStoredSeverity>;
  fileLocation: string;
  lineStart: number | null;
  lineEnd: number | null;
  codeSnippet: string | null;
  explanation: string | null;
  remediation: string | null;
  promptInjectionSuspected: boolean;
  fingerprint: string;
  cwe: string | null;
  owaspCategory: string | null;
  confidence: ConfidenceLevel;
  confidenceReason: string | null;
  suppressionStatus: string | null;
  suppressionRuleId: string | null;
  tag?: string | null;
  source?: "PR" | "BASELINE" | "POST_MERGE";
  isBaseline?: boolean;
  isShadow?: boolean;
  shadowPolicyId?: string | null;
  shadowPolicyName?: string | null;
  complianceTags?: string[];
  encryptionKeyId?: string | null;
  promptVersion?: string;
  livenessStatus?: string | null;
  livenessCheckedAt?: Date | null;
}

/**
 * Map one finding onto its `Finding` row.
 *
 * Mirrors `src/lib/queue/worker.ts:871-885` deliberately: the synchronous
 * webhook path and the queued path must produce identical rows, or the
 * dashboard's counts depend on which pipeline happened to run.
 *
 * `toStoredSeverity`, not `normalizeSeverity`: the latter can answer `'NONE'`
 * for a scanner verdict of clean/pass/ok, and `NONE` is not a `FindingSeverity`
 * member, so the insert fails outright (#686).
 *
 * `lineStart` / `lineEnd` are guarded on `typeof === 'number'` because the
 * scanner leaves them `undefined` when the model did not report a line, and
 * `undefined` in a Prisma `create` means "omit the column", which for a nullable
 * column is the same as null but for a required one is a silent difference. An
 * explicit null says what is meant.
 */
export function findingCreateInput(finding: EnrichedScanFinding): FindingCreateInput {
  const isBaseline = Boolean(
    (finding as any).isBaseline ||
    (finding as any).tag === "BASELINE" ||
    finding.source === "BASELINE",
  );
  const tag = (finding as any).tag || (isBaseline ? "BASELINE" : null);
  const source: "PR" | "BASELINE" | "POST_MERGE" =
    finding.source ?? (isBaseline ? "BASELINE" : tag === "POST_MERGE" ? "POST_MERGE" : "PR");
  const { cwe: resolvedCweId, owaspCategory: resolvedOwaspCategory } = resolveFindingCategories({
    cwe: finding.cwe,
    owaspCategory: (finding as { owaspCategory?: string | null }).owaspCategory,
    policyName: finding.policyName,
    policy: (finding as { policy?: string }).policy,
    ruleId: (finding as { ruleId?: string }).ruleId,
    type: finding.type,
    explanation: finding.explanation,
    description: finding.description,
    codeSnippet: finding.codeSnippet,
    fileLocation: finding.fileLocation,
    complianceTags: finding.complianceTags,
  });
  const explanation =
    finding.verificationStatus === "UNVERIFIED" && finding.verificationReason
      ? `[UNVERIFIED: ${finding.verificationReason}]\n\n${finding.explanation || ""}`.trim()
      : finding.explanation || null;

  const encrypted = encryptFinding({
    codeSnippet: finding.codeSnippet || null,
    explanation,
  });

  return {
    type: normalizeFindingTypeEnum(finding.type),
    severity: toStoredSeverity(finding.severity),
    fileLocation: finding.fileLocation,
    lineStart: typeof finding.lineStart === "number" ? finding.lineStart : null,
    lineEnd: typeof finding.lineEnd === "number" ? finding.lineEnd : null,
    codeSnippet: encrypted.codeSnippet || null,
    explanation: encrypted.explanation || null,
    remediation: finding.remediation || null,
    promptInjectionSuspected: Boolean(finding.promptInjectionSuspected),
    fingerprint: finding.fingerprint || "",
    cwe: resolvedCweId,
    owaspCategory: resolvedOwaspCategory,
    confidence: confidenceSchema.parse(finding.confidence ?? DEFAULT_CONFIDENCE),
    confidenceReason:
      typeof finding.confidenceReason === "string" && finding.confidenceReason.trim()
        ? finding.confidenceReason.trim()
        : null,
    suppressionStatus:
      finding.suppressionStatus ||
      (finding.verificationStatus === "UNVERIFIED" ? "UNVERIFIED" : null),
    suppressionRuleId: finding.suppressionRuleId || null,
    tag,
    source,
    isBaseline,
    complianceTags: Array.from(
      new Set([
        ...(isBaseline ? ["BASELINE"] : []),
        ...(Array.isArray(finding.complianceTags) ? finding.complianceTags : []),
        ...riskContextComplianceTags(finding.riskSignals),
      ]),
    ),
    encryptionKeyId: encrypted.encryptionKeyId || null,
    ...(typeof finding.promptVersion === "string" && finding.promptVersion.trim()
      ? { promptVersion: finding.promptVersion.trim() }
      : {}),
    ...(finding.isShadow ? { isShadow: true } : {}),
    ...(finding.shadowPolicyId ? { shadowPolicyId: finding.shadowPolicyId } : {}),
    ...(finding.shadowPolicyName ? { shadowPolicyName: finding.shadowPolicyName } : {}),
    ...(finding.livenessStatus ? { livenessStatus: finding.livenessStatus } : {}),
    ...(finding.livenessCheckedAt
      ? { livenessCheckedAt: new Date(finding.livenessCheckedAt) }
      : {}),
  };
}

/**
 * The risk score as the `Int` column will take it.
 *
 * `totalRiskScore` sums `riskWeight` values, which are integers today. Rounding
 * here is a guard against that changing under us: a fractional value reaches
 * Postgres as a rejected insert, and the rejection is currently swallowed.
 */
export function storedRiskScore(findings: readonly EnrichedScanFinding[]): number {
  const nonShadow = findings.filter((f) => !isShadowFinding(f));
  return Math.round(totalRiskScore(nonShadow));
}

/** The `data` for the `scanResult.create` a completed scan writes. */
export interface ScanResultCreateData {
  pullRequestId: string;
  headSha?: string;
  gateConfig?: object;
  hunkHashes?: unknown;
  reusedFromCache?: boolean;
  riskScore: number;
  policyDecision: StoredPolicyDecision;
  scanType?: string;
  startedAt?: Date | null;
  completedAt?: Date | null;
  durationMs?: number | null;
  promptTokens?: number | null;
  completionTokens?: number | null;
  totalTokens?: number | null;
  modelUsed?: string;
  promptVersion?: string;
  findings: { create: FindingCreateInput[] };
}

/**
 * Assemble the `ScanResult` write for a finished scan.
 *
 * `riskScore` is computed from `scoredFindings` while the rows come from
 * `findingsToPersist`, because the two sets are deliberately different:
 * suppressed findings are still stored, so the history survives a triage
 * decision being reversed, but they must not count toward the score or the
 * risk trend. Passing them separately makes that explicit instead of leaving it
 * to whichever array the caller happened to have in scope.
 */
export function deduplicateFindingsForPersistence<T extends EnrichedScanFinding>(
  findings: readonly T[],
  repositoryId?: string,
  proximityLines?: number,
) {
  return deduplicateFindings(findings, { repositoryId, proximityLines });
}

export function scanResultCreateData(args: {
  pullRequestId: string;
  headSha?: string;
  gateConfig?: object;
  hunkHashes?: unknown;
  reusedFromCache?: boolean;
  cacheStats?: ScanCacheStatsSummary | null;
  decision: unknown;
  scoredFindings: readonly EnrichedScanFinding[];
  findingsToPersist: readonly EnrichedScanFinding[];
  scanType?: string;
  startedAt?: Date | null;
  completedAt?: Date | null;
  durationMs?: number | null;
  tokenUsage?: RawTokenUsageInput | null;
  modelUsed?: string | null;
  promptVersion?: string | null;
}): ScanResultCreateData {
  const durationMs =
    typeof args.durationMs === "number" && Number.isFinite(args.durationMs) && args.durationMs >= 0
      ? Math.round(args.durationMs)
      : computeScanDurationMs(args.startedAt, args.completedAt);
  const usage = normalizeTokenUsageFields(args.tokenUsage);
  const gateConfig =
    args.reusedFromCache !== undefined
      ? attachScanCacheMetadata(args.gateConfig, {
          reusedFromCache: args.reusedFromCache,
          cacheStats: args.cacheStats,
        })
      : args.gateConfig;

  return {
    pullRequestId: args.pullRequestId,
    ...(args.headSha ? { headSha: args.headSha } : {}),
    ...(gateConfig ? { gateConfig } : {}),
    ...(args.hunkHashes !== undefined ? { hunkHashes: args.hunkHashes } : {}),
    ...(args.reusedFromCache !== undefined ? { reusedFromCache: args.reusedFromCache } : {}),
    riskScore: storedRiskScore(args.scoredFindings),
    policyDecision: storedPolicyDecision(args.decision),
    ...(args.scanType ? { scanType: args.scanType } : {}),
    ...(args.startedAt !== undefined ? { startedAt: args.startedAt } : {}),
    ...(args.completedAt !== undefined ? { completedAt: args.completedAt } : {}),
    ...(durationMs !== null ? { durationMs } : {}),
    ...(args.tokenUsage !== undefined
      ? {
          promptTokens: usage.promptTokens,
          completionTokens: usage.completionTokens,
          totalTokens: usage.totalTokens,
        }
      : {}),
    ...(args.modelUsed ? { modelUsed: args.modelUsed } : {}),
    ...(typeof args.promptVersion === "string" && args.promptVersion.trim()
      ? { promptVersion: args.promptVersion.trim() }
      : {}),
    findings: {
      create: args.findingsToPersist.map((f) => {
        const findingPromptVersion =
          typeof f.promptVersion === "string" && f.promptVersion.trim()
            ? f.promptVersion.trim()
            : typeof args.promptVersion === "string" && args.promptVersion.trim()
              ? args.promptVersion.trim()
              : undefined;
        return findingCreateInput(
          findingPromptVersion ? { ...f, promptVersion: findingPromptVersion } : f,
        );
      }),
    },
  };
}

/** The `ScanJob` update that closes out a successful run. */
export interface ScanJobCompletion {
  status: "COMPLETED";
  scannedFiles: number;
  vulnerabilitiesFound: number;
  riskScore: number;
  policyDecision: StoredPolicyDecision;
  completedAt: Date;
}

/**
 * The completion update for a finished scan job.
 *
 * This is the write that turned a successful scan into a failed one.
 * `workerPool.processJob` passed `result.policyDecision` — the raw
 * `'REVIEW REQUIRED'` / `'BLOCKED'` verdict — into `ScanJob.policyDecision`,
 * which is the same `PolicyDecision` enum. The update threw, the surrounding
 * `catch` marked the job `FAILED` and re-threw, and BullMQ retried the whole
 * scan: another round of LLM calls, a second check run and a second PR comment.
 * Only a `PASS` ever completed.
 */
export function scanJobCompletion(
  result: {
    scannedFiles: number;
    vulnerabilitiesFound: number;
    riskScore: number;
    policyDecision: unknown;
  },
  completedAt: Date = new Date(),
): ScanJobCompletion {
  return {
    status: "COMPLETED",
    scannedFiles: result.scannedFiles,
    vulnerabilitiesFound: result.vulnerabilitiesFound,
    riskScore: Math.round(result.riskScore),
    policyDecision: storedPolicyDecision(result.policyDecision),
    completedAt,
  };
}

/**
 * Progress as a whole percentage, clamped to 0-100.
 *
 * `Math.round((scanned / total) * 100)` is `NaN` when `total` is 0, and `NaN`
 * into an `Int` column is another rejected write. The engine's chunk loop also
 * advances `scannedFiles` by a fixed `CHUNK_SIZE`, so the last chunk of a
 * partial batch can overshoot `totalFiles` and report more than 100%.
 */
export function progressPercent(scannedFiles: number, totalFiles: number): number {
  if (!Number.isFinite(scannedFiles) || !Number.isFinite(totalFiles) || totalFiles <= 0) {
    return 0;
  }

  return Math.min(100, Math.max(0, Math.round((scannedFiles / totalFiles) * 100)));
}

export function encryptFinding<
  T extends {
    codeSnippet?: string | null;
    explanation?: string | null;
    encryptionKeyId?: string | null;
    [key: string]: unknown;
  },
>(
  finding: T,
  options?: { keyId?: string; force?: boolean },
): T & { encryptionKeyId: string | null } {
  if (!finding) {
    return { ...(finding as T), encryptionKeyId: null };
  }

  const shouldEncrypt = options?.force || isFindingEncryptionEnabled();
  if (!shouldEncrypt) {
    return {
      ...finding,
      encryptionKeyId: finding.encryptionKeyId ?? null,
    };
  }

  const keyId = options?.keyId ?? getActiveKeyId();
  const encryptedSnippet =
    finding.codeSnippet !== undefined ? encryptText(finding.codeSnippet, { keyId }) : undefined;
  const encryptedExplanation =
    finding.explanation !== undefined ? encryptText(finding.explanation, { keyId }) : undefined;

  return {
    ...finding,
    ...(encryptedSnippet !== undefined ? { codeSnippet: encryptedSnippet } : {}),
    ...(encryptedExplanation !== undefined ? { explanation: encryptedExplanation } : {}),
    encryptionKeyId: keyId,
  };
}
