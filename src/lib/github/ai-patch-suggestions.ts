/**
 * AI-generated patches as PR suggestion comments (#1709).
 *
 * The webhook already posts GitHub ```suggestion blocks built from a finding's own
 * remediation text (#2005). This module can additionally ask the AI remediation flow
 * for a patch, but only under tight, explicit limits:
 *
 *  - OPT-IN. Off unless `SECUREFLOW_AI_PATCH_SUGGESTIONS=true` is set by the operator.
 *    It is an environment setting, not a `.secureflow.json` key, because every call costs
 *    the operator provider quota and a repository must not be able to switch it on.
 *  - Hard cap on provider calls per webhook run (`SECUREFLOW_AI_PATCH_MAX_CALLS`,
 *    default 3, never more than 10). Failed calls count against the cap.
 *  - Only findings that would get an inline suggestion anyway, and only when the
 *    finding's own remediation text did not already give a usable replacement.
 *  - Each patch must be one file, one hunk, within the CLI's changed-line limit, and
 *    replace exactly the lines the comment is anchored to.
 *  - Nothing is ever applied. The patch only becomes the body of a suggestion block that a
 *    human has to accept. Any failure falls back to the existing remediation-text block.
 */
import type { ScanFinding } from "@/lib/armor/scanner";
import type { EnrichedScanFinding } from "@/lib/scanner/scan-persistence";
import { validateGeneratedPatch } from "@/lib/patch/remediation-guard";
import { extractSuggestedReplacement, resolveAnchorRange } from "@/lib/github/suggested-changes";

type AnyFinding = ScanFinding | EnrichedScanFinding;

export const AI_PATCH_ENV_FLAG = "SECUREFLOW_AI_PATCH_SUGGESTIONS";
export const AI_PATCH_MAX_CALLS_ENV = "SECUREFLOW_AI_PATCH_MAX_CALLS";
export const DEFAULT_AI_PATCH_MAX_CALLS = 3;
export const HARD_MAX_AI_PATCH_CALLS = 10;
/** Same limit as `MAX_CHANGED_LINES` in packages/cli/src/remediate.ts (a test keeps them equal). */
export const AI_PATCH_MAX_CHANGED_LINES = 60;
/** Per provider call, so one slow call cannot stall the webhook. */
export const AI_PATCH_CALL_TIMEOUT_MS = 20_000;

export interface AiPatchSuggestionsConfig {
  enabled: boolean;
  maxCalls: number;
}

export function resolveAiPatchSuggestionsConfig(
  env: Record<string, string | undefined> = process.env,
): AiPatchSuggestionsConfig {
  const enabled = env[AI_PATCH_ENV_FLAG]?.trim().toLowerCase() === "true";
  const raw = env[AI_PATCH_MAX_CALLS_ENV]?.trim();
  let maxCalls = DEFAULT_AI_PATCH_MAX_CALLS;
  if (raw) {
    const n = Number(raw);
    if (Number.isInteger(n) && n >= 0) maxCalls = Math.min(n, HARD_MAX_AI_PATCH_CALLS);
  }
  return { enabled, maxCalls };
}

export interface AiPatchResult {
  patchDiff: string;
  explanation?: string;
  failureReason?: string;
}

export type AiPatchGenerator = (input: {
  vulnerableCode: string;
  findingDescription: string;
  filePath: string;
}) => Promise<AiPatchResult>;

export interface AiPatchReview {
  ok: boolean;
  reason?: string;
  /** The single hunk, without file headers. */
  hunk?: string;
}

/**
 * Accepts a patch only if it is one file, one hunk, small, valid under the server guard,
 * and removes exactly `expectedRemovedLines` lines (the lines the comment is anchored to).
 */
export function reviewSingleHunkPatch(
  patchDiff: string,
  explanation: string,
  filePath: string,
  expectedRemovedLines: number,
): AiPatchReview {
  if (!patchDiff || !patchDiff.trim()) return { ok: false, reason: "empty patch" };
  const guard = validateGeneratedPatch(patchDiff, explanation, filePath);
  if (!guard.valid) return { ok: false, reason: guard.reasons[0]?.message ?? "rejected by guard" };

  const lines = patchDiff.replace(/\r\n?/g, "\n").split("\n");
  const hunkStarts = lines.flatMap((l, i) =>
    /^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@/.test(l) ? [i] : [],
  );
  if (hunkStarts.length !== 1) return { ok: false, reason: "patch must have exactly one hunk" };

  const body = lines.slice(hunkStarts[0]!);
  const header = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(body[0]!)!;
  let added = 0;
  let removed = 0;
  let context = 0;
  for (const l of body.slice(1)) {
    if (l.startsWith("+")) added++;
    else if (l.startsWith("-")) removed++;
    else if (l.startsWith(" ")) context++;
    else if (l !== "" && !l.startsWith("\\")) return { ok: false, reason: "malformed hunk line" };
  }
  // The header counts must match the body, so a truncated or padded patch is not trusted.
  const oldCount = header[1] === undefined ? 1 : Number(header[1]);
  const newCount = header[2] === undefined ? 1 : Number(header[2]);
  if (oldCount !== removed + context || newCount !== added + context) {
    return { ok: false, reason: "hunk header does not match the hunk body" };
  }
  if (added === 0) return { ok: false, reason: "patch adds no lines" };
  if (added + removed > AI_PATCH_MAX_CHANGED_LINES) {
    return { ok: false, reason: `patch changes more than ${AI_PATCH_MAX_CHANGED_LINES} lines` };
  }
  if (removed !== expectedRemovedLines) {
    return { ok: false, reason: "patch does not replace exactly the commented lines" };
  }
  return { ok: true, hunk: body.join("\n").trimEnd() };
}

function isSecretFinding(f: AnyFinding): boolean {
  const t = (f.type || "").toLowerCase();
  return (
    t.includes("secret") ||
    Boolean(f.matchedSignatures?.some((s) => s.toLowerCase().includes("secret")))
  );
}

export interface AttachAiPatchOptions {
  config: AiPatchSuggestionsConfig;
  /** Max suggestions the repository allows per PR; calls never exceed it. */
  maxSuggestions: number;
  commentableLinesByFile: Map<string, Set<number>>;
  generate: AiPatchGenerator;
  /** Called before each provider call; may throw to stop (stale head, lost lease). */
  beforeCall?: () => void;
  timeoutMs?: number;
  log?: (message: string) => void;
}

export interface AttachAiPatchResult {
  findings: AnyFinding[];
  callsMade: number;
  patchesAttached: number;
}

async function withTimeout<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("AI patch call timed out")), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Returns the findings with a validated single-hunk patch attached as `suggestedFix` where
 * one could be generated. Findings are never mutated. Never throws, except that an error
 * thrown by `beforeCall` is passed on so a superseded scan still stops.
 */
export async function attachAiPatchSuggestions(
  findings: AnyFinding[],
  options: AttachAiPatchOptions,
): Promise<AttachAiPatchResult> {
  const { config } = options;
  const cap = Math.min(config.maxCalls, options.maxSuggestions);
  if (!config.enabled || cap <= 0) return { findings, callsMade: 0, patchesAttached: 0 };

  const out = findings.slice();
  let callsMade = 0;
  let patchesAttached = 0;

  for (let i = 0; i < findings.length && callsMade < cap; i++) {
    const f = findings[i]!;
    const severity = (f.severity || "").toUpperCase();
    if (severity !== "CRITICAL" && severity !== "HIGH") continue;
    if (isSecretFinding(f)) continue;
    const code = typeof f.codeSnippet === "string" ? f.codeSnippet : "";
    if (!code.trim()) continue;
    const anchor = resolveAnchorRange(f, options.commentableLinesByFile.get(f.fileLocation));
    if (anchor === null) continue;
    // The remediation text already gives a usable replacement: no provider call needed.
    if (extractSuggestedReplacement(f) !== null) continue;

    options.beforeCall?.();
    callsMade++;
    try {
      const result = await withTimeout(
        options.generate({
          vulnerableCode: code,
          findingDescription:
            (f as any).explanation || f.remediation || f.description || `${f.type} vulnerability`,
          filePath: f.fileLocation,
        }),
        options.timeoutMs ?? AI_PATCH_CALL_TIMEOUT_MS,
      );
      if (result.failureReason) {
        options.log?.(`AI patch unavailable (${result.failureReason}); keeping remediation text`);
        continue;
      }
      const review = reviewSingleHunkPatch(
        result.patchDiff,
        result.explanation ?? "",
        f.fileLocation,
        anchor.endLine - anchor.startLine + 1,
      );
      if (!review.ok || !review.hunk) {
        options.log?.(`AI patch rejected: ${review.reason}`);
        continue;
      }
      const candidate = {
        ...f,
        suggestedFix: review.hunk,
        aiPatchSuggested: true,
      } as unknown as AnyFinding;
      if (extractSuggestedReplacement(candidate) === null) {
        options.log?.("AI patch rejected: no safe replacement could be extracted");
        continue;
      }
      out[i] = candidate;
      patchesAttached++;
    } catch (err) {
      options.log?.(`AI patch failed: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  }

  return { findings: out, callsMade, patchesAttached };
}
