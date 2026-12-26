import { Worker } from "node:worker_threads";
import { logger } from "@/lib/logger";
import { analyzeRegexForRedos } from "./redos-rules";
import {
  evaluateRuleExecutionBudget,
  type RuleExecutionBudgetReport,
} from "./budget-override-auditor";
import {
  analyzeRegexComplexity,
  type RegexComplexityResult,
} from "./redos-disable-guard";

export const DEFAULT_RULE_TIMEOUT_MS = 2_000;
export const DEFAULT_REGEX_WORKER_TIMEOUT_MS = 100;

export interface GuardedRuleSkipReport {
  ruleName: string;
  reason: "timeout" | "error";
  elapsedMs: number;
  budgetMs: number;
  detail: string;
}

export interface GuardedRuleTask<T> {
  ruleName: string;
  run: () => T[] | Promise<T[]>;
}

export interface GuardedRuleSuiteResult<T> {
  findings: T[];
  skippedRules: GuardedRuleSkipReport[];
  timings: Record<string, number>;
  budgetTelemetry?: RuleExecutionBudgetReport;
}

export interface GuardedRegexResult {
  matched: boolean;
  timedOut: boolean;
  elapsedMs: number;
  usedWorker: boolean;
  error?: string;
}

const WORKER_REGEX_EVAL_SOURCE = `
const { parentPort, workerData } = require("node:worker_threads");
try {
  const re = new RegExp(workerData.pattern, workerData.flags);
  const matched = re.test(workerData.input);
  parentPort.postMessage({ ok: true, matched });
} catch (err) {
  parentPort.postMessage({ ok: false, error: err instanceof Error ? err.message : String(err) });
}
`;

/**
 * Evaluates a regular expression against untrusted input with ReDoS isolation (#2925).
 * When the pattern is flagged as potentially catastrophic (or `forceWorker` is set),
 * execution runs inside a dedicated `worker_threads` Worker terminated if `timeoutMs` expires,
 * preventing catastrophic backtracking from stalling the Node event loop.
 */
export async function evaluateRegexWithGuard(
  pattern: string,
  flags: string,
  input: string,
  options: { timeoutMs?: number; forceWorker?: boolean } = {},
): Promise<GuardedRegexResult> {
  const timeoutMs =
    typeof options.timeoutMs === "number" &&
    Number.isFinite(options.timeoutMs) &&
    options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_REGEX_WORKER_TIMEOUT_MS;

  const analysis = options.forceWorker
    ? { vulnerable: true }
    : analyzeRegexForRedos(pattern, { maxPatternLength: 2000, budgetMs: 25 });

  const risky = Boolean(options.forceWorker || analysis.vulnerable || analysis.aborted);

  if (!risky) {
    const start = performance.now();
    try {
      const re = new RegExp(pattern, flags);
      const matched = re.test(input);
      return {
        matched,
        timedOut: false,
        elapsedMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
        usedWorker: false,
      };
    } catch (err) {
      return {
        matched: false,
        timedOut: false,
        elapsedMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
        usedWorker: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  return new Promise<GuardedRegexResult>((resolve) => {
    const start = performance.now();
    let settled = false;
    let worker: Worker;

    try {
      worker = new Worker(WORKER_REGEX_EVAL_SOURCE, {
        eval: true,
        workerData: { pattern, flags, input },
      });
    } catch (err) {
      resolve({
        matched: false,
        timedOut: false,
        elapsedMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
        usedWorker: false,
        error: err instanceof Error ? err.message : String(err),
      });
      return;
    }

    const finalize = (result: GuardedRegexResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    const timer = setTimeout(() => {
      void worker.terminate().catch(() => undefined);
      finalize({
        matched: false,
        timedOut: true,
        elapsedMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
        usedWorker: true,
        error: `Regex evaluation exceeded ${timeoutMs}ms budget and worker thread was terminated.`,
      });
    }, timeoutMs);

    worker.on("message", (msg: { ok?: boolean; matched?: boolean; error?: string }) => {
      void worker.terminate().catch(() => undefined);
      finalize({
        matched: Boolean(msg?.ok && msg?.matched),
        timedOut: false,
        elapsedMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
        usedWorker: true,
        ...(msg?.error ? { error: msg.error } : {}),
      });
    });

    worker.on("error", (err) => {
      void worker.terminate().catch(() => undefined);
      finalize({
        matched: false,
        timedOut: false,
        elapsedMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
        usedWorker: true,
        error: err instanceof Error ? err.message : String(err),
      });
    });

    worker.on("exit", (code) => {
      if (!settled && code !== 0) {
        finalize({
          matched: false,
          timedOut: false,
          elapsedMs: Math.max(0, Math.round((performance.now() - start) * 100) / 100),
          usedWorker: true,
          error: `Regex worker exited with code ${code}`,
        });
      }
    });
  });
}

/**
 * Executes a single deterministic rule task with a strict time budget (#2925).
 * If execution exceeds `budgetMs` or throws, the rule is reported as skipped instead of stalling the scan.
 */
export async function runSingleRuleWithGuard<T>(
  task: GuardedRuleTask<T>,
  budgetMs: number = DEFAULT_RULE_TIMEOUT_MS,
): Promise<{
  findings: T[];
  skipped?: GuardedRuleSkipReport;
  elapsedMs: number;
}> {
  const effectiveBudgetMs =
    typeof budgetMs === "number" && Number.isFinite(budgetMs) && budgetMs > 0
      ? budgetMs
      : DEFAULT_RULE_TIMEOUT_MS;
  const start = performance.now();

  let timerId: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;

  const timeoutPromise = new Promise<null>((resolve) => {
    timerId = setTimeout(() => {
      timedOut = true;
      resolve(null);
    }, effectiveBudgetMs);
  });

  try {
    const executionPromise = Promise.resolve().then(() => task.run());
    executionPromise.catch(() => undefined);
    const raceResult = await Promise.race([executionPromise, timeoutPromise]);
    if (timerId !== undefined) clearTimeout(timerId);

    const elapsedMs = Math.max(0, Math.round((performance.now() - start) * 100) / 100);

    if (timedOut || raceResult === null || elapsedMs > effectiveBudgetMs) {
      return {
        findings: [],
        elapsedMs,
        skipped: {
          ruleName: task.ruleName,
          reason: "timeout",
          elapsedMs,
          budgetMs: effectiveBudgetMs,
          detail: `Rule '${task.ruleName}' exceeded time budget (${elapsedMs}ms > ${effectiveBudgetMs}ms) and was skipped.`,
        },
      };
    }

    return {
      findings: Array.isArray(raceResult) ? raceResult : [],
      elapsedMs,
    };
  } catch (err) {
    if (timerId !== undefined) clearTimeout(timerId);
    const elapsedMs = Math.max(0, Math.round((performance.now() - start) * 100) / 100);
    const message = err instanceof Error ? err.message : String(err);
    return {
      findings: [],
      elapsedMs,
      skipped: {
        ruleName: task.ruleName,
        reason: "error",
        elapsedMs,
        budgetMs: effectiveBudgetMs,
        detail: `Rule '${task.ruleName}' failed cleanly and was skipped: ${message}`,
      },
    };
  }
}

/**
 * Runs a suite of deterministic rules under a per-rule time budget guard (#2925).
 * Rules that time out or throw are skipped and reported without halting remaining rules.
 */
export async function runDeterministicRulesWithGuard<T>(
  tasks: ReadonlyArray<GuardedRuleTask<T>>,
  options: {
    budgetMs?: number;
    onRuleSkipped?: (report: GuardedRuleSkipReport) => void;
  } = {},
): Promise<GuardedRuleSuiteResult<T>> {
  const budgetMs = options.budgetMs ?? DEFAULT_RULE_TIMEOUT_MS;
  const findings: T[] = [];
  const skippedRules: GuardedRuleSkipReport[] = [];
  const timings: Record<string, number> = {};

  for (const task of tasks) {
    const outcome = await runSingleRuleWithGuard(task, budgetMs);
    timings[task.ruleName] = outcome.elapsedMs;

    if (outcome.skipped) {
      skippedRules.push(outcome.skipped);
      logger.warn(`[RuleGuard] ${outcome.skipped.detail}`, {
        ruleName: outcome.skipped.ruleName,
        reason: outcome.skipped.reason,
        elapsedMs: outcome.skipped.elapsedMs,
        budgetMs: outcome.skipped.budgetMs,
      });
      options.onRuleSkipped?.(outcome.skipped);
      continue;
    }

    findings.push(...outcome.findings);
  }

  return {
    findings,
    skippedRules,
    timings,
    budgetTelemetry: evaluateRuleExecutionBudget(timings, {
      hardRuleMs: budgetMs,
    }),
  };
}

export function compileRegexWithComplexityGuard(
  pattern: string,
  flags = "",
): { compiled: boolean; regex: RegExp | null; complexity: RegexComplexityResult } {
  const complexity = analyzeRegexComplexity(pattern);
  if (!complexity.safe) {
    return { compiled: false, regex: null, complexity };
  }
  try {
    return { compiled: true, regex: new RegExp(pattern, flags), complexity };
  } catch (err) {
    return {
      compiled: false,
      regex: null,
      complexity: {
        safe: false,
        riskScore: 100,
        reason: err instanceof Error ? err.message : "INVALID_REGEX",
      },
    };
  }
}
