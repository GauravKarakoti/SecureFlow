import crypto from "node:crypto";
import { Worker } from "node:worker_threads";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { logger } from "@/lib/logger";
import {
  DEFAULT_PACK_MEMORY_MB,
  DEFAULT_PACK_TIMEOUT_MS,
  verifyRulePackManifest,
  type HostRulePackPolicy,
  type RulePack,
  type RulePackPermissions,
} from "./manifest";

export interface PackSandboxMatch {
  ruleId?: string;
  fileLocation: string;
  lineStart?: number;
  lineEnd?: number;
  codeSnippet?: string;
  message?: string;
  description?: string;
  remediation?: string;
}

export type RulePackDisableReason =
  "verification_failed" | "permission_denied" | "timeout" | "memory_limit" | "runtime_error";

export interface DisabledRulePackReport {
  packId: string;
  version?: string;
  reason: RulePackDisableReason;
  detail: string;
  elapsedMs: number;
}

export interface RulePackExecutionReport {
  packId: string;
  version: string;
  status: "completed" | "disabled";
  findingsCount: number;
  elapsedMs: number;
  disabledReport?: DisabledRulePackReport;
}

export interface RunRulePacksResult {
  findings: ScanFinding[];
  reports: RulePackExecutionReport[];
  disabledPacks: DisabledRulePackReport[];
}

const WORKER_SANDBOX_SOURCE = `
"use strict";
const { parentPort, workerData } = require("node:worker_threads");
const vm = require("node:vm");

function deepFreeze(obj) {
  if (!obj || typeof obj !== "object") return obj;
  Object.freeze(obj);
  for (const key of Object.keys(obj)) {
    deepFreeze(obj[key]);
  }
  return obj;
}

try {
  const { pack, files, grantedPermissions, timeoutMs } = workerData;
  const started = Date.now();
  const matches = [];

  for (const rule of pack.rules) {
    const elapsed = Date.now() - started;
    const remaining = Math.max(10, timeoutMs - elapsed);

    const sandboxContext = {
      Object,
      Array,
      String,
      Number,
      Boolean,
      RegExp,
      Math,
      JSON,
      Map,
      Set,
      Error,
      TypeError,
      RangeError,
      parseInt,
      parseFloat,
      isNaN,
      isFinite,
      __inputContext: deepFreeze({
        files: JSON.parse(JSON.stringify(files)),
        rule: { id: rule.id, name: rule.name, severity: rule.severity },
        permissions: JSON.parse(JSON.stringify(grantedPermissions)),
      }),
    };

    const vmContext = vm.createContext(sandboxContext, {
      codeGeneration: { strings: false, wasm: false },
    });

    const scriptSource = \`
      "use strict";
      (function(context) {
        const __fn = (function() {
          \${rule.evaluate}
          return typeof evaluate === "function" ? evaluate : null;
        })();
        if (!__fn) {
          throw new Error("Rule '" + context.rule.id + "' must define function evaluate(context)");
        }
        return __fn(context);
      })(__inputContext);
    \`;

    const rawOutput = vm.runInContext(scriptSource, vmContext, {
      timeout: remaining,
      displayErrors: true,
    });

    if (!Array.isArray(rawOutput)) {
      throw new Error("Rule '" + rule.id + "' must return an array of finding objects");
    }

    for (const item of rawOutput) {
      if (!item || typeof item !== "object") continue;
      matches.push({
        ruleId: typeof item.ruleId === "string" && item.ruleId ? item.ruleId : rule.id,
        fileLocation: typeof item.fileLocation === "string" ? item.fileLocation : "",
        lineStart: typeof item.lineStart === "number" ? item.lineStart : undefined,
        lineEnd: typeof item.lineEnd === "number" ? item.lineEnd : undefined,
        codeSnippet: typeof item.codeSnippet === "string" ? item.codeSnippet : undefined,
        message: typeof item.message === "string" ? item.message : undefined,
        description: typeof item.description === "string" ? item.description : undefined,
        remediation: typeof item.remediation === "string" ? item.remediation : undefined,
      });
    }
  }

  parentPort.postMessage({ ok: true, matches });
} catch (err) {
  const msg = err && typeof err.message === "string" ? err.message : String(err);
  const isTimeout = /Script execution timed out/i.test(msg);
  parentPort.postMessage({ ok: false, error: msg, timedOut: isTimeout });
}
`;

function filterFilesByPermissions(
  files: readonly FileChange[],
  permissions: RulePackPermissions,
): FileChange[] {
  if (!permissions.readFiles) {
    return [];
  }

  return files.map((file) => ({
    filename: file.filename,
    patch: permissions.readPatch ? file.patch : "",
    ...(permissions.readContent && typeof file.content === "string"
      ? { content: file.content }
      : {}),
  }));
}

function normalizeSandboxMatchesToFindings(params: {
  pack: RulePack;
  permissions: RulePackPermissions;
  matches: readonly PackSandboxMatch[];
  repositoryId: string;
}): ScanFinding[] {
  const { pack, permissions, matches, repositoryId } = params;
  const rulesById = new Map(pack.rules.map((r) => [r.id, r]));
  const findings: ScanFinding[] = [];

  for (const match of matches) {
    const rule = rulesById.get(match.ruleId || "") ?? pack.rules[0];
    if (!rule) continue;

    const lineStart =
      permissions.emitAnnotations && typeof match.lineStart === "number" && match.lineStart > 0
        ? Math.trunc(match.lineStart)
        : undefined;
    const lineEnd =
      permissions.emitAnnotations &&
      lineStart !== undefined &&
      typeof match.lineEnd === "number" &&
      match.lineEnd >= lineStart
        ? Math.trunc(match.lineEnd)
        : lineStart;

    const fileLocation = match.fileLocation || "unknown";
    const description = maskFindingText(
      match.description || match.message || `${rule.name} (Rule Pack: ${pack.metadata.id})`,
    );
    const codeSnippet = maskFindingText(match.codeSnippet || "");
    const fingerprint = crypto
      .createHash("sha256")
      .update(`${repositoryId}:${pack.metadata.id}:${rule.id}:${fileLocation}:${lineStart ?? 0}`)
      .digest("hex");

    findings.push({
      type: rule.name,
      severity: rule.severity,
      fileLocation,
      ...(lineStart !== undefined ? { lineStart } : {}),
      ...(lineEnd !== undefined ? { lineEnd } : {}),
      codeSnippet,
      description,
      remediation: match.remediation || rule.remediation,
      ...(rule.cwe ? { cwe: rule.cwe } : {}),
      fingerprint,
      matchedSignatures: [rule.id],
      policyName: `${pack.metadata.id}@${pack.metadata.version}`,
      detectionSource: "deterministic",
      sources: ["deterministic"],
      confidence: "HIGH",
    });
  }

  return findings;
}

/**
 * Executes a single validated `RulePack` inside an isolated `worker_threads` +
 * strict V8 `vm` context with no network, filesystem, or environment access and
 * strict time and memory bounds.
 */
export async function executeVerifiedRulePackInWorker(params: {
  pack: RulePack;
  grantedPermissions: RulePackPermissions;
  files: readonly FileChange[];
  repositoryId?: string;
}): Promise<
  | {
      ok: true;
      findings: ScanFinding[];
      elapsedMs: number;
    }
  | {
      ok: false;
      report: DisabledRulePackReport;
    }
> {
  const { pack, grantedPermissions, files } = params;
  const repositoryId = params.repositoryId ?? "default-repo";
  const timeoutMs = grantedPermissions.timeoutMs ?? DEFAULT_PACK_TIMEOUT_MS;
  const maxMemoryMb = Math.max(16, grantedPermissions.maxMemoryMb ?? DEFAULT_PACK_MEMORY_MB);
  const scopedFiles = filterFilesByPermissions(files, grantedPermissions);
  const start = performance.now();

  return new Promise((resolve) => {
    let settled = false;
    let worker: Worker;

    const finalize = (
      result:
        | { ok: true; findings: ScanFinding[]; elapsedMs: number }
        | { ok: false; report: DisabledRulePackReport },
    ) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    try {
      worker = new Worker(WORKER_SANDBOX_SOURCE, {
        eval: true,
        workerData: {
          pack,
          files: scopedFiles,
          grantedPermissions,
          timeoutMs,
        },
        resourceLimits: {
          maxOldGenerationSizeMb: maxMemoryMb,
          maxYoungGenerationSizeMb: Math.max(8, Math.floor(maxMemoryMb / 2)),
        },
      });
    } catch (err) {
      const elapsedMs = Math.max(0, Math.round((performance.now() - start) * 100) / 100);
      finalize({
        ok: false,
        report: {
          packId: pack.metadata.id,
          version: pack.metadata.version,
          reason: "runtime_error",
          detail: `Failed to start sandbox worker: ${err instanceof Error ? err.message : String(err)}`,
          elapsedMs,
        },
      });
      return;
    }

    const timer = setTimeout(() => {
      void worker.terminate().catch(() => undefined);
      const elapsedMs = Math.max(0, Math.round((performance.now() - start) * 100) / 100);
      finalize({
        ok: false,
        report: {
          packId: pack.metadata.id,
          version: pack.metadata.version,
          reason: "timeout",
          detail: `Rule pack '${pack.metadata.id}@${pack.metadata.version}' exceeded ${timeoutMs}ms time budget and was disabled for this scan.`,
          elapsedMs,
        },
      });
    }, timeoutMs + 50);

    worker.on(
      "message",
      (msg: { ok?: boolean; matches?: PackSandboxMatch[]; error?: string; timedOut?: boolean }) => {
        void worker.terminate().catch(() => undefined);
        const elapsedMs = Math.max(0, Math.round((performance.now() - start) * 100) / 100);

        if (!msg?.ok) {
          const reason: RulePackDisableReason = msg?.timedOut ? "timeout" : "runtime_error";
          finalize({
            ok: false,
            report: {
              packId: pack.metadata.id,
              version: pack.metadata.version,
              reason,
              detail: msg?.error || "Rule pack execution failed cleanly and was disabled.",
              elapsedMs,
            },
          });
          return;
        }

        const findings = normalizeSandboxMatchesToFindings({
          pack,
          permissions: grantedPermissions,
          matches: Array.isArray(msg.matches) ? msg.matches : [],
          repositoryId,
        });
        finalize({ ok: true, findings, elapsedMs });
      },
    );

    worker.on("error", (err) => {
      void worker.terminate().catch(() => undefined);
      const elapsedMs = Math.max(0, Math.round((performance.now() - start) * 100) / 100);
      const msg = err instanceof Error ? err.message : String(err);
      const isOom = /heap|out of memory|ERR_WORKER_OUT_OF_MEMORY|memory limit/i.test(msg);

      finalize({
        ok: false,
        report: {
          packId: pack.metadata.id,
          version: pack.metadata.version,
          reason: isOom ? "memory_limit" : "runtime_error",
          detail: isOom
            ? `Rule pack '${pack.metadata.id}@${pack.metadata.version}' exceeded memory limit (${maxMemoryMb}MB) and was disabled for this scan.`
            : `Rule pack '${pack.metadata.id}@${pack.metadata.version}' crashed and was disabled: ${msg}`,
          elapsedMs,
        },
      });
    });

    worker.on("exit", (code) => {
      if (!settled && code !== 0) {
        const elapsedMs = Math.max(0, Math.round((performance.now() - start) * 100) / 100);
        finalize({
          ok: false,
          report: {
            packId: pack.metadata.id,
            version: pack.metadata.version,
            reason: "memory_limit",
            detail: `Rule pack '${pack.metadata.id}@${pack.metadata.version}' terminated abnormally (exit ${code}; likely memory/resource limit) and was disabled for this scan.`,
            elapsedMs,
          },
        });
      }
    });
  });
}

/**
 * Verifies and executes a list of custom rule packs inside isolated workers.
 * Any pack that fails verification, violates permissions, throws, or exceeds
 * limits is cleanly disabled for that scan and reported without failing other packs.
 */
export async function runRulePacksInSandbox(
  rawPacks: readonly unknown[],
  files: readonly FileChange[],
  options: {
    policy?: HostRulePackPolicy;
    repositoryId?: string;
    previousPackSnapshots?: Readonly<
      Record<string, { version: string; permissions: RulePackPermissions }>
    >;
    approvedEscalationPackIds?: readonly string[];
  } = {},
): Promise<RunRulePacksResult> {
  const findings: ScanFinding[] = [];
  const reports: RulePackExecutionReport[] = [];
  const disabledPacks: DisabledRulePackReport[] = [];
  const approvedSet = new Set(options.approvedEscalationPackIds ?? []);

  for (const rawPack of rawPacks) {
    const verified = verifyRulePackManifest(rawPack, options.policy);
    if (!verified.ok) {
      const disabledReport: DisabledRulePackReport = {
        packId: verified.packId,
        version: verified.version,
        reason: verified.code === "PERMISSION_DENIED" ? "permission_denied" : "verification_failed",
        detail: verified.error,
        elapsedMs: 0,
      };
      disabledPacks.push(disabledReport);
      reports.push({
        packId: verified.packId,
        version: verified.version ?? "unknown",
        status: "disabled",
        findingsCount: 0,
        elapsedMs: 0,
        disabledReport,
      });
      logger.warn(`[RulePack] Disabled pack '${verified.packId}': ${verified.error}`);
      continue;
    }

    const previousSnapshot = options.previousPackSnapshots?.[verified.pack.metadata.id];
    if (previousSnapshot && !approvedSet.has(verified.pack.metadata.id)) {
      const capabilityDiff = diffRulePackCapabilities(
        previousSnapshot.permissions,
        verified.pack.permissions,
        previousSnapshot.version,
        verified.pack.metadata.version,
      );
      if (capabilityDiff.requiresAdminApproval) {
        const detail = `Capability escalation detected (${capabilityDiff.reasons.join(" ")}); explicit admin approval required before sandbox execution.`;
        const disabledReport: DisabledRulePackReport = {
          packId: verified.pack.metadata.id,
          version: verified.pack.metadata.version,
          reason: "permission_denied",
          detail,
          elapsedMs: 0,
        };
        disabledPacks.push(disabledReport);
        reports.push({
          packId: verified.pack.metadata.id,
          version: verified.pack.metadata.version,
          status: "disabled",
          findingsCount: 0,
          elapsedMs: 0,
          disabledReport,
        });
        logger.warn(`[RulePack] Blocked unapproved escalation '${verified.pack.metadata.id}': ${detail}`);
        continue;
      }
    }

    const outcome = await executeVerifiedRulePackInWorker({
      pack: verified.pack,
      grantedPermissions: verified.grantedPermissions,
      files,
      repositoryId: options.repositoryId,
    });

    if (!outcome.ok) {
      disabledPacks.push(outcome.report);
      reports.push({
        packId: verified.pack.metadata.id,
        version: verified.pack.metadata.version,
        status: "disabled",
        findingsCount: 0,
        elapsedMs: outcome.report.elapsedMs,
        disabledReport: outcome.report,
      });
      logger.warn(
        `[RulePack] Disabled failing pack '${verified.pack.metadata.id}': ${outcome.report.detail}`,
      );
      continue;
    }

    findings.push(...outcome.findings);
    reports.push({
      packId: verified.pack.metadata.id,
      version: verified.pack.metadata.version,
      status: "completed",
      findingsCount: outcome.findings.length,
      elapsedMs: outcome.elapsedMs,
    });
  }

  return { findings, reports, disabledPacks };
}

import { diffRulePackCapabilities } from "./capability-crl-guard";
