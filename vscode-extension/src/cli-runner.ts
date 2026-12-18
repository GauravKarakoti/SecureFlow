import { spawn } from "node:child_process";
import path from "node:path";
import type {
  CliFileScanResult,
  CliRunOutcome,
  CliViolation,
  FindingSeverity,
  ParsedFinding,
  WorkspacePolicyConfig,
} from "./types";
import { isPathIgnored, loadWorkspacePolicyConfig } from "./config";

export const CLI_INSTALL_MESSAGE =
  "SecureFlow CLI was not found on your PATH. Install it via `npm install -g secureflow-cli` or `brew install GauravKarakoti/tap/secureflow`, or set `secureflow.cliPath` in VS Code Settings.";

export interface SpawnResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  errorCode?: string;
}

export type SpawnRunner = (command: string, args: string[], cwd: string) => Promise<SpawnResult>;

export const defaultSpawnRunner: SpawnRunner = (command, args, cwd) =>
  new Promise((resolve) => {
    const child = spawn(command, args, { cwd, shell: false });
    let stdout = "";
    let stderr = "";
    let settled = false;

    child.stdout?.on("data", (chunk: Buffer | string) => {
      stdout += chunk.toString();
    });
    child.stderr?.on("data", (chunk: Buffer | string) => {
      stderr += chunk.toString();
    });
    child.on("error", (err: NodeJS.ErrnoException) => {
      if (settled) return;
      settled = true;
      resolve({
        exitCode: null,
        stdout,
        stderr: err.message,
        errorCode: err.code,
      });
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      resolve({
        exitCode: code,
        stdout,
        stderr,
      });
    });
  });

function normalizeSeverity(raw: unknown): FindingSeverity {
  const upper = String(raw || "HIGH")
    .toUpperCase()
    .trim();
  if (
    upper === "CRITICAL" ||
    upper === "HIGH" ||
    upper === "MEDIUM" ||
    upper === "LOW" ||
    upper === "INFO"
  ) {
    return upper;
  }
  return "HIGH";
}

function inferSuggestedFix(v: CliViolation): string {
  if (v.remediation && v.remediation.trim()) return v.remediation.trim();
  if (v.guidance && v.guidance.trim()) return v.guidance.trim();
  if (v.fix && v.fix.trim()) return v.fix.trim();
  if (v.ruleId === "console-secret-logging") {
    return "Remove sensitive variables from console logging or redact secrets before logging.";
  }
  return "Move secrets to environment variables or a secret manager and address the flagged pattern.";
}

export function buildCliArgs(params: {
  targetPath: string;
  policyConfig: WorkspacePolicyConfig;
  enableAi?: boolean;
}): string[] {
  const args = [params.targetPath, "--format", "json", "--quiet"];
  if (params.policyConfig.secureFlowJsonPath) {
    args.push("--config", params.policyConfig.secureFlowJsonPath);
  }
  if (params.policyConfig.secureFlowIgnorePath) {
    args.push("--ignore-file", params.policyConfig.secureFlowIgnorePath);
  }
  if (params.enableAi) {
    args.push("--ai");
  }
  return args;
}

export function parseCliJsonOutput(
  stdout: string,
  workspaceRoot: string,
  policyConfig?: WorkspacePolicyConfig,
): ParsedFinding[] {
  const trimmed = stdout.trim();
  if (!trimmed) return [];

  // Handle optional leading non-JSON lines before `[` or `{`
  const jsonStart = Math.min(
    trimmed.indexOf("[") >= 0 ? trimmed.indexOf("[") : Number.MAX_SAFE_INTEGER,
    trimmed.indexOf("{") >= 0 ? trimmed.indexOf("{") : Number.MAX_SAFE_INTEGER,
  );
  if (jsonStart === Number.MAX_SAFE_INTEGER) {
    throw new Error("SecureFlow CLI did not output valid JSON.");
  }

  const parsed = JSON.parse(trimmed.slice(jsonStart)) as
    CliFileScanResult[] | { findings?: Array<Record<string, unknown>> };

  const findings: ParsedFinding[] = [];
  const disabledRules = policyConfig?.disabledRules ?? new Set<string>();
  const ignorePatterns = policyConfig?.ignorePatterns ?? [];

  if (Array.isArray(parsed)) {
    for (const fileEntry of parsed) {
      if (!fileEntry || typeof fileEntry.path !== "string") continue;
      const absPath = path.isAbsolute(fileEntry.path)
        ? fileEntry.path
        : path.resolve(workspaceRoot, fileEntry.path);
      if (isPathIgnored(absPath, workspaceRoot, ignorePatterns)) continue;

      for (const v of fileEntry.violations ?? []) {
        const ruleId = v.ruleId || "console-secret-logging";
        if (disabledRules.has(ruleId)) continue;
        const line = typeof v.line === "number" && v.line > 0 ? Math.floor(v.line) : 1;
        const endLine =
          typeof v.endLine === "number" && v.endLine >= line ? Math.floor(v.endLine) : line;
        const explanation = (
          v.explanation ||
          v.reason ||
          "Potential security issue detected."
        ).trim();

        findings.push({
          filePath: absPath,
          line,
          endLine,
          severity: normalizeSeverity(v.severity),
          ruleId,
          title: v.reason ? `SecureFlow: ${v.reason}` : `SecureFlow: ${ruleId}`,
          explanation,
          suggestedFix: inferSuggestedFix(v),
          helpUrl: v.helpUrl,
          maskedSnippet: v.text,
        });
      }
    }
    return findings;
  }

  if (parsed && Array.isArray(parsed.findings)) {
    for (const f of parsed.findings) {
      const rawLoc = String(f.fileLocation || f.path || "");
      if (!rawLoc) continue;
      const absPath = path.isAbsolute(rawLoc) ? rawLoc : path.resolve(workspaceRoot, rawLoc);
      if (isPathIgnored(absPath, workspaceRoot, ignorePatterns)) continue;
      const ruleId = String(f.ruleId || f.type || "secureflow-finding");
      if (disabledRules.has(ruleId)) continue;
      const line = typeof f.lineStart === "number" && f.lineStart > 0 ? Math.floor(f.lineStart) : 1;
      const endLine =
        typeof f.lineEnd === "number" && f.lineEnd >= line ? Math.floor(f.lineEnd) : line;

      findings.push({
        filePath: absPath,
        line,
        endLine,
        severity: normalizeSeverity(f.severity),
        ruleId,
        title: String(f.type || ruleId),
        explanation: String(f.explanation || f.description || "Security issue detected."),
        suggestedFix: String(f.remediation || f.guidance || "Review and remediate finding."),
        helpUrl: typeof f.helpUrl === "string" ? f.helpUrl : undefined,
        maskedSnippet: typeof f.codeSnippet === "string" ? f.codeSnippet : undefined,
      });
    }
  }

  return findings;
}

export async function runCliScan(params: {
  cliPath: string;
  targetPath: string;
  workspaceRoot: string;
  enableAi?: boolean;
  spawnRunner?: SpawnRunner;
  policyConfig?: WorkspacePolicyConfig;
}): Promise<CliRunOutcome> {
  const policyConfig = params.policyConfig ?? loadWorkspacePolicyConfig(params.workspaceRoot);

  if (
    params.targetPath !== params.workspaceRoot &&
    isPathIgnored(params.targetPath, params.workspaceRoot, policyConfig.ignorePatterns)
  ) {
    return {
      ok: false,
      errorType: "IGNORED",
      message: "Skipped file matched .secureflowignore / .secureflow.json ignore rules.",
    };
  }

  const args = buildCliArgs({
    targetPath: params.targetPath,
    policyConfig,
    enableAi: params.enableAi,
  });

  const runner = params.spawnRunner ?? defaultSpawnRunner;
  const result = await runner(params.cliPath || "secureflow", args, params.workspaceRoot);

  if (
    result.errorCode === "ENOENT" ||
    result.exitCode === 127 ||
    /not found|ENOENT/i.test(result.stderr)
  ) {
    return {
      ok: false,
      errorType: "CLI_NOT_FOUND",
      message: CLI_INSTALL_MESSAGE,
    };
  }

  // CLI exits non-zero (1 or 2) when blocking findings exist; still parse stdout JSON!
  if (result.stdout.trim()) {
    try {
      const findings = parseCliJsonOutput(result.stdout, params.workspaceRoot, policyConfig);
      return { ok: true, findings };
    } catch {
      return {
        ok: false,
        errorType: "PARSE_ERROR",
        message: "Failed to parse JSON output from SecureFlow CLI.",
      };
    }
  }

  if (result.exitCode !== 0 && result.exitCode !== null) {
    return {
      ok: false,
      errorType: "EXECUTION_ERROR",
      message: result.stderr.trim() || `SecureFlow CLI exited with code ${result.exitCode}.`,
    };
  }

  return { ok: true, findings: [] };
}
