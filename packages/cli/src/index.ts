#!/usr/bin/env node
import fs from "fs";
import path from "path";
import {
  GitError,
  getStagedFiles,
  readStagedContent,
  getChangedFilesSince,
  getStagedDiffLineNumbers,
  getDiffLineNumbersSince,
  resolveMergeBaseSince,
  getRepoRoot,
  isGitRepository,
} from "./git.js";
import { installHook, uninstallHook, printHookHelp } from "./hook.js";
import { resolveCliVersion } from "./version.js";
import {
  scanFile,
  formatScanResults,
  parseFailOnArg,
  shouldFailScan,
  loadSecureFlowIgnore,
  blockingAiFindings,
  describeFailThreshold,
  filterBySeverity,
  parseSeverityFilter,
  generateVoiceSummaryText,
  countFindingsBySeverity,
  formatSeverityCounts,
  type FailOnSeverity,
  DEFAULT_IGNORE_PATTERNS,
  compileIgnorePatterns,
  type FileScanResult,
  type OutputFormat,
  type Severity,
} from "./scanner.js";
import { parseSecureFlowYaml, SECUREFLOW_YAML_FILE } from "./contracts/index.js";
import { loadCustomRulesFromConfig, type CompiledCustomRule } from "./custom-rules.js";
import {
  NetworkUnavailableError,
  requestAiFileScan,
  submitSbomScan,
  pollSbomScanStatus,
  requestWeb3Explanation,
  type AiFinding,
  type StagedFileForAiScan,
} from "./lib/api-client.js";
import { hostedAiScanSkipReason, localModeEnv, validateCliAiConfig } from "./lib/local-mode.js";
import { decodeTextInput } from "./encoding.js";
import {
  CliUsageError,
  parseVerbosityArg,
  parseQuietArg,
  parseVerboseArg,
  type VerbosityLevel,
  parseIgnoreFilePath,
  parseConfigFilePath,
  parseOutputFormat,
  parseOutputPath,
  parseVoiceArg,
  parseSinceArg,
  parseNoCacheArg,
  parseCacheClearArg,
  parseCachePruneArg,
  parseCacheStatsArg,
  parseCacheTtlArg,
  parseCacheMaxSizeArg,
  parseCacheDirArg,
  parseIgnoreSuppressionsArg,
  parseTargetDirectoryArg,
  parseStagedArg,
  parseBaselineArg,
  parseWatchArg,
  parseConcurrencyArg,
  parseHistoryArg,
  parseMaxCommitsArg,
  parseJunitGroupByArg,
} from "./lib/output-args.js";
import { scanFilesInPool } from "./worker-pool.js";
import {
  DEFAULT_BASELINE_FILENAME,
  loadBaseline,
  saveBaseline,
  createBaselineFromResults,
  updateBaselineWithResults,
  findFixedBaselineViolations,
  matchViolationAgainstBaseline,
  type BaselineCoverageEntry,
} from "./baseline.js";
import { discoverWorkspaceFiles } from "./workspace.js";
import {
  getCacheEntry,
  setCacheEntry,
  clearCache,
  pruneCache,
  getCacheStats,
  parseDurationMs,
  parseSizeBytes,
} from "./cache.js";
import { playVoiceDebrief } from "./lib/audio-player.js";
import {
  TerminalSpinner,
  ScanProgressIndicator,
  formatTuiScanSummary,
  initSecureFlow,
  formatInitGreeting,
} from "./lib/tui.js";
import { createCliOutput } from "./lib/output.js";
import { runWatchMode } from "./watch.js";
import { handleExplainCommand } from "./explain.js";
import { handleRemediateCommand } from "./remediate.js";
import { scanGitHistory, formatHistoryReport, DEFAULT_MAX_COMMITS } from "./history.js";
import { collectSecretFilePaths, formatCliHistoryRewriteGuidance } from "./history-rewrite.js";
import { handleCompletionCommand } from "./completion.js";
import { handleRulesCommand } from "./rules.js";
import { writeGithubStepSummary } from "./lib/github-summary.js";
import { checkForCliUpdate } from "./update-notifier.js";

const cliOutput = createCliOutput();
const DRY_RUN = process.argv.includes("--dry-run");
const AI_SKIP_REASON = hostedAiScanSkipReason(process.argv);

Object.assign(process.env, localModeEnv(process.argv, process.env));

if (typeof validateCliAiConfig === "function") {
  try {
    const cliAiConfig = validateCliAiConfig(process.argv, process.env);
    const baseInfo = cliAiConfig.baseUrl ? `, baseUrl=${cliAiConfig.baseUrl}` : "";
    cliOutput.verbose(
      `ℹ️  [SecureFlow] Active AI model: provider=${cliAiConfig.provider}, model=${cliAiConfig.model}${baseInfo}`,
    );
  } catch (err: any) {
    cliOutput.error(`❌ [SecureFlow] Configuration Error: ${err.message}`);
    process.exit(1);
  }
}

function printMcpHelp(): void {
  console.log(`
SecureFlow CLI - Threat Intelligence MCP Server

Usage:
  secureflow mcp [options]

Description:
  Start the SecureFlow Threat Intelligence Model Context Protocol (MCP) server over stdio.
  Communicates using JSON-RPC protocol over standard input/output with automatic
  heartbeat liveness monitoring and graceful broken pipe / EOF recovery.

Options:
  -h, --help                     Show this help message
  --heartbeat-interval=<ms>      Interval between client liveness ping checks (default: 30000ms, 0 to disable)
  --heartbeat-timeout=<ms>       Timeout waiting for client pong response (default: 10000ms)
  --stall-timeout=<ms>           Timeout for stdio stream inactivity / stall detection (default: 60000ms, 0 to disable)
`);
}

function parseMcpOptions(argv: string[]) {
  const options: {
    heartbeatIntervalMs?: number;
    heartbeatTimeoutMs?: number;
    stallTimeoutMs?: number;
  } = {};

  for (const arg of argv) {
    if (arg.startsWith("--heartbeat-interval=")) {
      const val = Number.parseInt(arg.slice("--heartbeat-interval=".length), 10);
      if (!Number.isNaN(val) && val >= 0) options.heartbeatIntervalMs = val;
    } else if (arg.startsWith("--heartbeat-timeout=")) {
      const val = Number.parseInt(arg.slice("--heartbeat-timeout=".length), 10);
      if (!Number.isNaN(val) && val >= 0) options.heartbeatTimeoutMs = val;
    } else if (arg.startsWith("--stall-timeout=")) {
      const val = Number.parseInt(arg.slice("--stall-timeout=".length), 10);
      if (!Number.isNaN(val) && val >= 0) options.stallTimeoutMs = val;
    }
  }

  return options;
}

function printHelp(): void {
  console.log(`
SecureFlow CLI - Security analysis tool for staged git files

Usage:
  secureflow [path] [options]
  secureflow scan [path] [options]
  secureflow scan --staged [options]
  secureflow watch [path] [options]
  secureflow install-hook [options]
  secureflow uninstall-hook [options]
  secureflow hook install [options]
  secureflow hook uninstall [options]
  secureflow validate [file] [options]
  secureflow doctor [options]
  secureflow mcp [options]
  secureflow sbom <file> [options]
  secureflow rules list [--json]
  secureflow explain <rule-id> [options]
  secureflow explain --list
  secureflow explain --web3 [options]
  secureflow completion <bash|zsh|fish>

Commands:
  scan                   Scan workspace or staged files for security violations
  watch [path]           Watch workspace for file changes and rescan continuously
  install-hook           Install Git pre-commit hook to scan staged files (preserves existing hooks) (#2143)
  uninstall-hook         Uninstall Git pre-commit hook (preserves existing hooks) (#2143)
  hook install           Alias for 'secureflow install-hook' (#2020)
  hook uninstall         Alias for 'secureflow uninstall-hook' (#2020)
  validate [file]        Validate .secureflow.json, .secureflow.yml, and .secureflowignore against schema with line-numbered error reports
  doctor                 Diagnose environment variables, DB/Redis connectivity, migrations, LLM keys, and GitHub App setup
  mcp                    Start the SecureFlow Threat Intelligence Model Context Protocol (MCP) server over stdio
  sbom <file>            Scan software bill of materials (manifests: package.json, requirements.txt, etc.)
  rules list [--json]    List deterministic rules with CWE, severity, languages, and disable keys (#2908)
  explain <rule-id>      Show description, severity, fix examples, and docs for a rule (#2142)
  explain --list         List all available built-in rule IDs and severities (#2142)
  explain --web3         Generate AI security analysis and remediation for Web3 / Smart Contract findings
  remediate <finding-id> Show an AI-generated fix as a diff (suggest-only; --apply writes it after review)
  cache-clear            Clear the local scan cache directory (.secureflow/cache)
  cache-prune            Prune expired (TTL) and excess (max size) entries from cache
  cache-stats            Display diagnostic storage statistics and telemetry for scan cache
  baseline create [file] Create or overwrite a findings baseline file (.secureflow-baseline.json) (#2060)
  baseline update [file] Update baseline with current scan results (removes fixed, records new) (#2060)
  completion <shell>     Print shell completion script for bash, zsh, or fish

Options:
  -w, --watch            Watch workspace for file changes and rescan continuously
  --concurrency <num>    Number of concurrent file scan workers (default: CPU count)
  --baseline [file]      Path to baseline file to suppress legacy findings (default: .secureflow-baseline.json)
  --staged               Scan only the staged diff (blocks commits on secrets at configured severity)
  --ai                   Allow hosted AI API scan during --staged hook checks
  --fail-closed          Block scan/commit if the hosted API is unreachable (default: fail-open)
  --husky                Install/uninstall hook in .husky/pre-commit
  --git-hooks            Install/uninstall hook in .git/hooks/pre-commit
  --init                 Initialize SecureFlow (interactive wizard for git hooks, .secureflow.json, .secureflow.yml, and .secureflowignore)
  --validate [file]      Validate configuration files against schema
  --force, -f            Overwrite existing configuration files without confirmation
  --severity <level>     Minimum blocking severity threshold for init or fail-on
  --ignore <paths>       Paths to ignore for init (comma-separated globs)
  --languages <langs>    Languages in repository for init (comma-separated)
  --husky                Initialize using Husky pre-commit hook (.husky/pre-commit)
  --blank                Initialize using Blank mode (package.json prepare script)
  --since <ref>          Scan only files changed versus specified git ref (e.g. --since origin/main)
  --history              Opt-in scan of git commit history for committed and later-removed secrets (#2145)
  --max-commits <num>    Maximum number of commits to inspect with --history (default: ${DEFAULT_MAX_COMMITS})
  --dir <path>           Recursively scan workspace directory
  --no-cache             Disable scan caching and force fresh analysis on all files
  --cache-dir <path>     Specify custom local cache directory
  --cache-ttl <duration> Max time-to-live for cache entries (e.g. 7d, 30d, 24h)
  --cache-max-size <sz>  Maximum cache directory storage ceiling (e.g. 50MB, 100M)
  -q, --quiet            Print only the summary and errors
  --verbose              Enable verbose logging (per-file timing and skipped files)
  --format <format>      Output format: text, json, sarif, csv, html, markdown, junit (default: text)
  --junit-group-by <mode> Group JUnit suites by "file" (default) or "policy"
  -o, --output <path>    Write output to specified file path
  --ignore-file <path>   Path to custom ignore configuration file
  --config <path>, -c    Path to custom configuration file (.secureflow.json)
  --fail-on <level>      Fail scan threshold (critical, high, medium, low, none)
  --local                Run scan locally without uploading files externally
  --local-model <tag>    Specify local AI model tag (default: llama3)
  --dry-run              Simulate scan execution without writing files
  --file <path>          Target file for explain subcommand
  --finding-type <type>  Vulnerability type identifier for explain subcommand
  --poll                 Poll until SBOM scan completion (for sbom command)
  -v, --voice            Play an audio summary debrief of scan findings upon completion
  --color                Force colored output even on non-TTY terminals
  --no-color             Disable colored output
  -V, --version          Print the CLI version
  -h, --help             Show this help message
`);
}

function parseSeverityArg(): Set<Severity> | null {
  const idx = process.argv.findIndex(
    (arg) => arg === "--severity" || arg.startsWith("--severity="),
  );
  if (idx === -1) return null;

  const arg = process.argv[idx]!;
  const valStr = arg.startsWith("--severity=")
    ? arg.slice("--severity=".length)
    : process.argv[idx + 1];
  if (!valStr) {
    console.error(
      "❌ [SecureFlow] --severity requires a comma-separated list (e.g. --severity high,critical)",
    );
    process.exit(1);
  }

  try {
    return parseSeverityFilter(valStr);
  } catch (err) {
    console.error(`❌ [SecureFlow] ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

function reportSkipped(result: FileScanResult): void {
  if (result.skipped) {
    cliOutput.verbose(`  ↷ skipped ${result.path} (${result.skipped})`);
  }
}

function reportFileTiming(filePath: string, durationMs: number, cached = false): void {
  const timingStr = durationMs < 1 ? `${durationMs.toFixed(2)}ms` : `${durationMs.toFixed(1)}ms`;
  const cachedStr = cached ? ", cached" : "";
  cliOutput.verbose(`  ✓ scanned ${filePath} (${timingStr}${cachedStr})`);
}

function reportViolations(result: FileScanResult): void {
  for (const violation of result.violations) {
    if (violation.custom || (violation.ruleId && violation.ruleId !== "console-secret-logging")) {
      cliOutput.error(
        `🚨 [SecureFlow] [Custom Rule: ${violation.ruleId || "custom"}] Violation detected in ${result.path}:${violation.line}`,
      );
      cliOutput.error(`  -> ${violation.text}`);
      cliOutput.error(`  why: ${violation.reason}`);
    } else {
      cliOutput.error(
        `🚨 [SecureFlow] Secret logging detected in ${result.path}:${violation.line}`,
      );
      cliOutput.error(`  -> ${violation.text}`);
      cliOutput.error(`  why: ${violation.reason} passed to a console call`);
    }
  }
}

function reportAiFinding(finding: AiFinding): void {
  cliOutput.error(
    `🤖 [SecureFlow AI] ${finding.severity} ${finding.type} in ${finding.fileLocation}${
      finding.lineStart ? `:${finding.lineStart}` : ""
    }`,
  );
  cliOutput.error(`  -> ${finding.description}`);
}

class ApiUnreachableFailClosedError extends Error {
  constructor(cause?: unknown) {
    super("Hosted AI scan API is unreachable and fail-closed mode is enabled.", { cause });
    this.name = "ApiUnreachableFailClosedError";
  }
}

function isEnvFlagEnabled(val: string | undefined): boolean {
  if (!val) return false;
  const normalized = val.trim().toLowerCase();
  return normalized === "1" || normalized === "true" || normalized === "yes";
}

async function runAiScanIfAvailable(
  stagedForAi: StagedFileForAiScan[],
  options: { failClosed?: boolean } = {},
): Promise<AiFinding[]> {
  const isStagedMode = process.argv.includes("--staged");
  const stagedAiRequested = process.argv.includes("--ai");
  if (isStagedMode && !stagedAiRequested) {
    cliOutput.verbose(
      "ℹ️  [SecureFlow] Pre-commit staged mode: running deterministic local scan without network.",
    );
    return [];
  }
  if (AI_SKIP_REASON === "local") {
    cliOutput.verboseWarn(
      "ℹ️  [SecureFlow] --local: hosted AI scan skipped, staged code stays on this machine.",
    );
  }
  if (AI_SKIP_REASON || stagedForAi.length === 0) return [];

  try {
    return await requestAiFileScan(stagedForAi);
  } catch (err) {
    if (err instanceof NetworkUnavailableError) {
      if (options.failClosed) {
        throw new ApiUnreachableFailClosedError(err);
      }
      cliOutput.warn(
        "⚠️  [SecureFlow] AI scan unreachable (fail-open default) -- continuing with local scan only.",
      );
      return [];
    }
    throw err;
  }
}

async function main(): Promise<number> {
  if (process.argv[2] === "rules") {
    const result = handleRulesCommand(process.argv.slice(2));
    if (result.exitCode !== 0) {
      console.error(result.output);
    } else {
      console.log(result.output);
    }
    return result.exitCode;
  }

  const firstArg = process.argv[2];
  if (firstArg === "--version" || firstArg === "-V") {
    console.log(resolveCliVersion());
    return 0;
  }
  if (firstArg === "completion") {
    const result = handleCompletionCommand(process.argv.slice(3));
    if (result.stdout) {
      process.stdout.write(result.stdout);
    }
    if (result.stderr) {
      console.error(result.stderr);
    }
    return result.exitCode;
  }

  if (parseCacheClearArg(process.argv)) {
    let customCacheDir: string | undefined;
    try {
      customCacheDir = parseCacheDirArg(process.argv);
    } catch (err: any) {
      console.error(`❌ [SecureFlow] ${err.message}`);
      return 1;
    }
    const repoRoot = getRepoRoot();
    const result = clearCache(customCacheDir, repoRoot);
    if (result.cleared) {
      console.log(
        `🧹 [SecureFlow] Cache cleared successfully (${result.count} entr${result.count === 1 ? "y" : "ies"} removed).`,
      );
      return 0;
    } else {
      console.error(`❌ [SecureFlow] Failed to clear cache directory at ${result.cacheDir}`);
      return 1;
    }
  }

  if (parseCachePruneArg(process.argv)) {
    let customCacheDir: string | undefined;
    let ttlMs: number | undefined;
    let maxSizeBytes: number | undefined;
    try {
      customCacheDir = parseCacheDirArg(process.argv);
      const ttlStr = parseCacheTtlArg(process.argv);
      if (ttlStr !== undefined) {
        const parsedTtl = parseDurationMs(ttlStr);
        if (parsedTtl === null) {
          throw new CliUsageError(
            `Invalid TTL duration "${ttlStr}". Examples: 7d, 24h, 30m, 3600s`,
          );
        }
        ttlMs = parsedTtl;
      }
      const maxSizeStr = parseCacheMaxSizeArg(process.argv);
      if (maxSizeStr !== undefined) {
        const parsedSize = parseSizeBytes(maxSizeStr);
        if (parsedSize === null) {
          throw new CliUsageError(
            `Invalid max cache size "${maxSizeStr}". Examples: 50MB, 100M, 1GB`,
          );
        }
        maxSizeBytes = parsedSize;
      }
    } catch (err: any) {
      console.error(`❌ [SecureFlow] ${err.message}`);
      return 1;
    }
    const repoRoot = getRepoRoot();
    const result = pruneCache({ ttlMs, maxSizeBytes, cacheDir: customCacheDir, cwd: repoRoot });
    const freedFormatted =
      result.freedBytes < 1024
        ? `${result.freedBytes} B`
        : result.freedBytes < 1024 * 1024
          ? `${(result.freedBytes / 1024).toFixed(1)} KB`
          : `${(result.freedBytes / (1024 * 1024)).toFixed(2)} MB`;
    console.log(
      `🧹 [SecureFlow] Cache pruned: ${result.prunedCount} entr${result.prunedCount === 1 ? "y" : "ies"} removed (${freedFormatted} freed), ${result.remainingCount} remaining.`,
    );
    return 0;
  }

  if (parseCacheStatsArg(process.argv)) {
    let customCacheDir: string | undefined;
    try {
      customCacheDir = parseCacheDirArg(process.argv);
    } catch (err: any) {
      console.error(`❌ [SecureFlow] ${err.message}`);
      return 1;
    }
    const repoRoot = getRepoRoot();
    const stats = getCacheStats(customCacheDir, repoRoot);

    if (process.argv.includes("--json")) {
      console.log(JSON.stringify(stats, null, 2));
      return 0;
    }

    const sizeFormatted =
      stats.totalSizeBytes < 1024
        ? `${stats.totalSizeBytes} B`
        : stats.totalSizeBytes < 1024 * 1024
          ? `${(stats.totalSizeBytes / 1024).toFixed(1)} KB`
          : `${(stats.totalSizeBytes / (1024 * 1024)).toFixed(2)} MB`;

    console.log(`\n📦 [SecureFlow] Scan Cache Statistics`);
    console.log(`─────────────────────────────────────────────`);
    console.log(`Location:          ${stats.cacheDir}`);
    console.log(`Total Entries:     ${stats.entryCount}`);
    console.log(`Disk Storage:      ${sizeFormatted}`);
    console.log(`Orphaned Temp:     ${stats.tempFileCount} files`);
    console.log(
      `Oldest Entry:      ${stats.oldestEntryAt ? new Date(stats.oldestEntryAt).toISOString() : "None"}`,
    );
    console.log(
      `Newest Entry:      ${stats.newestEntryAt ? new Date(stats.newestEntryAt).toISOString() : "None"}`,
    );
    const versions = Object.entries(stats.rulesetVersions);
    if (versions.length > 0) {
      console.log(
        `Ruleset Versions:  ${versions.map(([v, count]) => `v${v} (${count})`).join(", ")}`,
      );
    }
    console.log(`─────────────────────────────────────────────\n`);
    return 0;
  }

  if (
    process.argv[2] === "install-hook" ||
    process.argv[2] === "uninstall-hook" ||
    process.argv[2] === "hook"
  ) {
    const isTopLevelInstall = process.argv[2] === "install-hook";
    const isTopLevelUninstall = process.argv[2] === "uninstall-hook";
    const action = isTopLevelInstall
      ? "install"
      : isTopLevelUninstall
        ? "uninstall"
        : process.argv[3];

    if (
      (isTopLevelInstall || isTopLevelUninstall) &&
      (process.argv.includes("--help") || process.argv.includes("-h"))
    ) {
      printHookHelp();
      return 0;
    }

    if (action === "install") {
      const force =
        process.argv.includes("--force") ||
        process.argv.includes("-f") ||
        process.argv.includes("-y") ||
        process.argv.includes("--yes");
      const dryRun = process.argv.includes("--dry-run");
      const huskyFlag = process.argv.includes("--husky")
        ? true
        : process.argv.includes("--git-hooks") || process.argv.includes("--no-husky")
          ? false
          : undefined;
      let severity: string | undefined;
      for (let i = 2; i < process.argv.length; i++) {
        const arg = process.argv[i]!;
        if (arg === "--severity" || arg === "--fail-on") {
          severity = process.argv[i + 1];
          break;
        }
        if (arg.startsWith("--severity=")) {
          severity = arg.slice("--severity=".length);
          break;
        }
        if (arg.startsWith("--fail-on=")) {
          severity = arg.slice("--fail-on=".length);
          break;
        }
      }
      const result = await installHook({
        force,
        dryRun,
        ...(severity !== undefined ? { severity } : {}),
        ...(huskyFlag !== undefined ? { husky: huskyFlag } : {}),
      });
      if (result.success) {
        console.log(result.message);
        return 0;
      } else {
        console.error(result.message);
        return 1;
      }
    } else if (action === "uninstall") {
      const dryRun = process.argv.includes("--dry-run");
      const huskyFlag = process.argv.includes("--husky")
        ? true
        : process.argv.includes("--git-hooks") || process.argv.includes("--no-husky")
          ? false
          : undefined;
      const result = await uninstallHook({
        dryRun,
        ...(huskyFlag !== undefined ? { husky: huskyFlag } : {}),
      });
      if (result.success) {
        console.log(result.message);
        return 0;
      } else {
        console.error(result.message);
        return 1;
      }
    } else if (action === "--help" || action === "-h" || !action) {
      printHookHelp();
      return 0;
    } else {
      console.error(
        `❌ [SecureFlow] Unknown hook command "${action}". Supported commands: install, uninstall.`,
      );
      return 1;
    }
  }

  const isValidateCommand =
    process.argv[2] === "validate" ||
    process.argv.includes("--validate") ||
    process.argv.some((arg) => arg.startsWith("--validate="));

  if (isValidateCommand) {
    let targetPath: string | undefined;
    if (process.argv[2] === "validate") {
      const candidate = process.argv[3];
      if (candidate && !candidate.startsWith("-")) {
        targetPath = candidate;
      }
    } else {
      const idx = process.argv.findIndex((a) => a === "--validate" || a.startsWith("--validate="));
      if (idx !== -1) {
        const arg = process.argv[idx]!;
        if (arg.startsWith("--validate=")) {
          targetPath = arg.slice("--validate=".length);
        } else if (idx + 1 < process.argv.length && !process.argv[idx + 1]!.startsWith("-")) {
          targetPath = process.argv[idx + 1];
        }
      }
    }

    const { validateConfigFiles } = await import("./init-config.js");
    const report = validateConfigFiles({
      filePath: targetPath,
      targetDir: process.cwd(),
    });

    if (report.valid) {
      console.log("✅ [SecureFlow] Configuration validation passed.");
      for (const [file, res] of Object.entries(report.files)) {
        if (res.exists) {
          console.log(`   ✓ ${file} is valid`);
        }
      }
      return 0;
    } else {
      console.error(
        `❌ [SecureFlow] Configuration validation failed with ${report.allErrors.length} error(s):`,
      );
      for (const err of report.allErrors) {
        const colStr = err.column ? `:${err.column}` : "";
        console.error(`   ${err.file}:${err.line}${colStr} - ${err.message}`);
      }
      return 1;
    }
  }

  const isInitCommand =
    process.argv[2] === "init" ||
    process.argv.some(
      (arg) =>
        arg === "--init" || arg.startsWith("--init=") || arg === "--husky" || arg === "--blank",
    );

  if (isInitCommand) {
    const result = await initSecureFlow();
    const greeting = formatInitGreeting(result);
    if (result.success) {
      console.log(greeting);
      return 0;
    } else {
      console.error(greeting);
      return 1;
    }
  }

  if (process.argv[2] === "doctor" || process.argv.includes("--doctor")) {
    const { runDiagnostics, formatDoctorReport, printDoctorHelp } = await import("./doctor.js");
    if (process.argv.includes("--help") || process.argv.includes("-h")) {
      printDoctorHelp();
      return 0;
    }
    const report = await runDiagnostics({ argv: process.argv });
    if (process.argv.includes("--json")) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatDoctorReport(report));
    }
    return report.success ? 0 : 1;
  }

  const isMcpCommand = process.argv[2] === "mcp";

  if (isMcpCommand) {
    if (process.argv.includes("--help") || process.argv.includes("-h")) {
      printMcpHelp();
      return 0;
    }

    try {
      const { startMcpServer } = await import("./mcp/index.js");
      const mcpOptions = parseMcpOptions(process.argv);
      const session = await startMcpServer(mcpOptions);
      if (session && typeof session.waitForClose === "function") {
        await session.waitForClose();
      }
      return 0;
    } catch (err) {
      console.error(
        `❌ [SecureFlow MCP] Failed to start MCP server: ${err instanceof Error ? err.message : String(err)}`,
      );
      return 1;
    }
  }

  if (process.argv[2] === "sbom") {
    const filePath = process.argv[3];
    if (!filePath || filePath.startsWith("-")) {
      console.error(
        "❌ [SecureFlow SBOM] Please specify a manifest file (e.g. secureflow sbom package.json)",
      );
      return 1;
    }

    if (!fs.existsSync(filePath)) {
      console.error(`❌ [SecureFlow SBOM] File not found: ${filePath}`);
      return 1;
    }

    const content = fs.readFileSync(filePath, "utf-8");
    const fileName = filePath.split(/[/\\]/).pop() || filePath;
    const shouldPoll = process.argv.includes("--poll");

    try {
      console.log(
        `📦 [SecureFlow SBOM] Submitting ${fileName} for dependency vulnerability scan...`,
      );
      const submission = await submitSbomScan(fileName, content);
      console.log(
        `✅ [SecureFlow SBOM] Scan enqueued successfully! Job ID: ${submission.jobId} (status: ${submission.status})`,
      );

      if (shouldPoll) {
        console.log(`⏳ [SecureFlow SBOM] Polling status for job ${submission.jobId}...`);
        let attempts = 0;
        const maxAttempts = 10;
        while (attempts < maxAttempts) {
          await new Promise((r) => setTimeout(r, 1000));
          const statusRes = await pollSbomScanStatus(submission.jobId);
          if (statusRes.status === "COMPLETED") {
            const summary = statusRes.result?.summary;
            console.log(`\n🎉 [SecureFlow SBOM] Scan Complete!`);
            if (summary) {
              console.log(`   Total Dependencies: ${summary.totalDependencies}`);
              console.log(`   Vulnerable: ${summary.vulnerableDependencies}`);
              console.log(
                `   Critical: ${summary.criticalCount} | High: ${summary.highCount} | Medium: ${summary.mediumCount} | Low: ${summary.lowCount}`,
              );
            }
            return 0;
          } else if (statusRes.status === "FAILED") {
            console.error(`❌ [SecureFlow SBOM] Job failed: ${statusRes.error || "Unknown error"}`);
            return 1;
          }
          attempts++;
        }
        console.log(
          `ℹ️  [SecureFlow SBOM] Scan is still processing. Check status with: /api/sbom/scan/status/${submission.jobId}`,
        );
      }
      return 0;
    } catch (err) {
      console.error(`❌ [SecureFlow SBOM] ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  if (
    process.argv[2] === "explain" ||
    (process.argv.includes("explain") && process.argv.includes("--web3"))
  ) {
    if (process.argv.includes("--web3")) {
      const fileArgIdx = process.argv.indexOf("--file");
      const targetFile =
        fileArgIdx !== -1 && process.argv[fileArgIdx + 1]
          ? process.argv[fileArgIdx + 1]
          : undefined;
      const findingTypeIdx = process.argv.indexOf("--finding-type");
      const findingType =
        findingTypeIdx !== -1 && process.argv[findingTypeIdx + 1]
          ? process.argv[findingTypeIdx + 1]!
          : "Reentrancy Vulnerability";
      const severityIdx = process.argv.indexOf("--severity");
      const severityVal =
        severityIdx !== -1 && process.argv[severityIdx + 1]
          ? (process.argv[severityIdx + 1]!.toUpperCase() as any)
          : "HIGH";

      let codeSnippet = "";
      if (targetFile && fs.existsSync(targetFile)) {
        codeSnippet = fs.readFileSync(targetFile, "utf-8");
      } else {
        codeSnippet =
          '// Example contract snippet\nfunction withdraw() external {\n  (bool s, ) = msg.sender.call{value: bal}("");\n  bal = 0;\n}';
      }

      console.log(`🧠 [SecureFlow Web3] Generating smart contract security explanation...`);
      try {
        const explanation = await requestWeb3Explanation({
          findingType,
          severity: severityVal || "HIGH",
          description: `Potential Web3 flaw identified in ${targetFile || "contract"}.`,
          fileLocation: targetFile || "Contract.sol",
          codeSnippet,
        });

        console.log(`\n🛡️ [Ecosystem: ${explanation.ecosystem || "solidity"}]`);
        console.log(`📝 Explanation:\n   ${explanation.explanation}\n`);
        console.log(`🔧 Remediation Recommendations:`);
        explanation.remediationSuggestions.forEach((sug, i) => {
          console.log(`   ${i + 1}. ${sug}`);
        });
        return 0;
      } catch (err) {
        console.error(`❌ [SecureFlow Web3] ${err instanceof Error ? err.message : String(err)}`);
        return 1;
      }
    }

    // Offline built-in rule explanation engine (#2142)
    const { exitCode, output } = handleExplainCommand(process.argv.slice(2));
    if (exitCode === 0) {
      console.log(output);
    } else {
      console.error(output);
    }
    return exitCode;
  }

  if (process.argv[2] === "remediate") {
    // Suggest-only by default; --apply is an explicit opt-in (#1709)
    const { exitCode, output } = await handleRemediateCommand(process.argv.slice(2));
    if (exitCode === 0) {
      console.log(output);
    } else {
      console.error(output);
    }
    return exitCode;
  }

  if (process.argv[2] === "baseline") {
    const action = process.argv[3];
    if (action === "--help" || action === "-h" || !action) {
      console.log(`
SecureFlow CLI - Findings Baseline Management (#2060)

Usage:
  secureflow baseline create [path]
  secureflow baseline update [path] [--staged] [--prune-deleted]

Description:
  Manage findings baseline files (.secureflow-baseline.json) to suppress legacy
  violations and only block commits on newly introduced security issues.
`);
      return 0;
    }

    const targetBaselinePath =
      process.argv[4] && !process.argv[4].startsWith("-")
        ? process.argv[4]
        : (parseBaselineArg(process.argv) ?? DEFAULT_BASELINE_FILENAME);

    if (action === "create" || action === "update") {
      const repoRoot = getRepoRoot();
      const staged = process.argv.includes("--staged");
      const pruneDeleted = process.argv.includes("--prune-deleted");
      if (pruneDeleted && (staged || action !== "update"))
        throw new Error("--prune-deleted requires a full workspace baseline update");
      const files = staged
        ? getStagedFiles(repoRoot)
        : discoverWorkspaceFiles(".", { workspaceRoot: repoRoot });
      const coverage: BaselineCoverageEntry[] = [];
      const customIgnores = compileIgnorePatterns([...DEFAULT_IGNORE_PATTERNS]);
      const scanResults: FileScanResult[] = [];

      for (const file of files) {
        const resolved = path.resolve(repoRoot, file);
        try {
          const rawContent = staged
            ? readStagedContent(file, repoRoot)
            : (fs.readFileSync(resolved) as Buffer | string);
          if (rawContent === null) throw new Error("Staged content unavailable");
          const decoded = decodeTextInput(rawContent);
          const content = decoded.isBinary || decoded.text === null ? "\u0000" : decoded.text;
          const result = scanFile(file, content, customIgnores);
          scanResults.push(result);
          coverage.push({ path: file, status: result.skipped ? "skipped" : "scanned" });
        } catch {
          coverage.push({ path: file, status: "failed" });
        }
      }

      if (action === "create") {
        if (coverage.some((entry) => entry.status === "failed"))
          throw new Error("Baseline creation was incomplete; existing baseline was not changed");
        const baseline = createBaselineFromResults(scanResults);
        const saved = saveBaseline(baseline, targetBaselinePath, repoRoot);
        console.log(
          `✅ [SecureFlow] Created baseline file at ${saved} (${baseline.violations.length} violation(s) recorded).`,
        );
        return 0;
      } else {
        const existing = loadBaseline(targetBaselinePath, repoRoot);
        const baselineFile = path.resolve(repoRoot, targetBaselinePath);
        if (!existing && fs.existsSync(baselineFile))
          throw new Error("Existing baseline is invalid; refusing to overwrite it");
        if (pruneDeleted && existing)
          for (const entry of existing.violations) {
            try {
              fs.lstatSync(path.resolve(repoRoot, entry.path));
            } catch (error) {
              if ((error as NodeJS.ErrnoException).code === "ENOENT")
                coverage.push({ path: entry.path, status: "deleted" });
            }
          }
        const { updatedBaseline, addedCount, removedCount } = updateBaselineWithResults(
          existing,
          scanResults,
          { coverage },
        );
        const saved = saveBaseline(updatedBaseline, targetBaselinePath, repoRoot);
        console.log(
          `✅ [SecureFlow] Updated baseline file at ${saved} (+${addedCount} added, -${removedCount} removed, ${updatedBaseline.violations.length} total).`,
        );
        return 0;
      }
    } else {
      console.error(
        `❌ [SecureFlow] Unknown baseline action "${action}". Expected "create" or "update".`,
      );
      return 1;
    }
  }

  if (process.argv.includes("--help") || process.argv.includes("-h")) {
    printHelp();
    return 0;
  }

  if (isEnvFlagEnabled(process.env.SECUREFLOW_SKIP)) {
    console.warn(
      "⚠️  [SecureFlow] Scan bypassed via SECUREFLOW_SKIP=1. Remove SECUREFLOW_SKIP to re-enable security checks.",
    );
    return 0;
  }

  let format: OutputFormat;
  let outputPath: string | null;
  let customIgnorePath: string | undefined;
  let customConfigPath: string | undefined;
  let sinceRef: string | undefined;
  let noCache = false;
  let customCacheDir: string | undefined;
  let failOnThreshold: FailOnSeverity | null = null;
  let concurrency = 1;
  let historyMode = false;
  let maxCommits: number | undefined;
  let junitGroupBy: "file" | "policy" = "file";
  const ignoreSuppressions = parseIgnoreSuppressionsArg(process.argv);

  try {
    const verbosity = parseVerbosityArg(process.argv);
    cliOutput.setVerbosity(verbosity);
    format = parseOutputFormat(process.argv);
    outputPath = parseOutputPath(process.argv);
    customIgnorePath = parseIgnoreFilePath(process.argv);
    customConfigPath = parseConfigFilePath(process.argv);
    sinceRef = parseSinceArg(process.argv);
    noCache = parseNoCacheArg(process.argv);
    customCacheDir = parseCacheDirArg(process.argv);
    failOnThreshold = parseFailOnArg(process.argv);
    concurrency = parseConcurrencyArg(process.argv);
    historyMode = parseHistoryArg(process.argv);
    maxCommits = parseMaxCommitsArg(process.argv);
    junitGroupBy = parseJunitGroupByArg(process.argv);
    if (maxCommits !== undefined && !historyMode) {
      throw new CliUsageError("--max-commits requires --history");
    }
  } catch (error) {
    if (!(error instanceof CliUsageError)) throw error;
    cliOutput.error(`❌ [SecureFlow] ${error.message}`);
    return 1;
  }

  const hasFailOnFlag = process.argv.some(
    (arg) => arg === "--fail-on" || arg.startsWith("--fail-on="),
  );
  const voiceEnabled = parseVoiceArg(process.argv);
  const severityFilter = parseSeverityArg();
  const targetDir = parseTargetDirectoryArg(process.argv);
  const baselinePathArg = parseBaselineArg(process.argv);
  const repoInGit = isGitRepository();
  const isSinceMode = sinceRef !== undefined;
  const isStagedMode = parseStagedArg(process.argv);
  const isDirMode = targetDir !== undefined || (!isSinceMode && !isStagedMode && !repoInGit);

  if (isStagedMode && !repoInGit) {
    console.error("❌ [SecureFlow] Not a git repository (or git is not on PATH).");
    return hasFailOnFlag ? 2 : 1;
  }

  const repoRoot = getRepoRoot();
  const resolvedBaselineFile =
    baselinePathArg !== undefined
      ? repoRoot && !path.isAbsolute(baselinePathArg)
        ? path.resolve(repoRoot, baselinePathArg)
        : path.resolve(baselinePathArg)
      : null;
  const loadedBaseline =
    baselinePathArg !== undefined ? loadBaseline(baselinePathArg, repoRoot) : null;
  if (baselinePathArg !== undefined && !loadedBaseline) {
    if (resolvedBaselineFile && fs.existsSync(resolvedBaselineFile)) {
      console.error(
        `❌ [SecureFlow] Invalid baseline file "${baselinePathArg}". Refusing to run with malformed baseline.`,
      );
      return hasFailOnFlag ? 2 : 1;
    }
    if (!cliOutput.isQuiet) {
      cliOutput.verboseWarn(
        `⚠️  [SecureFlow] Baseline file "${baselinePathArg}" not found. No findings suppressed.`,
      );
    }
  }
  let baselineSuppressedCount = 0;
  const ignoreData = loadSecureFlowIgnore(customIgnorePath, repoRoot);

  // Load optional .secureflow.yml from repository root or cwd for ignore paths & minSeverity (#2356)
  const yamlBaseDir = repoRoot || targetDir || process.cwd();
  const yamlConfigPath = path.join(yamlBaseDir, SECUREFLOW_YAML_FILE);
  let yamlIgnoreGlobs: string[] = [];
  let yamlSeverityFilter: Set<Severity> | null = null;
  if (fs.existsSync(yamlConfigPath)) {
    try {
      const yamlRaw = fs.readFileSync(yamlConfigPath, "utf-8");
      const parsedYaml = parseSecureFlowYaml(yamlRaw, SECUREFLOW_YAML_FILE);
      if (parsedYaml.valid && parsedYaml.config) {
        yamlIgnoreGlobs = parsedYaml.config.ignore;
        if (parsedYaml.config.minSeverity && !severityFilter) {
          yamlSeverityFilter = parseSeverityFilter(parsedYaml.config.minSeverity);
        }
      } else if (!parsedYaml.valid) {
        console.warn(
          `⚠️  [SecureFlow] Invalid ${SECUREFLOW_YAML_FILE}: ${parsedYaml.errors.join("; ")}. Ignoring YAML config and using defaults.`,
        );
      }
    } catch {
      // Ignore unreadable local YAML config
    }
  }

  const effectiveSeverityFilter = severityFilter ?? yamlSeverityFilter;
  const customIgnores = compileIgnorePatterns([
    ...DEFAULT_IGNORE_PATTERNS,
    ...(ignoreData ? ignoreData.config.ignoredPaths : []),
    ...yamlIgnoreGlobs,
  ]);

  const customRulesResult = loadCustomRulesFromConfig({
    configPath: customConfigPath,
    targetDir,
    repoRoot,
  });

  if (customRulesResult.errors.length > 0) {
    console.error(
      `❌ [SecureFlow] Configuration Error: Invalid custom rule configuration${
        customRulesResult.configPath ? ` in '${customRulesResult.configPath}'` : ""
      }:`,
    );
    for (const err of customRulesResult.errors) {
      console.error(`  -> ${err}`);
    }
    return 1;
  }

  const customRules = customRulesResult.rules;
  if (customRules.length > 0) {
    cliOutput.verbose(
      `ℹ️  [SecureFlow] Loaded ${customRules.length} custom security rule(s) from ${customRulesResult.configPath}`,
    );
  }

  const isWatchMode = parseWatchArg(process.argv);
  if (isWatchMode) {
    return await runWatchMode({
      targetDir: targetDir ?? ".",
      workspaceRoot: repoRoot ?? process.cwd(),
      customIgnores,
      customRules,
      severityFilter: effectiveSeverityFilter,
      failOnThreshold,
      ignoreSuppressions,
    });
  }

  if (historyMode) {
    const historyCwd = targetDir ?? repoRoot;
    try {
      const historyResult = scanGitHistory({
        cwd: historyCwd,
        maxCommits,
        customIgnores,
        customRules,
      });

      const rendered =
        format === "json"
          ? JSON.stringify(historyResult, null, 2)
          : formatHistoryReport(historyResult, { quiet: cliOutput.isQuiet });

      if (outputPath) {
        if (DRY_RUN) {
          console.log(`[DRY RUN] Would write to ${outputPath}:\n${rendered}`);
        } else {
          fs.writeFileSync(outputPath, rendered, "utf-8");
        }
        console.log(`📄 [SecureFlow] History scan report written to ${outputPath}`);
      } else {
        console.log(rendered);
      }

      if (historyResult.findings.length === 0) {
        return 0;
      }
      const activeThreshold = failOnThreshold ?? parseFailOnArg();
      const shouldFail = shouldFailScan(
        historyResult.findings.map((f) => ({ severity: f.severity })),
        [],
        activeThreshold,
      );
      return shouldFail ? 1 : 0;
    } catch (error) {
      console.error(`❌ [SecureFlow] ${error instanceof GitError ? error.message : String(error)}`);
      return hasFailOnFlag ? 2 : 1;
    }
  }

  let filesToScan: string[] = [];
  let sinceMergeBase: string | undefined;

  try {
    if (targetDir !== undefined) {
      filesToScan = discoverWorkspaceFiles(targetDir, {
        workspaceRoot: repoRoot,
        customIgnores,
      });
    } else if (sinceRef !== undefined) {
      filesToScan = getChangedFilesSince(sinceRef);
      if (filesToScan.length > 0 && typeof resolveMergeBaseSince === "function") {
        try {
          sinceMergeBase = resolveMergeBaseSince(sinceRef);
        } catch {
          sinceMergeBase = undefined;
        }
      }
    } else if (isStagedMode || repoInGit) {
      filesToScan = getStagedFiles();
    } else {
      filesToScan = discoverWorkspaceFiles(".", {
        workspaceRoot: repoRoot,
        customIgnores,
      });
    }
  } catch (error) {
    console.error(`❌ [SecureFlow] ${error instanceof GitError ? error.message : String(error)}`);
    return hasFailOnFlag ? 2 : 1;
  }

  const fileResults: FileScanResult[] = [];
  const unreadable: string[] = [];
  const stagedForAi: StagedFileForAiScan[] = [];
  const cachedAiFindings: AiFinding[] = [];
  const newlyAnalyzed: Array<{ filePath: string; content: string; result: FileScanResult }> = [];
  let analyzedCount = 0;
  let cachedCount = 0;
  let skippedCount = 0;

  if (ignoreData) {
    cliOutput.verbose(
      `ℹ️  [SecureFlow] Loaded ${ignoreData.config.ignoredPaths.length} ignore pattern(s) from ignore configuration`,
    );
  }

  let violationCount = 0;

  const progress = new ScanProgressIndicator(filesToScan.length, {
    quiet: cliOutput.isQuiet,
    ...(format !== "text" ? { enabled: false } : {}),
  });

  if (filesToScan.length > 0) {
    const poolResult = await scanFilesInPool(filesToScan, {
      concurrency,
      customIgnores,
      optionsOrCustomRules: {
        ...(ignoreSuppressions ? { ignoreSuppressions } : {}),
        ...(customRules.length > 0 ? { customRules } : {}),
        ...(() => {
          const idx = process.argv.findIndex(
            (a) => a === "--max-line-length" || a.startsWith("--max-line-length="),
          );
          if (idx === -1) return {};
          const arg = process.argv[idx]!;
          const rawVal = arg.startsWith("--max-line-length=")
            ? arg.slice("--max-line-length=".length)
            : process.argv[idx + 1];
          const n = Number(rawVal);
          return Number.isInteger(n) && n >= 64 ? { maxLineLength: n } : {};
        })(),
      },
      repoRoot,
      isDirMode,
      isSinceMode,
      isStagedMode,
      noCache,
      customCacheDir,
      loadedBaseline,
      readStagedContent,
      getStagedDiffLineNumbers,
      getSinceDiffLineNumbers:
        isSinceMode && typeof getDiffLineNumbersSince === "function"
          ? (filePath: string, cwd?: string) =>
              getDiffLineNumbersSince(sinceRef!, filePath, cwd, sinceMergeBase)
          : undefined,
      onProgress: (current, _total, filePath) => {
        progress.update(current, filePath);
      },
      onNotice: (msg) => {
        if (format === "text") {
          progress.clear();
          cliOutput.info(msg);
        }
      },
      onError: (filePath, err) => {
        if (format === "text") {
          progress.clear();
          cliOutput.error(`⚠️  [SecureFlow] Error reading ${filePath}: ${err.message}`);
        }
      },
    });
    progress.done();

    fileResults.push(...poolResult.fileResults);
    unreadable.push(...poolResult.unreadable);
    stagedForAi.push(...poolResult.stagedForAi);
    cachedAiFindings.push(...poolResult.cachedAiFindings);
    newlyAnalyzed.push(...poolResult.newlyAnalyzed);
    analyzedCount = poolResult.analyzedCount;
    cachedCount = poolResult.cachedCount;
    skippedCount = poolResult.skippedCount;
    violationCount = poolResult.violationCount;
    baselineSuppressedCount = poolResult.baselineSuppressedCount;

    if (format === "text") {
      for (const result of poolResult.fileResults) {
        const timing = poolResult.fileTimings.get(result.path);
        if (cliOutput.isVerbose && timing) {
          if (result.skipped) {
            reportSkipped(result);
          } else {
            reportFileTiming(result.path, timing.elapsedMs, timing.cached);
          }
        }
        if (result.violations.length > 0) {
          progress.clear();
          reportViolations(result);
        }
      }
    }
  }

  const baselineFixedSummary = loadedBaseline
    ? findFixedBaselineViolations(loadedBaseline, fileResults, {
        includeMissingPaths: isDirMode,
      })
    : null;

  if (loadedBaseline && format === "text" && !cliOutput.isQuiet && baselineSuppressedCount > 0) {
    cliOutput.info(
      `ℹ️  [SecureFlow] Baseline (${baselinePathArg}): ${baselineSuppressedCount} suppressed, ${violationCount} new.`,
    );
    if (baselineFixedSummary && baselineFixedSummary.fixedCount > 0) {
      const preview = baselineFixedSummary.fixedViolations
        .slice(0, 5)
        .map((entry) => `${entry.path}:${entry.line}`)
        .join(", ");
      const remainder =
        baselineFixedSummary.fixedCount > 5
          ? ` (+${baselineFixedSummary.fixedCount - 5} more)`
          : "";
      console.log(
        `✅ [SecureFlow] Fixed findings: ${baselineFixedSummary.fixedCount} baselined finding(s) disappeared (${preview}${remainder}) — run \`secureflow baseline update\` to remove stale entries.`,
      );
    }
  }

  const filteredResults = effectiveSeverityFilter
    ? filterBySeverity(fileResults, effectiveSeverityFilter)
    : fileResults;

  let configBlockOn: FailOnSeverity | null = null;
  let configFailClosed = false;
  const configPath =
    customConfigPath || (repoRoot ? path.join(repoRoot, ".secureflow.json") : ".secureflow.json");
  if (fs.existsSync(configPath)) {
    try {
      const parsedConfig = JSON.parse(fs.readFileSync(configPath, "utf-8"));
      if (typeof parsedConfig?.gate?.failClosed === "boolean") {
        configFailClosed = parsedConfig.gate.failClosed;
      } else if (typeof parsedConfig?.failClosed === "boolean") {
        configFailClosed = parsedConfig.failClosed;
      }
      const blockOn = parsedConfig?.gate?.blockOn;
      if (typeof blockOn === "string") {
        const upper = blockOn.toUpperCase();
        if (
          upper === "CRITICAL" ||
          upper === "HIGH" ||
          upper === "MEDIUM" ||
          upper === "LOW" ||
          upper === "NONE"
        ) {
          configBlockOn = upper as FailOnSeverity;
        }
      }
    } catch {
      // Ignored here
    }
  }

  const failClosedMode =
    process.argv.includes("--fail-closed") ||
    isEnvFlagEnabled(process.env.SECUREFLOW_FAIL_CLOSED) ||
    configFailClosed;

  const aiSpinner =
    format === "text" && stagedForAi.length > 0 && !cliOutput.isQuiet
      ? new TerminalSpinner("Running AI security inspection").start()
      : null;
  let aiFindings: AiFinding[];
  try {
    aiFindings = await runAiScanIfAvailable(stagedForAi, { failClosed: failClosedMode });
    if (aiSpinner) {
      aiSpinner.succeed(
        `AI inspection completed (${aiFindings.length} finding${aiFindings.length === 1 ? "" : "s"})`,
      );
    }
  } catch (err) {
    if (err instanceof ApiUnreachableFailClosedError) {
      if (aiSpinner) {
        aiSpinner.fail("Hosted AI scan API unreachable (fail-closed)");
      }
      cliOutput.error(
        "❌ [SecureFlow] Hosted AI scan API is unreachable and fail-closed mode is enabled (--fail-closed / SECUREFLOW_FAIL_CLOSED=1). Blocking operation.",
      );
      return hasFailOnFlag ? 2 : 1;
    }
    throw err;
  }

  if (!noCache && !ignoreSuppressions && newlyAnalyzed.length > 0) {
    for (const item of newlyAnalyzed) {
      const fileAiFindings = aiFindings.filter((f) => f.fileLocation === item.filePath);
      setCacheEntry({
        filePath: item.filePath,
        content: item.content,
        result: item.result,
        aiFindings: fileAiFindings,
        cacheDir: customCacheDir,
        ignoreSuppressions,
        customRules: customRules.length > 0 ? customRules : undefined,
        customIgnores,
      });
    }
  }

  const rawAiFindings = [...cachedAiFindings, ...aiFindings];
  const allAiFindings = loadedBaseline
    ? rawAiFindings.filter(
        (f) =>
          !matchViolationAgainstBaseline(
            {
              line: f.lineStart ?? 1,
              text: f.codeSnippet ?? f.description,
              reason: f.type,
              ruleId: f.type,
            },
            f.fileLocation,
            loadedBaseline.violations,
          ),
      )
    : rawAiFindings;
  const filteredAiFindings = effectiveSeverityFilter
    ? allAiFindings.filter((f) => effectiveSeverityFilter.has(f.severity))
    : allAiFindings;
  if (format === "text") {
    for (const finding of filteredAiFindings) {
      reportAiFinding(finding);
    }
    if (!cliOutput.isQuiet && (fileResults.length > 0 || filteredAiFindings.length > 0)) {
      cliOutput.info(formatTuiScanSummary(filteredResults, filteredAiFindings));
    }
    if (filesToScan.length > 0) {
      cliOutput.info(`ℹ️  [SecureFlow] Analyzed ${analyzedCount} file(s) (${cachedCount} cached).`);
      cliOutput.verbose(`ℹ️  [SecureFlow] Skipped ${skippedCount} file(s) (ignored or excluded).`);
    }
  }
  if (
    format === "sarif" ||
    format === "json" ||
    format === "csv" ||
    format === "html" ||
    format === "markdown" ||
    format === "junit"
  ) {
    const outputString =
      format === "sarif"
        ? formatScanResults(filteredResults, "sarif", { aiFindings: filteredAiFindings })
        : format === "junit"
          ? formatScanResults(filteredResults, "junit", {
              failOnThreshold,
              aiFindings: filteredAiFindings,
              groupBy: junitGroupBy,
            })
          : formatScanResults(filteredResults, format);
    if (outputPath) {
      if (DRY_RUN) {
        cliOutput.info(`[DRY RUN] Would write to ${outputPath}:\n${outputString}`);
      } else {
        fs.writeFileSync(outputPath, outputString, "utf-8");
      }
      cliOutput.info(
        `📄 [SecureFlow] Scan report exported in ${format.toUpperCase()} format to ${outputPath}`,
      );
    } else {
      cliOutput.rawResult(outputString);
    }
  } else if (outputPath) {
    const textOutput = formatScanResults(filteredResults, "text");
    if (DRY_RUN) {
      cliOutput.info(`[DRY RUN] Would write to ${outputPath}:\n${textOutput}`);
    } else {
      fs.writeFileSync(outputPath, textOutput, "utf-8");
    }
    cliOutput.info(`📄 [SecureFlow] Scan report written to ${outputPath}`);
  }

  if (unreadable.length > 0) {
    const entryLabel = isSinceMode ? "changed" : "staged";
    cliOutput.warn(
      `⚠️  [SecureFlow] Could not read ${unreadable.length} ${entryLabel} entr${
        unreadable.length === 1 ? "y" : "ies"
      } (submodule, symlink or conflicted): ${unreadable.join(", ")}`,
    );
  }

  // configBlockOn already resolved above before AI scan execution
  const activeThreshold = failOnThreshold ?? configBlockOn ?? parseFailOnArg();
  const allLocalViolations = fileResults.flatMap((r) => r.violations);
  const normalizedViolations = allLocalViolations.map((v) =>
    v.severity !== undefined ? { severity: v.severity } : {},
  );
  const shouldFail = allLocalViolations.some((v) => v.custom)
    ? shouldFailScan(normalizedViolations, allAiFindings, activeThreshold)
    : shouldFailScan(violationCount, allAiFindings, activeThreshold);
  const blockingAi = blockingAiFindings(allAiFindings, activeThreshold);

  if (format === "text") {
    const counts = allLocalViolations.some((v) => v.custom)
      ? countFindingsBySeverity(normalizedViolations, allAiFindings)
      : countFindingsBySeverity(violationCount, allAiFindings);
    cliOutput.summary(formatSeverityCounts(counts));

    const totalSkippedLongLines = fileResults.reduce(
      (sum, r) => sum + (r.skippedLongLines ?? 0),
      0,
    );
    if (totalSkippedLongLines > 0) {
      const filesAffected = fileResults.filter((r) => (r.skippedLongLines ?? 0) > 0).length;
      cliOutput.summary(
        `⏭️  Skipped ${totalSkippedLongLines} long/minified line(s) across ${filesAffected} file(s) before regex rules.`,
      );
    }

    const totalSuppressed = fileResults.reduce(
      (sum, r) => sum + (r.suppressedViolations?.length ?? 0),
      0,
    );
    const totalRejected = fileResults.reduce(
      (sum, r) => sum + (r.rejectedSuppressions?.length ?? 0),
      0,
    );
    if (totalSuppressed > 0) {
      cliOutput.summary(`🔕 ${totalSuppressed} finding(s) suppressed via inline comment(s).`);
    }
    if (totalRejected > 0) {
      console.warn(`⚠️  ${totalRejected} inline suppression comment(s) rejected or expired.`);
    }

    const secretPaths = collectSecretFilePaths(filteredResults, filteredAiFindings);
    if (secretPaths.length > 0) {
      cliOutput.warn(formatCliHistoryRewriteGuidance(secretPaths));
    }
  }

  writeGithubStepSummary(filteredResults, filteredAiFindings, {
    failed: shouldFail,
    dryRun: DRY_RUN,
  });

  if (voiceEnabled && !cliOutput.isQuiet) {
    const summaryText = generateVoiceSummaryText(violationCount, allAiFindings, !shouldFail);
    await playVoiceDebrief(summaryText, {
      files: stagedForAi,
      verbose: cliOutput.isVerbose,
    });
  }

  let pendingUpdateNotice: string | undefined;
  if (format === "text" && !cliOutput.isQuiet && !DRY_RUN) {
    const updateCheck = await checkForCliUpdate({
      currentVersion: resolveCliVersion(),
    });
    pendingUpdateNotice = updateCheck.notice;
  }

  if (shouldFail) {
    if (format === "text") {
      const parts: string[] = [];
      const secretViolations = allLocalViolations.filter((v) => !v.custom);
      const customViolations = allLocalViolations.filter((v) => v.custom);

      if (secretViolations.length > 0) {
        parts.push(
          `${secretViolations.length} secret-logging violation${secretViolations.length === 1 ? "" : "s"}`,
        );
      }
      if (customViolations.length > 0) {
        parts.push(
          `${customViolations.length} custom-rule violation${customViolations.length === 1 ? "" : "s"}`,
        );
      }
      if (blockingAi.length > 0) {
        parts.push(`${blockingAi.length} AI-detected finding${blockingAi.length === 1 ? "" : "s"}`);
      }
      const subject = parts.length > 0 ? parts.join(" and ") : "findings";
      cliOutput.error(
        `\n❌ SecureFlow blocked this commit: ${subject} at or above ${describeFailThreshold(
          activeThreshold,
        )}. Remove the exposed secrets/env variables, then re-stage.`,
      );
      cliOutput.error("   To bypass this check, run: git commit --no-verify");
      if (pendingUpdateNotice) {
        cliOutput.info(pendingUpdateNotice);
      }
    }
    return 1;
  }

  if (format === "text") {
    const advisoryCount = violationCount + allAiFindings.length;
    if (advisoryCount > 0) {
      cliOutput.summary(
        `⚠️  SecureFlow advisory warning: ${advisoryCount} finding${
          advisoryCount === 1 ? "" : "s"
        } below ${describeFailThreshold(activeThreshold)}. Scan passing.`,
      );
    } else {
      const modeLabel = isDirMode
        ? `file(s) in ${targetDir ?? "directory"}`
        : isSinceMode
          ? `changed file(s) since ${sinceRef}`
          : "staged file(s)";
      cliOutput.summary(`✅ SecureFlow scan passed (${filesToScan.length} ${modeLabel}).`);
    }
    if (pendingUpdateNotice) {
      cliOutput.info(pendingUpdateNotice);
    }
  }
  return 0;
}

main()
  .then((code) => process.exit(code))
  .catch((error: unknown) => {
    cliOutput.error(
      `❌ [SecureFlow] Unexpected error: ${error instanceof Error ? error.message : String(error)}`,
    );
    const hasFailOn = process.argv.some((a) => a === "--fail-on" || a.startsWith("--fail-on="));
    process.exit(hasFailOn ? 2 : 1);
  });
