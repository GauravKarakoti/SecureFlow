/**
 * Baseline Scanner Engine & Scheduled Job Dispatcher (#2011)
 *
 * Scans the default branch of repositories in chunks, respecting time budgets,
 * default ignores, and fair scheduling across installations. Discovered issues
 * are stored tagged as BASELINE, allowing teams to review pre-existing debt
 * in a dedicated dashboard view without blocking pull requests.
 */

import prisma from "@/lib/prisma";
import { scanner, type ScanFinding, type FileChange } from "@/lib/armor/scanner";
import { computeFingerprint } from "@/lib/armor/fingerprint";
import {
  compileIgnorePatterns,
  ignoreReasonFor,
  parseSecureFlowIgnore,
  resolveDefaultSkippedFiles,
} from "@/lib/armor/ignore-rules";
import { SECUREFLOW_IGNORE_FILE } from "@/lib/scanner/ignore-config";
import { runDeterministicPrecheck } from "@/lib/armor/precheck";
import { runWorkflowSecurityRules } from "@/lib/rules/workflow-rules";
import { runDependencySecurityRules } from "@/lib/rules/dependency-rules";
import { fairQueueScheduler, type FairJob } from "@/lib/queue/fair-scheduler";
import { scanResultCreateData, type EnrichedScanFinding } from "@/lib/scanner/scan-persistence";
import { SCANNER_PROMPT_VERSION } from "@/lib/scanner/detection-limits";
import { recalculateRepositoryGradeAfterScan } from "@/lib/repositories/health-service";
import { decodeTextBuffer, decodeTextInput, stripUtf8Bom } from "@/lib/armor/text-encoding";
import {
  evaluateBaselineDiff,
  type BaselineDiffResult,
  type BaselineFindingLike,
  type BaselineGatePolicy,
} from "@/lib/baseline/baseline-diff";

export const DEFAULT_BASELINE_FILE_LIMIT = 50;
export const MIN_BASELINE_FILE_LIMIT = 1;
export const MAX_BASELINE_FILE_LIMIT = 200;
export const DEFAULT_BASELINE_MAX_FILE_BYTES = 100 * 1024; // 100 KB per file
export const MAX_BASELINE_FILE_BYTES = 512 * 1024; // 512 KB hard ceiling per file
export const DEFAULT_BASELINE_MAX_TOTAL_BYTES = 1024 * 1024; // 1 MB total scan budget
export const MAX_BASELINE_TOTAL_BYTES = 5 * 1024 * 1024; // 5 MB hard ceiling total budget
export const BASELINE_PR_NUMBER = 0;
export const BASELINE_TAG = "BASELINE";

const BINARY_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".bmp",
  ".tiff",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".bz2",
  ".xz",
  ".7z",
  ".rar",
  ".jar",
  ".war",
  ".ear",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".bin",
  ".wasm",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".eot",
  ".mp3",
  ".mp4",
  ".mov",
  ".avi",
  ".mkv",
  ".wav",
  ".flac",
  ".ogg",
  ".sqlite",
  ".db",
  ".pyc",
  ".pyo",
  ".class",
  ".o",
  ".a",
  ".lib",
  ".node",
]);

export function clampBaselineFileBytes(
  limit: number | null | undefined,
  fallback = DEFAULT_BASELINE_MAX_FILE_BYTES,
): number {
  if (typeof limit !== "number" || !Number.isFinite(limit) || limit <= 0) {
    return fallback;
  }
  return Math.min(MAX_BASELINE_FILE_BYTES, Math.max(1024, Math.floor(limit)));
}

export function clampBaselineTotalBytes(
  limit: number | null | undefined,
  fallback = DEFAULT_BASELINE_MAX_TOTAL_BYTES,
): number {
  if (typeof limit !== "number" || !Number.isFinite(limit) || limit <= 0) {
    return fallback;
  }
  return Math.min(MAX_BASELINE_TOTAL_BYTES, Math.max(1024, Math.floor(limit)));
}

export function hasBinaryExtension(filename: string): boolean {
  const lower = filename.trim().toLowerCase();
  const lastDot = lower.lastIndexOf(".");
  if (lastDot < 0) return false;
  return BINARY_EXTENSIONS.has(lower.slice(lastDot));
}

/**
 * Returns true only for printable text content (skips known binary extensions,
 * NUL bytes, and payloads dominated by non-text control characters).
 */
export function isTextFileContent(filename: string, content: string): boolean {
  if (hasBinaryExtension(filename)) return false;
  const clean = stripUtf8Bom(content);
  if (clean.includes("\u0000")) return false;
  const sampleLen = Math.min(clean.length, 2048);
  if (sampleLen === 0) return true;

  let controlChars = 0;
  for (let i = 0; i < sampleLen; i++) {
    const code = clean.charCodeAt(i);
    const allowedControl =
      code === 9 || code === 10 || code === 11 || code === 12 || code === 13 || code === 8;
    if (code < 32 && !allowedControl) {
      controlChars += 1;
    }
  }
  return controlChars / sampleLen <= 0.1;
}

export type BaselineFrequency = "daily" | "weekly" | "monthly";

export const BASELINE_INTERVALS_MS: Record<BaselineFrequency, number> = {
  daily: 24 * 60 * 60 * 1000,
  weekly: 7 * 24 * 60 * 60 * 1000,
  monthly: 30 * 24 * 60 * 60 * 1000,
};

/**
 * Bounds the baseline file scan count to safe limits.
 */
export function clampBaselineFileLimit(
  limit: number | string | null | undefined,
  fallback = DEFAULT_BASELINE_FILE_LIMIT,
): number {
  if (limit === null || limit === undefined) return fallback;
  const parsed = typeof limit === "number" ? limit : parseInt(String(limit), 10);
  if (isNaN(parsed) || !isFinite(parsed)) return fallback;
  return Math.min(MAX_BASELINE_FILE_LIMIT, Math.max(MIN_BASELINE_FILE_LIMIT, Math.floor(parsed)));
}

/**
 * Checks if a scheduled baseline scan is due for a repository.
 */
export function isBaselineScanDue(
  repo: {
    baselineScanEnabled: boolean;
    baselineFrequency?: string | null;
    lastBaselineScanAt?: Date | string | null;
    lastBaselineScanStatus?: string | null;
  },
  now: Date = new Date(),
): boolean {
  if (!repo.baselineScanEnabled) {
    return false;
  }

  // An incomplete run must be retried even if an earlier successful scan is recent.
  if (repo.lastBaselineScanStatus === "PARTIAL") {
    return true;
  }

  if (!repo.lastBaselineScanAt) {
    return true; // Never scanned before
  }

  const lastScanTime =
    repo.lastBaselineScanAt instanceof Date
      ? repo.lastBaselineScanAt.getTime()
      : new Date(repo.lastBaselineScanAt).getTime();

  if (isNaN(lastScanTime)) {
    return true;
  }

  const freq = (repo.baselineFrequency?.toLowerCase() ?? "weekly") as BaselineFrequency;
  const intervalMs = BASELINE_INTERVALS_MS[freq] ?? BASELINE_INTERVALS_MS.weekly;

  return now.getTime() - lastScanTime >= intervalMs;
}

/**
 * Validates whether a baseline scan is permitted to run.
 */
export function canRunBaselineScan(
  repo: {
    baselineScanEnabled: boolean;
    baselineFrequency?: string | null;
    lastBaselineScanAt?: Date | string | null;
    lastBaselineScanStatus?: string | null;
  },
  options: { force?: boolean; now?: Date } = {},
): { allowed: boolean; reason?: string } {
  if (!repo.baselineScanEnabled && !options.force) {
    return {
      allowed: false,
      reason: "Baseline scans are disabled for this repository.",
    };
  }

  if (options.force) {
    return { allowed: true };
  }

  if (!isBaselineScanDue(repo, options.now)) {
    return {
      allowed: false,
      reason: `Baseline scan is not due yet for repository frequency (${repo.baselineFrequency ?? "weekly"}).`,
    };
  }

  return { allowed: true };
}

export interface BaselineFileItem {
  filename: string;
  content: string;
}

export interface BaselineScanExecutionOptions {
  repositoryId: string;
  repositoryFullName: string;
  installationId?: number | string;
  defaultBranch?: string;
  fileLimit?: number;
  maxFileBytes?: number;
  maxTotalBytes?: number;
  files?: BaselineFileItem[];
  client?: any; // Octokit client
  db?: any; // Prisma client
  force?: boolean;
  timeBudgetMs?: number;
  customIgnores?: string[];
  customPlaceholders?: string[];
  activePolicies?: Array<{ description: string; [key: string]: unknown }>;
}

export interface BaselineScanResult {
  scanResultId: string;
  status: "COMPLETED" | "PARTIAL";
  scannedFiles: number;
  totalBytesScanned?: number;
  skippedBinaryFiles?: number;
  skippedOversizedFiles?: number;
  skippedBudgetFiles?: number;
  findingsFound: number;
  policyDecision: string;
  riskScore: number;
  findings: EnrichedScanFinding[];
}

export interface FilteredBaselineFilesResult {
  files: BaselineFileItem[];
  totalBytesScanned: number;
  skippedBinaryFiles: number;
  skippedIgnoredFiles: number;
  skippedOversizedFiles: number;
  skippedBudgetFiles: number;
  truncated: boolean;
}

/**
 * Filter candidate baseline files by text-only check, ignore rules, per-file byte limit,
 * file count limit, and cumulative byte budget.
 */
export function filterBaselineFilesWithinBudget(
  candidates: BaselineFileItem[],
  options: {
    fileLimit?: number;
    maxFileBytes?: number;
    maxTotalBytes?: number;
    customIgnores?: string[];
  } = {},
): FilteredBaselineFilesResult {
  const fileLimit = clampBaselineFileLimit(options.fileLimit);
  const maxFileBytes = clampBaselineFileBytes(options.maxFileBytes);
  const maxTotalBytes = clampBaselineTotalBytes(options.maxTotalBytes);
  const compiledIgnores = compileIgnorePatterns(options.customIgnores ?? []);

  const accepted: BaselineFileItem[] = [];
  let totalBytesScanned = 0;
  let skippedBinaryFiles = 0;
  let skippedIgnoredFiles = 0;
  let skippedOversizedFiles = 0;
  let skippedBudgetFiles = 0;
  let truncated = false;

  for (const item of candidates) {
    if (!isTextFileContent(item.filename, item.content)) {
      skippedBinaryFiles += 1;
      continue;
    }
    if (ignoreReasonFor(item.filename, compiledIgnores)) {
      skippedIgnoredFiles += 1;
      continue;
    }
    const byteLength = Buffer.byteLength(item.content, "utf8");
    if (byteLength > maxFileBytes) {
      skippedOversizedFiles += 1;
      continue;
    }
    if (accepted.length >= fileLimit || totalBytesScanned + byteLength > maxTotalBytes) {
      skippedBudgetFiles += 1;
      truncated = true;
      continue;
    }
    accepted.push(item);
    totalBytesScanned += byteLength;
  }

  return {
    files: accepted,
    totalBytesScanned,
    skippedBinaryFiles,
    skippedIgnoredFiles,
    skippedOversizedFiles,
    skippedBudgetFiles,
    truncated,
  };
}

/**
 * Fetches default branch files via Octokit git tree API, bounded by file limit,
 * per-file/total size budget, text-only filter, and ignore rules.
 */
export async function fetchDefaultBranchFiles(
  client: any,
  options: {
    owner: string;
    repo: string;
    defaultBranch: string;
    fileLimit: number;
    maxFileBytes?: number;
    maxTotalBytes?: number;
    customIgnores?: string[];
  },
): Promise<BaselineFileItem[]> {
  const { owner, repo, defaultBranch, fileLimit, customIgnores = [] } = options;
  const successfulFileLimit = clampBaselineFileLimit(fileLimit);
  const maxFileBytes = clampBaselineFileBytes(options.maxFileBytes);
  const maxTotalBytes = clampBaselineTotalBytes(options.maxTotalBytes);

  if (!client) {
    return [];
  }

  try {
    // 1. Fetch git tree recursively
    const treeRes = await client.rest.git.getTree({
      owner,
      repo,
      tree_sha: defaultBranch,
      recursive: "true",
    });

    const tree = treeRes?.data?.tree || [];

    // Load repo-level .secureflowignore only if present in tree so minimal mocks keep exact call counts
    let mergedIgnores = [...customIgnores];
    const hasIgnoreFile = tree.some(
      (node: any) => node.type === "blob" && node.path === SECUREFLOW_IGNORE_FILE,
    );
    if (hasIgnoreFile) {
      try {
        const ignoreRes = await client.rest.repos.getContent({
          owner,
          repo,
          path: SECUREFLOW_IGNORE_FILE,
          ref: defaultBranch,
        });
        const rawIgnore = ignoreRes?.data;
        if (rawIgnore && typeof rawIgnore.content === "string") {
          const decodedIgnore =
            rawIgnore.encoding === "base64"
              ? decodeTextBuffer(Buffer.from(rawIgnore.content, "base64"))
              : decodeTextInput(rawIgnore.content);
          if (!decodedIgnore.isBinary && decodedIgnore.text !== null) {
            const parsedIgnore = parseSecureFlowIgnore(decodedIgnore.text);
            mergedIgnores = Array.from(new Set([...mergedIgnores, ...parsedIgnore.ignoredPaths]));
          }
        }
      } catch {
        // Ignore config lookup failure falls open (scan more, not fewer)
      }
    }

    const compiledIgnores = compileIgnorePatterns(mergedIgnores);

    // 2. Filter candidate blobs (path exclusions, non-binary extensions, and tree size pre-check)
    const candidateFiles = tree.filter((node: any) => {
      if (node.type !== "blob" || typeof node.path !== "string") return false;
      if (node.path === SECUREFLOW_IGNORE_FILE) return false;
      if (hasBinaryExtension(node.path)) return false;
      if (typeof node.size === "number" && node.size > maxFileBytes) return false;
      if (ignoreReasonFor(node.path, compiledIgnores)) return false;
      return true;
    });

    // 3. Retrieve content for each file within total byte & file count budget
    const results: BaselineFileItem[] = [];
    let totalBytes = 0;
    for (const item of candidateFiles) {
      // A failed or non-file response must not use one of the successful-file slots.
      if (results.length >= successfulFileLimit || totalBytes >= maxTotalBytes) break;
      try {
        const contentRes = await client.rest.repos.getContent({
          owner,
          repo,
          path: item.path,
          ref: defaultBranch,
        });

        const data = contentRes?.data;
        if (data && typeof data.content === "string") {
          const decoded =
            data.encoding === "base64"
              ? decodeTextBuffer(Buffer.from(data.content, "base64"))
              : decodeTextInput(data.content);
          if (decoded.isBinary || decoded.text === null) continue;
          const text = decoded.text;
          if (!isTextFileContent(item.path, text)) continue;
          const fileBytes = Buffer.byteLength(text, "utf8");
          if (fileBytes > maxFileBytes) continue;
          if (totalBytes + fileBytes > maxTotalBytes) break;
          totalBytes += fileBytes;
          results.push({ filename: item.path, content: text });
        }
      } catch {
        // Continue fetching remaining files on individual blob fetch error
      }
    }

    return results;
  } catch (err) {
    console.warn(`[BaselineScanner] Failed to fetch git tree for ${owner}/${repo}:`, err);
    return [];
  }
}

/**
 * Executes a baseline scan on the repository's default branch.
 * Chunks files, enriches findings, tags them as BASELINE, and saves them
 * under a synthetic baseline PR record (prNumber: 0) without triggering PR comments.
 */
export async function executeBaselineScan(
  options: BaselineScanExecutionOptions,
): Promise<BaselineScanResult> {
  const db = options.db ?? prisma;
  const { repositoryId, repositoryFullName, defaultBranch = "main" } = options;

  // 1. Check repository configuration and eligibility
  const repo = await db.repository.findUnique({
    where: { id: repositoryId },
  });

  if (!repo) {
    throw new Error(`Repository not found: ${repositoryId}`);
  }

  const eligibility = canRunBaselineScan(repo, { force: options.force });
  if (!eligibility.allowed) {
    throw new Error(eligibility.reason || "Baseline scan is not allowed at this time.");
  }

  const fileLimit = clampBaselineFileLimit(options.fileLimit ?? repo.baselineFileLimit);
  const maxFileBytes = clampBaselineFileBytes(options.maxFileBytes);
  const maxTotalBytes = clampBaselineTotalBytes(options.maxTotalBytes);

  // 2. Resolve files to scan within exclusions, text-only filter, and size budget
  let rawFiles: BaselineFileItem[] = options.files ?? [];
  if (rawFiles.length === 0 && options.client) {
    const [owner, repoName] = repositoryFullName.split("/");
    rawFiles = await fetchDefaultBranchFiles(options.client, {
      owner,
      repo: repoName,
      defaultBranch,
      fileLimit,
      maxFileBytes,
      maxTotalBytes,
      customIgnores: options.customIgnores,
    });
  }

  const budgeted = filterBaselineFilesWithinBudget(rawFiles, {
    fileLimit,
    maxFileBytes,
    maxTotalBytes,
    customIgnores: options.customIgnores,
  });
  const filesToScan = budgeted.files;

  // Convert files into FileChange structures formatted as whole-file additions
  const fileChanges: FileChange[] = filesToScan.map((f) => {
    const cleanContent = stripUtf8Bom(f.content);
    const contentLines = cleanContent.split("\n");
    return {
      filename: f.filename,
      patch: `@@ -0,0 +1,${contentLines.length} @@\n${contentLines
        .map((line) => `+${line}`)
        .join("\n")}`,
    };
  });

  // 3. Scan files using deterministic rules and LLM/signature scanner
  const allFindings: EnrichedScanFinding[] = [];
  let scannerFailed = false;

  // Deterministic checks (secrets, workflow rules, dependency rules)
  const precheckFindings = runDeterministicPrecheck(fileChanges, {
    customIgnores: options.customIgnores ?? [],
    customPlaceholders: options.customPlaceholders ?? [],
  });
  allFindings.push(...(precheckFindings as EnrichedScanFinding[]));

  const workflowFindings = runWorkflowSecurityRules(fileChanges);
  allFindings.push(...(workflowFindings as EnrichedScanFinding[]));

  const dependencyFindings = runDependencySecurityRules(fileChanges);
  allFindings.push(...(dependencyFindings as EnrichedScanFinding[]));

  // Scanner chunked processing
  if (fileChanges.length > 0) {
    try {
      const scannerFindings = await scanner.scanPullRequest(
        fileChanges,
        (options.activePolicies ?? []) as any[],
        options.customIgnores ?? [],
        options.customPlaceholders ?? [],
        repositoryId,
        undefined,
        { timeoutBudgetMs: options.timeBudgetMs ?? 60_000 },
      );
      allFindings.push(...(scannerFindings as EnrichedScanFinding[]));
    } catch (scanErr) {
      scannerFailed = true;
      console.warn("[BaselineScanner] Partial scanner timeout/error:", scanErr);
    }
  }

  // 4. Enrich and tag all findings as source: BASELINE
  const taggedFindings: EnrichedScanFinding[] = allFindings.map((finding) => {
    const fp =
      finding.fingerprint ||
      computeFingerprint(repo.id, finding.fileLocation, finding.type, finding.codeSnippet);
    return {
      ...finding,
      fingerprint: fp,
      tag: BASELINE_TAG,
      source: "BASELINE",
      isBaseline: true,
      complianceTags: [BASELINE_TAG, ...(finding.matchedSignatures ?? [])],
    };
  });

  // 5. Ensure baseline PR container exists (prNumber: 0)
  const syntheticGithubId = BigInt(repo.githubId) * BigInt(1_000_000);
  const baselinePr = await db.pullRequest.upsert({
    where: {
      repositoryId_prNumber: {
        repositoryId: repo.id,
        prNumber: BASELINE_PR_NUMBER,
      },
    },
    update: {
      title: `Baseline Scan (${defaultBranch})`,
      authorLogin: "secureflow[bot]",
      state: "OPEN",
    },
    create: {
      githubId: syntheticGithubId,
      prNumber: BASELINE_PR_NUMBER,
      title: `Baseline Scan (${defaultBranch})`,
      state: "OPEN",
      status: "REVIEW_REQUIRED",
      authorLogin: "secureflow[bot]",
      repositoryId: repo.id,
    },
  });

  // 6. Save ScanResult with scanType: "BASELINE"
  const scanResultData = scanResultCreateData({
    pullRequestId: baselinePr.id,
    headSha: defaultBranch,
    decision: scannerFailed || taggedFindings.length > 0 ? "REVIEW" : "PASS",
    scoredFindings: taggedFindings,
    findingsToPersist: taggedFindings,
    scanType: BASELINE_TAG,
    promptVersion: SCANNER_PROMPT_VERSION,
  });

  const scanResult = await db.scanResult.create({
    data: scanResultData,
    include: {
      findings: true,
    },
  });

  // 7. Only a complete scan advances the frequency clock. Partial runs stay due.
  await db.repository.update({
    where: { id: repositoryId },
    data: scannerFailed
      ? { lastBaselineScanStatus: "PARTIAL" }
      : { lastBaselineScanAt: new Date(), lastBaselineScanStatus: "COMPLETED" },
  });

  await recalculateRepositoryGradeAfterScan(repositoryId);

  return {
    scanResultId: scanResult.id,
    status: scannerFailed ? "PARTIAL" : "COMPLETED",
    scannedFiles: fileChanges.length,
    totalBytesScanned: budgeted.totalBytesScanned,
    skippedBinaryFiles: budgeted.skippedBinaryFiles,
    skippedOversizedFiles: budgeted.skippedOversizedFiles,
    skippedBudgetFiles: budgeted.skippedBudgetFiles,
    findingsFound: taggedFindings.length,
    policyDecision: scanResult.policyDecision,
    riskScore: scanResult.riskScore,
    findings: taggedFindings,
  };
}

/**
 * Enqueues a baseline scan in the fair scheduler to respect installation concurrency.
 */
export function scheduleBaselineScanJob(jobData: BaselineScanExecutionOptions): boolean {
  const jobId = `baseline:${jobData.repositoryId}:${Date.now()}`;
  const instId = jobData.installationId || "default";

  const fairJob: FairJob<BaselineScanExecutionOptions> = {
    id: jobId,
    installationId: instId,
    repositoryFullName: jobData.repositoryFullName,
    prNumber: BASELINE_PR_NUMBER,
    data: jobData,
  };

  return fairQueueScheduler.enqueue(fairJob);
}

/**
 * Evaluates current PR findings against stored baseline findings using regression gate rules.
 */
export function evaluatePullRequestAgainstBaseline<
  T extends BaselineFindingLike = BaselineFindingLike,
>(baselineFindings: T[], currentFindings: T[], policy?: BaselineGatePolicy): BaselineDiffResult<T> {
  return evaluateBaselineDiff(baselineFindings, currentFindings, policy);
}
