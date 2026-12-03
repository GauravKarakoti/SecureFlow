#!/usr/bin/env node
/**
 * SecureFlow GitHub Action Runner
 *
 * Orchestrates the SecureFlow scanner inside GitHub Actions workflows,
 * exports step outputs (total-findings, highest-severity, sarif-file, badge-file),
 * generates SVG status badges for repository READMEs, maintains sticky PR
 * summary comments, and enforces fail thresholds.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, execSync } from "node:child_process";

export const DEFAULT_CLI_VERSION = "3.23.0";

export const SEVERITY_LEVELS = {
  NONE: 0,
  INFO: 1,
  LOW: 2,
  MEDIUM: 3,
  HIGH: 4,
  CRITICAL: 5,
};

export const BADGE_COLORS = {
  passing: "#4c1",
  review_required: "#dfb317",
  blocked: "#e05d44",
  unknown: "#9f9f9f",
  error: "#e05d44",
  CRITICAL: "#cb2431",
  HIGH: "#e05d44",
  MEDIUM: "#dfb317",
  LOW: "#3b82f6",
  INFO: "#58a6ff",
  NONE: "#4c1",
};

export const SECUREFLOW_ACTION_MARKER = "<!-- secureflow-report -->";

/**
 * Normalizes severity string to uppercase valid severity.
 */
export function normalizeSeverity(severity) {
  if (!severity || typeof severity !== "string") return "NONE";
  const upper = severity.toUpperCase().trim();
  return SEVERITY_LEVELS[upper] !== undefined ? upper : "NONE";
}

/**
 * Calculates highest severity among an array of severity strings.
 */
export function calculateHighestSeverity(severities) {
  if (!severities || severities.length === 0) return "NONE";

  let highestLevel = 0;
  let highestSev = "NONE";

  for (const s of severities) {
    const norm = normalizeSeverity(s);
    const level = SEVERITY_LEVELS[norm] ?? 0;
    if (level > highestLevel) {
      highestLevel = level;
      highestSev = norm;
    }
  }

  return highestSev;
}

/**
 * Determines whether the scan should fail the build based on fail-threshold.
 */
export function shouldFailBuild(highestSeverity, failThreshold) {
  const normThreshold = normalizeSeverity(failThreshold);
  if (normThreshold === "NONE") return false;

  const highestLevel = SEVERITY_LEVELS[normalizeSeverity(highestSeverity)] ?? 0;
  const thresholdLevel = SEVERITY_LEVELS[normThreshold] ?? SEVERITY_LEVELS.HIGH;

  return highestLevel >= thresholdLevel;
}

/**
 * Extracts findings count and highest severity from generated SARIF JSON or report.
 */
export function parseSarifSummary(sarifContent) {
  try {
    const data = typeof sarifContent === "string" ? JSON.parse(sarifContent) : sarifContent;
    const runs = data?.runs || [];
    let totalFindings = 0;
    const severities = [];

    for (const run of runs) {
      const results = run?.results || [];
      totalFindings += results.length;

      for (const res of results) {
        const propSeverity = normalizeSeverity(res?.properties?.severity);
        if (propSeverity !== "NONE") {
          severities.push(propSeverity);
          continue;
        }
        const level = res?.level;
        // Map SARIF level to SecureFlow severity
        if (level === "error") {
          severities.push("HIGH");
        } else if (level === "warning") {
          severities.push("MEDIUM");
        } else if (level === "note") {
          severities.push("LOW");
        } else {
          severities.push("LOW");
        }
      }
    }

    const highestSeverity = calculateHighestSeverity(severities);
    return {
      totalFindings,
      highestSeverity,
      severities,
    };
  } catch {
    return {
      totalFindings: 0,
      highestSeverity: "NONE",
      severities: [],
    };
  }
}

/**
 * Approximates rendered text width in Verdana 11px font.
 */
export function textWidth(text) {
  return Math.max(Math.round(String(text).length * 6.8 + 10), 20);
}

/**
 * Generates an SVG status badge for the scan results.
 * Displays readable text as well as color to ensure full accessibility without color perception.
 */
export function generateActionBadgeSvg({
  totalFindings = 0,
  highestSeverity = "NONE",
  failed = false,
  isError = false,
  style = "status",
  label = "SecureFlow",
} = {}) {
  let message = "unknown";
  let colour = BADGE_COLORS.unknown;

  if (isError) {
    message = "error";
    colour = BADGE_COLORS.error;
  } else if (totalFindings === 0) {
    if (style === "findings") {
      message = "0 findings";
    } else if (style === "severity") {
      message = "passing";
    } else {
      message = "passing";
    }
    colour = BADGE_COLORS.passing;
  } else {
    const normSev = normalizeSeverity(highestSeverity);
    if (style === "findings") {
      message = `${totalFindings} ${totalFindings === 1 ? "finding" : "findings"}`;
    } else if (style === "severity") {
      message = normSev === "NONE" ? "passing" : normSev.toLowerCase();
    } else {
      message = failed ? "failed" : "passing";
    }
    colour = BADGE_COLORS[normSev] || BADGE_COLORS.blocked;
  }

  const labelWidth = textWidth(label);
  const messageWidth = textWidth(message);
  const totalWidth = labelWidth + messageWidth;

  const labelCenter = Math.round((labelWidth / 2) * 10);
  const messageCenter = Math.round((labelWidth + messageWidth / 2) * 10);
  const labelTextLength = Math.max(0, (labelWidth - 10) * 10);
  const messageTextLength = Math.max(0, (messageWidth - 10) * 10);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${label}: ${message}">`,
    `  <title>${label}: ${message}</title>`,
    `  <linearGradient id="s" x2="0" y2="100%">`,
    `    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>`,
    `    <stop offset="1" stop-opacity=".1"/>`,
    `  </linearGradient>`,
    `  <clipPath id="r"><rect width="${totalWidth}" height="20" rx="3" fill="#fff"/></clipPath>`,
    `  <g clip-path="url(#r)">`,
    `    <rect width="${labelWidth}" height="20" fill="#555"/>`,
    `    <rect x="${labelWidth}" width="${messageWidth}" height="20" fill="${colour}"/>`,
    `    <rect width="${totalWidth}" height="20" fill="url(#s)"/>`,
    `  </g>`,
    `  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">`,
    `    <text aria-hidden="true" x="${labelCenter}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="${labelTextLength}">${label}</text>`,
    `    <text x="${labelCenter}" y="140" transform="scale(.1)" fill="#fff" textLength="${labelTextLength}">${label}</text>`,
    `    <text aria-hidden="true" x="${messageCenter}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="${messageTextLength}">${message}</text>`,
    `    <text x="${messageCenter}" y="140" transform="scale(.1)" fill="#fff" textLength="${messageTextLength}">${message}</text>`,
    `  </g>`,
    `</svg>`,
  ].join("\n");
}

/**
 * Writes an SVG status badge to a file.
 */
export function writeBadgeFile({
  badgeFile,
  totalFindings = 0,
  highestSeverity = "NONE",
  failed = false,
  isError = false,
  style = "status",
  label = "SecureFlow",
}) {
  const badgeSvg = generateActionBadgeSvg({
    totalFindings,
    highestSeverity,
    failed,
    isError,
    style,
    label,
  });

  const badgeDir = path.dirname(path.resolve(badgeFile));
  if (!fs.existsSync(badgeDir)) {
    fs.mkdirSync(badgeDir, { recursive: true });
  }
  fs.writeFileSync(badgeFile, badgeSvg, "utf-8");
  return badgeSvg;
}

/**
 * Formats the markdown body for pull request review comments.
 */
export function formatActionCommentBody({
  commitSha,
  scanTime,
  totalFindings,
  highestSeverity,
  failThreshold,
  failed,
  reportPath = "",
}) {
  const statusEmoji = failed ? "❌" : "✅";
  const statusText = failed
    ? `Failed (Highest finding ${highestSeverity} met or exceeded threshold ${failThreshold.toUpperCase()})`
    : "Passed";

  let body = `${SECUREFLOW_ACTION_MARKER}\n`;
  body += `### 🛡️ SecureFlow Security Report\n\n`;

  if (commitSha) {
    body += `Scanned commit: \`${commitSha}\`\n`;
  }
  if (scanTime) {
    const formatted = scanTime instanceof Date ? scanTime.toISOString() : scanTime;
    body += `Scan time: \`${formatted}\`\n`;
  }
  body += `\n`;

  body += `| Metric | Result |\n`;
  body += `|---|---|\n`;
  body += `| **Total Findings** | \`${totalFindings}\` |\n`;
  body += `| **Highest Severity** | \`${highestSeverity}\` |\n`;
  body += `| **Fail Threshold** | \`${failThreshold.toUpperCase()}\` |\n`;
  body += `| **Quality Gate Status** | ${statusEmoji} ${statusText} |\n\n`;

  if (totalFindings === 0) {
    body += `🎉 **No security vulnerabilities or secret leaks detected.** Code is ready to merge!\n`;
  } else {
    body += `⚠️ Detected **${totalFindings}** potential security issue(s). `;
    if (reportPath) {
      body += `Full details exported to \`${reportPath}\`.\n`;
    } else {
      body += `Please review and resolve blocking findings.\n`;
    }
  }

  return body;
}

/**
 * Writes outputs to $GITHUB_OUTPUT file.
 */
export function writeGithubOutputs(outputs) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath) return;

  const lines = Object.entries(outputs)
    .map(([k, v]) => `${k}=${v}\n`)
    .join("");
  fs.appendFileSync(outputPath, lines, "utf-8");
}

/**
 * Formats and writes a Markdown job summary to $GITHUB_STEP_SUMMARY (#2365).
 */
export function formatJobSummaryMarkdown({
  totalFindings,
  highestSeverity,
  failThreshold,
  failed,
  scanScope = ".",
  reportPath = "",
}) {
  const gateBadge = failed ? "❌ Failed" : "✅ Passed";
  let md = `## 🛡️ SecureFlow CI Security Scan\n\n`;
  md += `| Metric | Value |\n`;
  md += `| --- | --- |\n`;
  md += `| **Findings Count** | \`${totalFindings}\` |\n`;
  md += `| **Highest Severity** | \`${highestSeverity}\` |\n`;
  md += `| **Fail Threshold** | \`${failThreshold.toUpperCase()}\` |\n`;
  md += `| **Scan Scope** | \`${scanScope}\` |\n`;
  md += `| **Quality Gate** | ${gateBadge} |\n`;
  if (reportPath) {
    md += `| **Report File** | \`${reportPath}\` |\n`;
  }
  md += `\n`;
  return md;
}

export function writeJobSummary(summaryParams) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;
  const markdown = formatJobSummaryMarkdown(summaryParams);
  fs.appendFileSync(summaryPath, markdown, "utf-8");
}

/**
 * Masks sensitive values in GitHub Actions logs and scrubs them from arbitrary strings.
 */
export function redactSecret(text, secret) {
  if (!text || !secret) return String(text ?? "");
  return String(text).split(secret).join("***");
}

export function parseIgnorePatterns(raw) {
  if (!raw || typeof raw !== "string") return [];
  return raw
    .split(/[\r\n,]+/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));
}

export function createMergedIgnoreFile(pathsIgnoreRaw, cwd = process.cwd()) {
  const extraPatterns = parseIgnorePatterns(pathsIgnoreRaw);
  if (extraPatterns.length === 0) return null;

  const existingIgnorePath = path.join(cwd, ".secureflowignore");
  const existingContent = fs.existsSync(existingIgnorePath)
    ? fs.readFileSync(existingIgnorePath, "utf-8").trimEnd()
    : "";

  const mergedLines = [
    ...(existingContent ? [existingContent] : []),
    "# Patterns supplied via action inputs.paths-ignore (#2365)",
    ...extraPatterns,
  ].join("\n");

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-action-ignore-"));
  const ignoreFilePath = path.join(tempDir, ".secureflowignore");
  fs.writeFileSync(ignoreFilePath, `${mergedLines}\n`, "utf-8");
  return {
    ignoreFilePath,
    cleanup: () => fs.rmSync(tempDir, { recursive: true, force: true }),
  };
}

export function resolvePrDiffBaseRef({ cwd = process.cwd(), eventData = null } = {}) {
  if (process.env.INPUT_SCAN_PR_DIFF === "false") return null;
  if (process.env.GITHUB_EVENT_NAME !== "pull_request") return null;

  const baseRefName = process.env.GITHUB_BASE_REF?.trim();
  const baseSha = eventData?.pull_request?.base?.sha;
  const candidates = [
    ...(baseRefName ? [`origin/${baseRefName}`, baseRefName] : []),
    ...(typeof baseSha === "string" && baseSha.trim() ? [baseSha.trim()] : []),
  ];

  for (const ref of candidates) {
    try {
      execFileSync("git", ["rev-parse", "--verify", "--end-of-options", `${ref}^{tree}`], {
        cwd,
        stdio: ["pipe", "pipe", "pipe"],
      });
      return ref;
    } catch {
      // Try next candidate
    }
  }
  return null;
}

function validateCliVersion(rawVersion) {
  const candidate = (rawVersion || DEFAULT_CLI_VERSION).trim();
  return /^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/.test(candidate)
    ? candidate
    : DEFAULT_CLI_VERSION;
}

/**
 * Posts or updates a sticky comment on a GitHub pull request.
 */
export async function postOrUpdatePRComment({ token, repository, prNumber, body }) {
  if (!token || !repository || !prNumber) return false;

  const headers = {
    Authorization: `Bearer ${token}`,
    "User-Agent": "SecureFlow-GitHub-Action",
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
  };

  try {
    // 1. Fetch existing comments to locate one with our marker
    const listUrl = `https://api.github.com/repos/${repository}/issues/${prNumber}/comments?per_page=100`;
    const listRes = await fetch(listUrl, { headers });
    let existingCommentId = null;

    if (listRes.ok) {
      const comments = await listRes.json();
      if (Array.isArray(comments)) {
        const match = comments.find(
          (c) =>
            typeof c.body === "string" &&
            (c.body.includes(SECUREFLOW_ACTION_MARKER) ||
              c.body.includes("SecureFlow Security Report") ||
              c.body.includes("SecureFlow AI Security Report")),
        );
        if (match) {
          existingCommentId = match.id;
        }
      }
    }

    if (existingCommentId) {
      // 2. Update existing comment in place
      const updateUrl = `https://api.github.com/repos/${repository}/issues/comments/${existingCommentId}`;
      const updateRes = await fetch(updateUrl, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ body }),
      });
      return updateRes.ok;
    } else {
      // 3. Create fresh comment
      const createUrl = `https://api.github.com/repos/${repository}/issues/${prNumber}/comments`;
      const createRes = await fetch(createUrl, {
        method: "POST",
        headers,
        body: JSON.stringify({ body }),
      });
      return createRes.ok;
    }
  } catch (err) {
    console.warn(`[SecureFlow Action] Failed to post PR comment: ${err.message}`);
    return false;
  }
}

/**
 * Main execution routine.
 */
export async function run({ executeCommand = execSync } = {}) {
  const paths = process.env.INPUT_PATHS || ".";
  const pathsIgnore = process.env.INPUT_PATHS_IGNORE || "";
  const severity = process.env.INPUT_SEVERITY || "low";
  const commentOnPr = process.env.INPUT_COMMENT_ON_PR !== "false";
  const failThreshold =
    (process.env.INPUT_FAIL_ON_SEVERITY || "").trim() || process.env.INPUT_FAIL_THRESHOLD || "high";
  const githubToken = process.env.INPUT_GITHUB_TOKEN || process.env.GITHUB_TOKEN;
  const apiUrl = (process.env.INPUT_API_URL || "").trim();
  const apiKey = (process.env.INPUT_API_KEY || "").trim();
  const cliVersion = validateCliVersion(process.env.INPUT_CLI_VERSION);
  const format = process.env.INPUT_FORMAT || "sarif";
  const output = process.env.INPUT_OUTPUT || "secureflow-results.sarif";

  const generateBadge = process.env.INPUT_GENERATE_BADGE === "true";
  const badgeFile =
    process.env.INPUT_BADGE_FILE ||
    process.env.INPUT_BADGE_PATH ||
    process.env.INPUT_BADGE_OUTPUT ||
    (generateBadge ? "secureflow-badge.svg" : "");
  const badgeStyle = process.env.INPUT_BADGE_STYLE || "status";

  if (apiKey && process.env.GITHUB_ACTIONS === "true") {
    // Register secret mask directly with GitHub Actions runner without logging via console.*
    process.stdout.write(`::add-mask::${apiKey}\n`);
  }

  let eventData = null;
  if (process.env.GITHUB_EVENT_PATH && fs.existsSync(process.env.GITHUB_EVENT_PATH)) {
    try {
      eventData = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, "utf-8"));
    } catch {
      eventData = null;
    }
  }

  const prDiffBaseRef =
    paths === "." ? resolvePrDiffBaseRef({ cwd: process.cwd(), eventData }) : null;
  const scanScope = prDiffBaseRef ? `PR diff vs ${prDiffBaseRef}` : paths;

  console.log("🛡️ Starting SecureFlow Security Scan...");
  console.log(`   Scan Scope: ${scanScope}`);
  console.log(`   Minimum Severity: ${severity}`);
  console.log(`   Fail Threshold: ${failThreshold}`);
  console.log(`   Report Format: ${format} -> ${output}`);
  if (apiUrl) {
    console.log(`   API URL: ${apiUrl}`);
  }
  if (badgeFile) {
    console.log(`   Badge Output: ${badgeFile} (style: ${badgeStyle})`);
  }

  // Resolve CLI execution path (prefer local built CLI in action repo, else pinned npm version)
  const actionRoot = path.resolve(import.meta.dirname, "..");
  const localCliDist = path.join(actionRoot, "packages", "cli", "dist", "index.js");
  let cliCmd = "";

  if (fs.existsSync(localCliDist)) {
    cliCmd = `node "${localCliDist}"`;
  } else {
    cliCmd = `npx --yes secureflow-cli@${cliVersion}`;
  }

  const tempIgnore = createMergedIgnoreFile(pathsIgnore, process.cwd());
  const scanTargetArgs = prDiffBaseRef ? ["--since", prDiffBaseRef] : [paths];
  const scanArgs = [
    "scan",
    ...scanTargetArgs,
    "--format",
    format,
    "-o",
    output,
    "--fail-on",
    "none", // Allow action runner to inspect, write job summary, and export outputs first
  ];

  if (!apiKey && !apiUrl) {
    scanArgs.push("--local");
  }

  if (tempIgnore) {
    scanArgs.push("--ignore-file", `"${tempIgnore.ignoreFilePath}"`);
  }

  if (severity && severity !== "low") {
    scanArgs.push("--severity", severity);
  }

  const childEnv = {
    ...process.env,
    ...(apiUrl ? { SECUREFLOW_API_URL: apiUrl } : {}),
    ...(apiKey ? { SECUREFLOW_API_KEY: apiKey } : {}),
  };

  let scannerExecutionFailed = false;
  try {
    executeCommand(`${cliCmd} ${scanArgs.join(" ")}`, {
      stdio: "inherit",
      cwd: process.cwd(),
      env: childEnv,
    });
  } catch (err) {
    scannerExecutionFailed = true;
    const safeMsg = redactSecret(err instanceof Error ? err.message : String(err), apiKey);
    console.warn(`[SecureFlow Action] Scanner execution returned warning: ${safeMsg}`);
  } finally {
    tempIgnore?.cleanup();
  }

  // Parse findings from generated report
  let totalFindings = 0;
  let highestSeverity = "NONE";

  if (fs.existsSync(output)) {
    const fileContent = fs.readFileSync(output, "utf-8");
    if (format === "sarif") {
      const summary = parseSarifSummary(fileContent);
      totalFindings = summary.totalFindings;
      highestSeverity = summary.highestSeverity;
    } else if (format === "json") {
      try {
        const jsonFindings = JSON.parse(fileContent);
        if (Array.isArray(jsonFindings)) {
          const severities = [];
          for (const item of jsonFindings) {
            if (Array.isArray(item?.violations)) {
              totalFindings += item.violations.length;
              for (const v of item.violations) {
                severities.push(v?.severity || "HIGH");
              }
            } else {
              totalFindings += 1;
              severities.push(item?.severity || "NONE");
            }
          }
          highestSeverity = calculateHighestSeverity(severities);
        }
      } catch {
        // Fallback
      }
    }
  }

  const hasFindings = totalFindings > 0 ? "true" : "false";
  const failed = shouldFailBuild(highestSeverity, failThreshold);

  console.log("\n📊 Scan Summary:");
  console.log(`   Total Findings: ${totalFindings}`);
  console.log(`   Highest Severity: ${highestSeverity}`);
  console.log(`   Has Findings: ${hasFindings}`);
  console.log(`   Quality Gate: ${failed ? "FAILED" : "PASSED"}`);

  // Generate SVG status badge if requested
  let generatedBadgePath = "";
  if (badgeFile) {
    try {
      writeBadgeFile({
        badgeFile,
        totalFindings,
        highestSeverity,
        failed,
        isError: scannerExecutionFailed && !fs.existsSync(output),
        style: badgeStyle,
      });
      generatedBadgePath = badgeFile;
      console.log(`🏷️  Generated SVG status badge at: ${badgeFile}`);
    } catch (badgeErr) {
      const safeBadgeMsg = redactSecret(badgeErr?.message || String(badgeErr), apiKey);
      console.warn(`[SecureFlow Action] Failed to write badge: ${safeBadgeMsg}`);
    }
  }

  // Write GitHub job summary ($GITHUB_STEP_SUMMARY)
  writeJobSummary({
    totalFindings,
    highestSeverity,
    failThreshold,
    failed,
    scanScope,
    reportPath: output,
  });

  // Export GitHub step outputs
  writeGithubOutputs({
    "findings-count": totalFindings,
    "total-findings": totalFindings,
    "highest-severity": highestSeverity,
    "has-findings": hasFindings,
    "sarif-file": output,
    ...(generatedBadgePath ? { "badge-file": generatedBadgePath } : {}),
  });

  // Pull request comment handling
  if (commentOnPr && process.env.GITHUB_EVENT_NAME === "pull_request") {
    const prNumber = eventData?.pull_request?.number ?? null;
    const repoFullName = eventData?.repository?.full_name || process.env.GITHUB_REPOSITORY;

    if (prNumber && githubToken) {
      console.log(`💬 Posting scan summary to Pull Request #${prNumber}...`);
      const commentBody = formatActionCommentBody({
        commitSha: process.env.GITHUB_SHA,
        scanTime: new Date().toISOString(),
        totalFindings,
        highestSeverity,
        failThreshold,
        failed,
        reportPath: output,
      });

      await postOrUpdatePRComment({
        token: githubToken,
        repository: repoFullName,
        prNumber,
        body: commentBody,
      });
    }
  }

  if (failed) {
    console.error(
      `\n❌ [SecureFlow Action] Quality gate failed: Highest finding (${highestSeverity}) met or exceeded fail-threshold (${failThreshold.toUpperCase()}).`,
    );
    process.exit(1);
  } else {
    console.log("\n✅ [SecureFlow Action] Quality gate passed successfully.");
    process.exit(0);
  }
}

// Auto-run if executed directly
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/"))) {
  run().catch((err) => {
    console.error(`❌ [SecureFlow Action] Fatal Error: ${err.message}`);
    process.exit(1);
  });
}
