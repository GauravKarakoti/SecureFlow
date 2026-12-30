import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const DEFAULT_CONFIG_PATH = path.resolve(
  __dirname,
  "..",
  ".github",
  "security-checklist.json",
);

export const COMMENT_MARKER = "<!-- secureflow-security-checklist -->";

function normalizeRepoPath(filePath) {
  return String(filePath ?? "")
    .replace(/\\/g, "/")
    .replace(/^\.\/+/, "")
    .replace(/^\/+/, "")
    .trim();
}

/**
 * Match a normalized repository-relative file path against a glob pattern
 * (`**` matches zero or more path segments, `*` matches non-slash characters, `?` matches one char).
 */
export function matchGlob(filePath, pattern) {
  const normalizedPath = normalizeRepoPath(filePath);
  const normalizedPattern = normalizeRepoPath(pattern);
  if (!normalizedPath || !normalizedPattern) return false;

  const pathSegs = normalizedPath.split("/");
  const patSegs = normalizedPattern.split("/");

  const matchSegment = (seg, pat) => {
    if (pat === "*") return true;
    let regexStr = "^";
    for (let i = 0; i < pat.length; i++) {
      const ch = pat[i];
      if (ch === "*") {
        regexStr += "[^/]*";
      } else if (ch === "?") {
        regexStr += "[^/]";
      } else {
        regexStr += ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      }
    }
    regexStr += "$";
    return new RegExp(regexStr).test(seg);
  };

  const memo = new Map();
  const dp = (pi, si) => {
    const key = `${pi}:${si}`;
    if (memo.has(key)) return memo.get(key);

    let result = false;
    if (pi === patSegs.length && si === pathSegs.length) {
      result = true;
    } else if (pi < patSegs.length && patSegs[pi] === "**") {
      // `**` matches 0 segments or consumes 1 segment and keeps matching
      result = dp(pi + 1, si) || (si < pathSegs.length && dp(pi, si + 1));
    } else if (pi < patSegs.length && si < pathSegs.length) {
      result = matchSegment(pathSegs[si], patSegs[pi]) && dp(pi + 1, si + 1);
    }

    memo.set(key, result);
    return result;
  };

  return dp(0, 0);
}

/**
 * Load and validate `.github/security-checklist.json`.
 */
export function loadSecurityChecklistConfig(configPath = DEFAULT_CONFIG_PATH) {
  const raw = fs.readFileSync(configPath, "utf8");
  const parsed = JSON.parse(raw);

  if (typeof parsed.sectionHeading !== "string" || !parsed.sectionHeading.trim()) {
    throw new Error(`Invalid security checklist config at ${configPath}: missing sectionHeading.`);
  }
  if (!Array.isArray(parsed.rules) || parsed.rules.length === 0) {
    throw new Error(`Invalid security checklist config at ${configPath}: missing rules array.`);
  }

  for (const rule of parsed.rules) {
    if (typeof rule.id !== "string" || !rule.id.trim()) {
      throw new Error(`Invalid security checklist rule in ${configPath}: missing rule id.`);
    }
    if (!Array.isArray(rule.paths) || rule.paths.length === 0) {
      throw new Error(`Invalid security checklist rule "${rule.id}": missing paths array.`);
    }
    if (typeof rule.checklistItem !== "string" || !rule.checklistItem.trim()) {
      throw new Error(`Invalid security checklist rule "${rule.id}": missing checklistItem.`);
    }
  }

  return {
    sectionHeading: parsed.sectionHeading.trim(),
    threatModelDoc:
      typeof parsed.threatModelDoc === "string" && parsed.threatModelDoc.trim()
        ? parsed.threatModelDoc.trim()
        : "docs/threat-model.md",
    commentMarker:
      typeof parsed.commentMarker === "string" && parsed.commentMarker.trim()
        ? parsed.commentMarker.trim()
        : COMMENT_MARKER,
    ignorePaths: Array.isArray(parsed.ignorePaths) ? parsed.ignorePaths : [],
    rules: parsed.rules,
  };
}

/**
 * Map changed file paths to matching checklist rules from the config.
 */
export function matchChangedFilesToRules(changedFiles, config) {
  const ignorePaths = Array.isArray(config.ignorePaths) ? config.ignorePaths : [];
  const candidateFiles = changedFiles
    .map(normalizeRepoPath)
    .filter(Boolean)
    .filter((file) => !ignorePaths.some((ign) => matchGlob(file, ign)));

  const matchedRules = [];
  for (const rule of config.rules) {
    const matchedFiles = candidateFiles.filter((file) =>
      rule.paths.some((pattern) => matchGlob(file, pattern)),
    );
    if (matchedFiles.length > 0) {
      matchedRules.push({
        rule,
        matchedFiles,
      });
    }
  }

  return matchedRules;
}

function normalizeChecklistText(text) {
  return String(text ?? "")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
}

/**
 * Parse checkbox items within the `## Threat Model & Security Checklist` section of a PR body.
 */
export function parsePrSecurityChecklist(prBody, config) {
  const body = typeof prBody === "string" ? prBody : "";
  const lines = body.replace(/\r\n/g, "\n").split("\n");
  const targetHeading = normalizeChecklistText(config.sectionHeading);

  let inSection = false;
  let hasSection = false;
  const items = [];

  for (const line of lines) {
    const headingMatch = line.match(/^\s{0,3}#{1,6}\s+(.*?)\s*$/);
    if (headingMatch) {
      const headingText = normalizeChecklistText(headingMatch[1]);
      if (headingText === targetHeading) {
        inSection = true;
        hasSection = true;
        continue;
      }
      if (inSection) {
        // Reached the next Markdown heading outside the checklist section.
        break;
      }
    }

    if (!inSection) continue;

    const checkboxMatch = line.match(/^\s*[-*]\s+\[([ xX])\]\s+(.*?)\s*$/);
    if (checkboxMatch) {
      items.push({
        checked: checkboxMatch[1].toLowerCase() === "x",
        text: checkboxMatch[2].trim(),
        normalizedText: normalizeChecklistText(checkboxMatch[2]),
      });
    }
  }

  return {
    hasSection,
    items,
  };
}

/**
 * Evaluate whether a PR satisfies all security checklist items triggered by its changed files.
 * @param {{ changedFiles?: string[], prBody?: string, config?: ReturnType<typeof loadSecurityChecklistConfig>, isFork?: boolean }} [options]
 */
export function evaluatePrSecurityChecklist({
  changedFiles = [],
  prBody = "",
  config = loadSecurityChecklistConfig(),
  isFork = false,
} = {}) {
  const matchedRules = matchChangedFilesToRules(changedFiles, config);

  if (matchedRules.length === 0) {
    return {
      required: false,
      passed: true,
      isFork: Boolean(isFork),
      hasSection: false,
      matchedRules: [],
      missingItems: [],
      uncheckedItems: [],
      completedItems: [],
      config,
    };
  }

  const parsed = parsePrSecurityChecklist(prBody, config);
  const missingItems = [];
  const uncheckedItems = [];
  const completedItems = [];

  for (const entry of matchedRules) {
    const expectedNormalized = normalizeChecklistText(entry.rule.checklistItem);
    const found = parsed.items.find(
      (item) =>
        item.normalizedText === expectedNormalized ||
        item.normalizedText.includes(expectedNormalized),
    );

    if (!found) {
      missingItems.push(entry);
    } else if (!found.checked) {
      uncheckedItems.push(entry);
    } else {
      completedItems.push(entry);
    }
  }

  const passed = missingItems.length === 0 && uncheckedItems.length === 0;

  return {
    required: true,
    passed,
    isFork: Boolean(isFork),
    hasSection: parsed.hasSection,
    matchedRules,
    missingItems,
    uncheckedItems,
    completedItems,
    config,
  };
}

/**
 * Format an explanatory PR comment / GitHub Step Summary describing required items.
 */
export function formatSecurityChecklistComment(evaluation) {
  const marker = evaluation.config?.commentMarker || COMMENT_MARKER;
  const heading = evaluation.config?.sectionHeading || "Threat Model & Security Checklist";
  const threatModelDoc = evaluation.config?.threatModelDoc || "docs/threat-model.md";

  if (!evaluation.required) {
    return `${marker}\n### ✅ ${heading}\n\nNo security-sensitive paths were modified in this pull request. No checklist confirmation is required.\n`;
  }

  const lines = [marker];
  if (evaluation.passed) {
    lines.push(`### ✅ ${heading} Complete`, "");
    lines.push(
      `All **${evaluation.completedItems.length}** security checklist item(s) triggered by the modified paths are checked off:`,
      "",
    );
    for (const entry of evaluation.completedItems) {
      lines.push(`- [x] **${entry.rule.label || entry.rule.id}**: ${entry.rule.checklistItem}`);
    }
    lines.push("");
    return lines.join("\n");
  }

  lines.push(`### ❌ ${heading} Incomplete`, "");
  lines.push(
    `This pull request modifies files in security-sensitive area(s), so the **${heading}** in the PR description must include and check the applicable box(es) (see [${threatModelDoc}](${threatModelDoc})).`,
    "",
  );

  if (!evaluation.hasSection) {
    lines.push(
      `> ⚠️ The \`## ${heading}\` section was not found in the pull request description.`,
      "",
    );
  }

  if (evaluation.missingItems.length > 0) {
    lines.push(`#### Missing checklist item(s) (${evaluation.missingItems.length})`, "");
    for (const entry of evaluation.missingItems) {
      const filesPreview = entry.matchedFiles
        .slice(0, 5)
        .map((f) => `\`${f}\``)
        .join(", ");
      const extra =
        entry.matchedFiles.length > 5 ? ` (+${entry.matchedFiles.length - 5} more)` : "";
      lines.push(
        `- **${entry.rule.label || entry.rule.id}**: add \`- [x] ${entry.rule.checklistItem}\` (matched ${filesPreview}${extra})`,
      );
    }
    lines.push("");
  }

  if (evaluation.uncheckedItems.length > 0) {
    lines.push(`#### Unchecked box(es) to complete (${evaluation.uncheckedItems.length})`, "");
    for (const entry of evaluation.uncheckedItems) {
      const filesPreview = entry.matchedFiles
        .slice(0, 5)
        .map((f) => `\`${f}\``)
        .join(", ");
      const extra =
        entry.matchedFiles.length > 5 ? ` (+${entry.matchedFiles.length - 5} more)` : "";
      lines.push(
        `- **${entry.rule.label || entry.rule.id}**: check \`- [x] ${entry.rule.checklistItem}\` (matched ${filesPreview}${extra})`,
      );
    }
    lines.push("");
  }

  lines.push("Paste or update this section in your PR description after verifying each item:", "");
  lines.push("```markdown", `## ${heading}`, "");
  for (const entry of evaluation.matchedRules) {
    lines.push(`- [x] ${entry.rule.checklistItem}`);
  }
  lines.push("```", "");

  return lines.join("\n");
}

/**
 * Post or update the explanatory comment on same-repo PRs, skipping fork PRs cleanly
 * (without requiring secrets; fork PRs receive full diagnostics via job log and step summary).
 */
export async function upsertPrChecklistComment({
  repository,
  prNumber,
  token,
  isFork,
  evaluation,
  commentBody,
  fetchImpl = globalThis.fetch,
}) {
  if (isFork) {
    return {
      action: "skipped_fork",
      reason:
        "Forked PR token cannot write PR comments; summary written to workflow log and step summary.",
    };
  }
  if (!token || !repository || !prNumber || typeof fetchImpl !== "function") {
    return {
      action: "skipped_no_token",
      reason: "PR comment skipped because GitHub token or PR context is unavailable.",
    };
  }

  const marker = evaluation.config?.commentMarker || COMMENT_MARKER;
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "User-Agent": "SecureFlow-Security-Checklist-Gate",
  };
  const baseUrl = `https://api.github.com/repos/${repository}`;

  try {
    const listRes = await fetchImpl(`${baseUrl}/issues/${prNumber}/comments?per_page=100`, {
      method: "GET",
      headers,
    });
    if (listRes.status === 403 || listRes.status === 401) {
      return {
        action: "skipped_readonly_token",
        reason: `GitHub returned ${listRes.status}; PR comments require write scope (skipped without failing).`,
      };
    }
    if (!listRes.ok) {
      return {
        action: "error",
        reason: `Failed listing PR comments: HTTP ${listRes.status}`,
      };
    }

    const existingComments = await listRes.json();
    const existing = Array.isArray(existingComments)
      ? existingComments.find((c) => typeof c?.body === "string" && c.body.includes(marker))
      : undefined;

    if (!existing && evaluation.passed) {
      return {
        action: "skipped_passing_no_prior_comment",
        reason: "Check passed and no prior checklist warning comment exists.",
      };
    }

    if (existing) {
      const updateRes = await fetchImpl(`${baseUrl}/issues/comments/${existing.id}`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ body: commentBody }),
      });
      if (!updateRes.ok) {
        return {
          action: "error",
          reason: `Failed updating PR comment: HTTP ${updateRes.status}`,
        };
      }
      return { action: "updated", commentId: existing.id };
    }

    const createRes = await fetchImpl(`${baseUrl}/issues/${prNumber}/comments`, {
      method: "POST",
      headers,
      body: JSON.stringify({ body: commentBody }),
    });
    if (createRes.status === 403 || createRes.status === 401) {
      return {
        action: "skipped_readonly_token",
        reason: `GitHub returned ${createRes.status} while creating comment; skipped without failing.`,
      };
    }
    if (!createRes.ok) {
      return {
        action: "error",
        reason: `Failed creating PR comment: HTTP ${createRes.status}`,
      };
    }
    const created = await createRes.json();
    return { action: "created", commentId: created?.id };
  } catch (err) {
    return {
      action: "error",
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

export function resolveChangedFilesFromEnvOrGit(env = process.env) {
  if (typeof env.CHANGED_FILES === "string" && env.CHANGED_FILES.trim().length > 0) {
    const raw = env.CHANGED_FILES.trim();
    if (raw.startsWith("[")) {
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return parsed.map((item) => normalizeRepoPath(String(item))).filter(Boolean);
        }
      } catch {
        // fall through to line-split
      }
    }
    return raw
      .split(/\r?\n|,/)
      .map((line) => normalizeRepoPath(line))
      .filter(Boolean);
  }

  const baseRef = env.PR_BASE_SHA || env.GITHUB_BASE_REF || "HEAD~1";
  const headRef = env.PR_HEAD_SHA || "HEAD";
  const diffRange = baseRef.includes("..") ? baseRef : `${baseRef}...${headRef}`;
  try {
    const output = execFileSync("git", ["diff", "--name-only", diffRange], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return output.split(/\r?\n/).map(normalizeRepoPath).filter(Boolean);
  } catch {
    const fallbackOutput = execFileSync("git", ["diff", "--name-only", "HEAD~1..HEAD"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return fallbackOutput.split(/\r?\n/).map(normalizeRepoPath).filter(Boolean);
  }
}

function readEventPayload(env = process.env) {
  const eventPath = env.GITHUB_EVENT_PATH;
  if (!eventPath) return null;
  try {
    return JSON.parse(fs.readFileSync(eventPath, "utf8"));
  } catch {
    return null;
  }
}

export async function runCli(env = process.env) {
  const eventPayload = readEventPayload(env);
  const pr = eventPayload?.pull_request;

  const prBody =
    typeof env.PR_BODY === "string" ? env.PR_BODY : typeof pr?.body === "string" ? pr.body : "";
  const isFork = env.PR_IS_FORK === "true" || Boolean(pr?.head?.repo?.fork);
  const repository = env.GITHUB_REPOSITORY || eventPayload?.repository?.full_name || "";
  const prNumber = env.PR_NUMBER || (pr?.number ? String(pr.number) : "");
  const changedFiles = resolveChangedFilesFromEnvOrGit({
    ...env,
    PR_BASE_SHA: env.PR_BASE_SHA || pr?.base?.sha,
    PR_HEAD_SHA: env.PR_HEAD_SHA || pr?.head?.sha,
  });

  const configPath = env.SECURITY_CHECKLIST_CONFIG || DEFAULT_CONFIG_PATH;
  const config = loadSecurityChecklistConfig(configPath);
  const evaluation = evaluatePrSecurityChecklist({
    changedFiles,
    prBody,
    config,
    isFork,
  });
  const commentBody = formatSecurityChecklistComment(evaluation);

  if (env.GITHUB_STEP_SUMMARY) {
    try {
      fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `\n${commentBody}\n`, "utf8");
    } catch (err) {
      console.warn(
        `Could not write GITHUB_STEP_SUMMARY: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  const commentOutcome = await upsertPrChecklistComment({
    repository,
    prNumber,
    token: env.GITHUB_TOKEN || "",
    isFork,
    evaluation,
    commentBody,
  });

  if (evaluation.passed) {
    if (!evaluation.required) {
      console.log(
        `✅ PR touches no security-sensitive paths configured in ${path.relative(process.cwd(), configPath)}.`,
      );
    } else {
      console.log(
        `✅ Threat Model & Security Checklist verified (${evaluation.completedItems.length} required box(es) checked).`,
      );
    }
    if (commentOutcome.action === "updated") {
      console.log("📝 Updated existing PR checklist comment to passing state.");
    }
    return 0;
  }

  console.error(commentBody);
  for (const entry of [...evaluation.missingItems, ...evaluation.uncheckedItems]) {
    console.error(
      `::error::[${entry.rule.id}] Complete PR checklist item: "${entry.rule.checklistItem}"`,
    );
  }
  if (commentOutcome.action === "skipped_fork") {
    console.log(
      "ℹ️ Forked PR detected: skipped PR comment API call without requiring secrets (guidance posted to check output and step summary).",
    );
  } else if (commentOutcome.action === "created" || commentOutcome.action === "updated") {
    console.log(`💬 Explanatory PR comment ${commentOutcome.action}.`);
  }
  return 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCli()
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(`❌ Security checklist verification failed: ${err?.message || err}`);
      process.exit(1);
    });
}
