import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";

/**
 * Deterministic Git Submodule & Gitlink Security Rules (#2846)
 *
 * Inspects `.gitmodules` diffs and gitlink (`160000` / `Subproject commit`) diffs:
 * - Detects newly added submodules and changed submodule URLs (showing old & new URLs)
 * - Flags URLs containing embedded credentials (`HIGH`) with credential masking
 * - Flags non-HTTPS submodule URLs (`http://`, `git://`, SCP `git@...`) (`HIGH`)
 * - Flags hosts outside an optional allowlist and suppresses findings for clean allowlisted hosts
 * - Ignores submodule removals so cleanup PRs pass without noise
 */

export const SUBMODULE_RULE_IDS = {
  ADDED_SUBMODULE: "SEC_SUBMODULE_ADDED",
  CHANGED_SUBMODULE_URL: "SEC_SUBMODULE_URL_CHANGED",
  EMBEDDED_CREDENTIALS: "SEC_SUBMODULE_EMBEDDED_CREDENTIALS",
  NON_HTTPS_URL: "SEC_SUBMODULE_NON_HTTPS_URL",
  UNTRUSTED_HOST: "SEC_SUBMODULE_UNTRUSTED_HOST",
  GITLINK_MODIFIED: "SEC_SUBMODULE_GITLINK_MODIFIED",
} as const;

export type SubmoduleRuleId = (typeof SUBMODULE_RULE_IDS)[keyof typeof SUBMODULE_RULE_IDS];

export interface SubmoduleFindingDetail {
  ruleId: SubmoduleRuleId;
  cwe: string;
  severity: Severity;
  type: "Supply Chain" | "Secret" | "Security";
  submoduleName: string;
  submodulePath?: string;
  oldUrl?: string;
  newUrl?: string;
  oldCommit?: string;
  newCommit?: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  remediation: string;
}

export interface SubmoduleRuleOptions {
  repositoryId?: string;
  enabled?: boolean;
  disabledRules?: readonly string[];
  allowedHosts?: readonly string[];
}

export interface ParsedSubmoduleUrlAnalysis {
  rawUrl: string;
  maskedUrl: string;
  protocol: string;
  isHttps: boolean;
  hasEmbeddedCredentials: boolean;
  host: string | null;
}

export function isGitmodulesFile(filename: string): boolean {
  const normalized = filename.replace(/\\/g, "/").toLowerCase();
  return normalized === ".gitmodules" || normalized.endsWith("/.gitmodules");
}

export function isGitlinkPatch(patch: string): boolean {
  if (!patch) return false;
  return (
    /(?:^|\n)(?:new file mode 160000|deleted file mode 160000|index [0-9a-f]+\.\.[0-9a-f]+ 160000)/m.test(
      patch,
    ) || /(?:^|\n)[+-]Subproject commit [0-9a-f]{7,64}\b/m.test(patch)
  );
}

/**
 * Parses a submodule URL (HTTPS, HTTP, git://, ssh://, SCP-style `git@host:path`)
 * and extracts protocol, host, credential presence, and a credential-masked display URL.
 */
export function analyzeSubmoduleUrl(rawUrl: string): ParsedSubmoduleUrlAnalysis {
  const trimmed = rawUrl.trim();

  // Check SCP-style SSH URL: git@github.com:org/repo.git (no password, ssh transport)
  const scpMatch = /^([^@/\s:]+)(?::([^@\s]+))?@([a-zA-Z0-9.-]+):(.+)$/.exec(trimmed);
  if (scpMatch && !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    const user = scpMatch[1];
    const pass = scpMatch[2];
    const host = scpMatch[3].toLowerCase();
    const rest = scpMatch[4];
    const hasEmbeddedCredentials = Boolean(pass);
    const maskedUrl = pass ? `${user}:***@${host}:${rest}` : trimmed;
    return {
      rawUrl: trimmed,
      maskedUrl,
      protocol: "ssh:",
      isHttps: false,
      hasEmbeddedCredentials,
      host,
    };
  }

  try {
    const parsed = new URL(trimmed);
    const protocol = parsed.protocol.toLowerCase();
    const isHttps = protocol === "https:";
    const host = parsed.hostname ? parsed.hostname.toLowerCase() : null;

    // For https/http/ftp, ANY userinfo (`user@` token or `user:pass@`) counts as embedded credentials.
    // For ssh/git+ssh schemes, explicit `:password` or non-standard `user:token@` counts as embedded credentials.
    const hasPassword = Boolean(parsed.password);
    const hasUser = Boolean(parsed.username);
    const hasEmbeddedCredentials =
      hasPassword || (hasUser && protocol !== "ssh:" && protocol !== "git+ssh:");

    let maskedUrl = trimmed;
    if (hasEmbeddedCredentials) {
      const safeUserInfo = parsed.password ? `${parsed.username}:[REDACTED]` : "[REDACTED]";
      maskedUrl = `${parsed.protocol}//${safeUserInfo}@${parsed.host}${parsed.pathname}${parsed.search}${parsed.hash}`;
    }

    return {
      rawUrl: trimmed,
      maskedUrl,
      protocol,
      isHttps,
      hasEmbeddedCredentials,
      host,
    };
  } catch {
    return {
      rawUrl: trimmed,
      maskedUrl: trimmed,
      protocol: "unknown",
      isHttps: /^https:\/\//i.test(trimmed),
      hasEmbeddedCredentials: false,
      host: null,
    };
  }
}

export function isHostAllowlisted(host: string | null, allowedHosts?: readonly string[]): boolean {
  if (!host || !allowedHosts || allowedHosts.length === 0) return false;
  const cleanHost = host.toLowerCase();
  for (const entry of allowedHosts) {
    const normalized = entry.trim().toLowerCase();
    if (!normalized) continue;
    if (normalized.startsWith("*.")) {
      const domain = normalized.slice(2);
      if (cleanHost === domain || cleanHost.endsWith(`.${domain}`)) return true;
    } else if (cleanHost === normalized) {
      return true;
    }
  }
  return false;
}

interface ParsedGitmodulesDiffSection {
  name: string;
  sectionRemoved: boolean;
  sectionAdded: boolean;
  pathValue?: string;
  removedUrls: Array<{ line: number; value: string }>;
  addedUrls: Array<{ line: number; value: string }>;
  contextUrls: Array<{ line: number; value: string }>;
}

/**
 * Parses unified or plain `.gitmodules` content/diffs into per-submodule change records.
 */
export function parseGitmodulesChanges(patch: string): ParsedGitmodulesDiffSection[] {
  if (!patch || !patch.trim()) return [];

  const normalized = patch.replace(/\r\n/g, "\n");
  const rawLines = normalized.split("\n");
  const isDiff =
    normalized.includes("@@") ||
    rawLines.some(
      (l) => (l.startsWith("+") && !l.startsWith("+++")) || /^diff --git /m.test(normalized),
    );

  const sections: ParsedGitmodulesDiffSection[] = [];
  let current: ParsedGitmodulesDiffSection | null = null;
  let newLineNum = 0;

  const ensureSection = (
    name: string,
    opts: { added?: boolean; removed?: boolean } = {},
  ): ParsedGitmodulesDiffSection => {
    const existing = sections.find((s) => s.name === name);
    if (existing) {
      if (opts.added) existing.sectionAdded = true;
      if (opts.removed) existing.sectionRemoved = true;
      return existing;
    }
    const created: ParsedGitmodulesDiffSection = {
      name,
      sectionAdded: Boolean(opts.added),
      sectionRemoved: Boolean(opts.removed),
      removedUrls: [],
      addedUrls: [],
      contextUrls: [],
    };
    sections.push(created);
    return created;
  };

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    if (isDiff) {
      const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
      if (hunk) {
        newLineNum = parseInt(hunk[1], 10);
        continue;
      }
      if (/^(?:diff |index |new file|deleted file|---|\+\+\+)/.test(raw)) {
        continue;
      }
      if (raw.startsWith("\\")) continue;
    }

    let kind: "added" | "removed" | "context" = isDiff ? "context" : "added";
    let content = raw;
    let lineNo = i + 1;

    if (isDiff) {
      if (raw.startsWith("+")) {
        kind = "added";
        content = raw.slice(1);
        lineNo = newLineNum > 0 ? newLineNum : i + 1;
        if (newLineNum > 0) newLineNum++;
      } else if (raw.startsWith("-")) {
        kind = "removed";
        content = raw.slice(1);
        lineNo = newLineNum > 0 ? newLineNum : 1;
      } else {
        kind = "context";
        content = raw.startsWith(" ") ? raw.slice(1) : raw;
        lineNo = newLineNum > 0 ? newLineNum : i + 1;
        if (newLineNum > 0) newLineNum++;
      }
    }

    const trimmed = content.trim();
    if (!trimmed) continue;

    const sectionMatch = /^\[submodule\s+"([^"]+)"\]$/i.exec(trimmed);
    if (sectionMatch) {
      current = ensureSection(sectionMatch[1], {
        added: kind === "added",
        removed: kind === "removed",
      });
      continue;
    }

    if (!current) continue;

    const kvMatch = /^([a-zA-Z0-9_-]+)\s*=\s*(.+)$/.exec(trimmed);
    if (!kvMatch) continue;

    const key = kvMatch[1].toLowerCase();
    const val = kvMatch[2].trim();

    if (key === "path" && kind !== "removed") {
      current.pathValue = val;
    } else if (key === "url") {
      if (kind === "added") {
        current.addedUrls.push({ line: lineNo, value: val });
      } else if (kind === "removed") {
        current.removedUrls.push({ line: lineNo, value: val });
      } else {
        current.contextUrls.push({ line: lineNo, value: val });
      }
    }
  }

  return sections;
}

interface GitlinkChangeInfo {
  oldCommit?: string;
  newCommit?: string;
  lineStart: number;
  kind: "added" | "changed" | "removed";
}

function parseGitlinkPatch(patch: string): GitlinkChangeInfo | null {
  const lines = patch.replace(/\r\n/g, "\n").split("\n");
  let oldCommit: string | undefined;
  let newCommit: string | undefined;
  let newLine = 1;
  let foundLine = 1;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
    if (hunk) {
      newLine = parseInt(hunk[1], 10);
      continue;
    }
    if (raw.startsWith("-Subproject commit ")) {
      oldCommit = raw.slice("-Subproject commit ".length).trim();
    } else if (raw.startsWith("+Subproject commit ")) {
      newCommit = raw.slice("+Subproject commit ".length).trim();
      foundLine = newLine > 0 ? newLine : i + 1;
      newLine++;
    } else if (raw.startsWith(" ")) {
      newLine++;
    }
  }

  if (oldCommit && !newCommit) {
    return { oldCommit, lineStart: foundLine, kind: "removed" };
  }
  if (!oldCommit && newCommit) {
    return { newCommit, lineStart: foundLine, kind: "added" };
  }
  if (oldCommit && newCommit && oldCommit !== newCommit) {
    return { oldCommit, newCommit, lineStart: foundLine, kind: "changed" };
  }
  return null;
}

function evaluateSubmoduleChange(
  section: ParsedGitmodulesDiffSection,
  filename: string,
  allowedHosts?: readonly string[],
): SubmoduleFindingDetail[] {
  // Removed submodule (`- url = ...` with no `+ url = ...`) does not pull external code.
  if (section.addedUrls.length === 0) {
    return [];
  }

  const latestAdded = section.addedUrls[section.addedUrls.length - 1];
  const oldUrlEntry = section.removedUrls[section.removedUrls.length - 1];
  const isUrlChanged = Boolean(oldUrlEntry);
  const label = section.pathValue ? `"${section.pathValue}"` : `"${section.name}"`;

  const parsedNew = analyzeSubmoduleUrl(latestAdded.value);
  const parsedOld = oldUrlEntry ? analyzeSubmoduleUrl(oldUrlEntry.value) : null;
  const allowlisted = isHostAllowlisted(parsedNew.host, allowedHosts);

  const transitionSuffix = parsedOld
    ? ` (changed from "${parsedOld.maskedUrl}" to "${parsedNew.maskedUrl}")`
    : ` (URL: "${parsedNew.maskedUrl}")`;

  // 1. URLs containing embedded credentials are always HIGH severity regardless of allowlist.
  if (parsedNew.hasEmbeddedCredentials) {
    return [
      {
        ruleId: SUBMODULE_RULE_IDS.EMBEDDED_CREDENTIALS,
        cwe: "CWE-798",
        severity: "HIGH",
        type: "Secret",
        submoduleName: section.name,
        submodulePath: section.pathValue,
        oldUrl: parsedOld?.maskedUrl,
        newUrl: parsedNew.maskedUrl,
        fileLocation: filename,
        lineStart: latestAdded.line,
        lineEnd: latestAdded.line,
        snippet: `url = ${parsedNew.maskedUrl}`,
        description: `Git submodule ${label} URL embeds credentials${transitionSuffix}.`,
        remediation:
          "Remove embedded usernames, passwords, or tokens from `.gitmodules` URLs. Configure Git credential helpers or SSH keys in CI instead of committing credentials in submodule URLs.",
      },
    ];
  }

  // 2. Non-HTTPS submodule URLs (http://, git://, ssh://, git@...)
  if (!parsedNew.isHttps) {
    return [
      {
        ruleId: SUBMODULE_RULE_IDS.NON_HTTPS_URL,
        cwe: "CWE-319",
        severity: "HIGH",
        type: "Security",
        submoduleName: section.name,
        submodulePath: section.pathValue,
        oldUrl: parsedOld?.maskedUrl,
        newUrl: parsedNew.maskedUrl,
        fileLocation: filename,
        lineStart: latestAdded.line,
        lineEnd: latestAdded.line,
        snippet: `url = ${parsedNew.maskedUrl}`,
        description: `Review required: Git submodule ${label} uses non-HTTPS URL${transitionSuffix}.`,
        remediation:
          "Use an explicit `https://` URL on a trusted, allowlisted host in `.gitmodules` so submodule fetches are TLS-verified.",
      },
    ];
  }

  // 3. Clean HTTPS URL on an explicitly allowlisted host -> no finding.
  if (allowedHosts && allowedHosts.length > 0) {
    if (allowlisted) {
      return [];
    }
    return [
      {
        ruleId: SUBMODULE_RULE_IDS.UNTRUSTED_HOST,
        cwe: "CWE-829",
        severity: "HIGH",
        type: "Supply Chain",
        submoduleName: section.name,
        submodulePath: section.pathValue,
        oldUrl: parsedOld?.maskedUrl,
        newUrl: parsedNew.maskedUrl,
        fileLocation: filename,
        lineStart: latestAdded.line,
        lineEnd: latestAdded.line,
        snippet: `url = ${parsedNew.maskedUrl}`,
        description: `Review required: Git submodule ${label} points to untrusted host "${parsedNew.host ?? "unknown"}" outside allowlist${transitionSuffix}.`,
        remediation: `Restrict submodule URLs to trusted allowlisted hosts (${allowedHosts.join(", ")}) or update the repository submodule allowlist after verifying ownership and pinned commit.`,
      },
    ];
  }

  // 4. Default review-required finding when allowlist is not configured.
  if (isUrlChanged && parsedOld) {
    return [
      {
        ruleId: SUBMODULE_RULE_IDS.CHANGED_SUBMODULE_URL,
        cwe: "CWE-829",
        severity: "MEDIUM",
        type: "Supply Chain",
        submoduleName: section.name,
        submodulePath: section.pathValue,
        oldUrl: parsedOld.maskedUrl,
        newUrl: parsedNew.maskedUrl,
        fileLocation: filename,
        lineStart: latestAdded.line,
        lineEnd: latestAdded.line,
        snippet: `url = ${parsedNew.maskedUrl}`,
        description: `Review required: Git submodule ${label} URL changed from "${parsedOld.maskedUrl}" to "${parsedNew.maskedUrl}".`,
        remediation:
          "Verify the new submodule repository ownership and commit SHA, and configure `allowedHosts` in `.secureflow.json` under `rules.submodules` for trusted upstream hosts.",
      },
    ];
  }

  return [
    {
      ruleId: SUBMODULE_RULE_IDS.ADDED_SUBMODULE,
      cwe: "CWE-829",
      severity: "MEDIUM",
      type: "Supply Chain",
      submoduleName: section.name,
      submodulePath: section.pathValue,
      newUrl: parsedNew.maskedUrl,
      fileLocation: filename,
      lineStart: latestAdded.line,
      lineEnd: latestAdded.line,
      snippet: `url = ${parsedNew.maskedUrl}`,
      description: `Review required: New git submodule ${label} added pointing to "${parsedNew.maskedUrl}".`,
      remediation:
        "Review external code pulled by this submodule before merging, verify tag/commit integrity, and add trusted hosts to `allowedHosts` in `.secureflow.json` if approved.",
    },
  ];
}

/**
 * Inspects changed files for `.gitmodules` additions/repoints and `160000` gitlink entries (#2846).
 */
export function runSubmoduleSecurityRules(
  files: readonly FileChange[],
  options: SubmoduleRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set((options.disabledRules ?? []).map((r) => r.trim().toUpperCase()));
  if (disabledSet.has("SUBMODULE") || disabledSet.has("SUBMODULES")) {
    return [];
  }

  const repositoryId = options.repositoryId ?? "default-repo";
  const details: SubmoduleFindingDetail[] = [];

  // Map submodule path -> latest URL analysis from `.gitmodules` changes in this PR
  const pathUrlMap = new Map<string, ParsedSubmoduleUrlAnalysis>();

  for (const file of files) {
    if (!isGitmodulesFile(file.filename)) continue;
    const content = file.content && file.content.trim() ? file.content : file.patch;
    if (!content || !content.trim()) continue;

    const sections = parseGitmodulesChanges(content);
    for (const sec of sections) {
      const targetPath = (sec.pathValue ?? sec.name).replace(/\\/g, "/");
      const latestAdded = sec.addedUrls[sec.addedUrls.length - 1];
      const latestContext = sec.contextUrls[sec.contextUrls.length - 1];
      const urlRaw = latestAdded?.value ?? latestContext?.value;
      if (urlRaw) {
        pathUrlMap.set(targetPath, analyzeSubmoduleUrl(urlRaw));
      }

      details.push(...evaluateSubmoduleChange(sec, file.filename, options.allowedHosts));
    }
  }

  for (const file of files) {
    if (isGitmodulesFile(file.filename) || !file.patch) continue;
    if (!isGitlinkPatch(file.patch)) continue;

    const gitlink = parseGitlinkPatch(file.patch);
    if (!gitlink || gitlink.kind === "removed") continue;

    const normPath = file.filename.replace(/\\/g, "/");
    const knownUrl = pathUrlMap.get(normPath);

    // If `.gitmodules` in the same PR points cleanly (HTTPS, no creds) to an allowlisted host, suppress gitlink finding
    if (
      knownUrl &&
      knownUrl.isHttps &&
      !knownUrl.hasEmbeddedCredentials &&
      isHostAllowlisted(knownUrl.host, options.allowedHosts)
    ) {
      continue;
    }

    const urlSuffix = knownUrl ? ` (URL: "${knownUrl.maskedUrl}")` : "";
    const commitChange =
      gitlink.kind === "changed"
        ? `repointed from ${gitlink.oldCommit} to ${gitlink.newCommit}`
        : `pinned to commit ${gitlink.newCommit}`;

    details.push({
      ruleId: SUBMODULE_RULE_IDS.GITLINK_MODIFIED,
      cwe: "CWE-829",
      severity: "MEDIUM",
      type: "Supply Chain",
      submoduleName: normPath,
      submodulePath: normPath,
      oldCommit: gitlink.oldCommit,
      newCommit: gitlink.newCommit,
      fileLocation: file.filename,
      lineStart: gitlink.lineStart,
      lineEnd: gitlink.lineStart,
      snippet: `+Subproject commit ${gitlink.newCommit}`,
      description: `Review required: Gitlink entry "${normPath}" ${commitChange}${urlSuffix}. Submodule commit changes pull external repository code without normal file diffs.`,
      remediation:
        "Inspect the upstream commit diff in the submodule repository and verify its source URL before approving the pull request.",
    });
  }

  return details
    .filter((d) => !disabledSet.has(d.ruleId.toUpperCase()))
    .map((detail) => {
      const standardFp = computeFingerprint(
        repositoryId,
        detail.fileLocation,
        detail.type,
        detail.snippet,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        detail.fileLocation,
        detail.type,
        detail.snippet,
      );

      return {
        type: detail.type,
        severity: detail.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic submodule rule: ${detail.ruleId}`,
        description: `[${detail.ruleId}] (${detail.cwe}) ${detail.description}`,
        fileLocation: detail.fileLocation,
        lineStart: detail.lineStart,
        lineEnd: detail.lineEnd,
        codeSnippet: detail.snippet,
        remediation: detail.remediation,
        matchedSignatures: [detail.ruleId],
        cwe: detail.cwe,
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      };
    });
}
