/**
 * Pull Request Metadata & Commit Message Secret Scanner (#3002)
 *
 * Pull request titles, descriptions, and commit messages sit outside file diffs
 * and were previously unscanned. This module runs deterministic secret
 * detection over PR metadata and commit messages, labels findings cleanly by
 * location ("PR title", "PR description", "commit message (<sha>)"), and
 * ensures detected secret values are strictly masked and never echoed.
 */

import { computeDynamicFingerprint } from "./fingerprint";
import type { ScanFinding } from "./scanner";
import {
  detectSecretsInAddedLines,
  isPlaceholder,
  maskSecretValue,
  maskSnippet,
  type SecretFamily,
} from "./secret-detector";
import { maskFindingText } from "./secret-masking";

export const PR_TITLE_LOCATION = "PR title";
export const PR_DESCRIPTION_LOCATION = "PR description";
export const PR_COMMIT_MESSAGE_PREFIX = "commit message";

export interface PrCommitMessageInput {
  sha?: string | null;
  message?: string | null;
}

export interface ScanPrMetadataOptions {
  customPlaceholders?: string[];
  repositoryId?: string;
}

export interface ScanPrMetadataAndCommitsInput extends ScanPrMetadataOptions {
  title?: string | null;
  body?: string | null;
  commits?: readonly PrCommitMessageInput[];
}

const EXTRA_METADATA_SECRET_FAMILIES: readonly SecretFamily[] = [
  {
    id: "stripe-live-key",
    name: "Stripe Live Key",
    severity: "CRITICAL",
    pattern: /\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b/g,
  },
  {
    id: "openai-anthropic-groq-key",
    name: "AI Provider API Key",
    severity: "CRITICAL",
    pattern: /\b(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|gsk_[A-Za-z0-9]{20,})\b/g,
  },
  {
    id: "google-api-key",
    name: "Google API Key",
    severity: "CRITICAL",
    pattern: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
  },
  {
    id: "npm-token",
    name: "NPM Access Token",
    severity: "CRITICAL",
    pattern: /\bnpm_[0-9A-Za-z]{36}\b/g,
  },
];

export function formatCommitMessageLocation(sha?: string | null): string {
  const cleanSha = typeof sha === "string" ? sha.trim() : "";
  if (!cleanSha) return PR_COMMIT_MESSAGE_PREFIX;
  return `${PR_COMMIT_MESSAGE_PREFIX} (${cleanSha.slice(0, 7)})`;
}

export function isPrMetadataLocation(fileLocation?: string | null): boolean {
  if (!fileLocation) return false;
  return (
    fileLocation === PR_TITLE_LOCATION ||
    fileLocation === PR_DESCRIPTION_LOCATION ||
    fileLocation === PR_COMMIT_MESSAGE_PREFIX ||
    fileLocation.startsWith(`${PR_COMMIT_MESSAGE_PREFIX} (`)
  );
}

/**
 * Extracts commit messages carried directly in webhook payloads (if present).
 */
export function extractCommitMessagesFromPayload(
  payload: Record<string, any> | null | undefined,
): PrCommitMessageInput[] {
  const result: PrCommitMessageInput[] = [];
  const rawCommits = Array.isArray(payload?.commits) ? payload.commits : [];
  for (const c of rawCommits) {
    if (c && typeof c.message === "string" && c.message.trim().length > 0) {
      result.push({
        sha: typeof c.id === "string" ? c.id : typeof c.sha === "string" ? c.sha : null,
        message: c.message,
      });
    }
  }
  const headCommit = payload?.head_commit;
  if (
    headCommit &&
    typeof headCommit.message === "string" &&
    headCommit.message.trim().length > 0
  ) {
    const headSha =
      typeof headCommit.id === "string"
        ? headCommit.id
        : typeof headCommit.sha === "string"
          ? headCommit.sha
          : null;
    if (!headSha || !result.some((item) => item.sha === headSha)) {
      result.push({ sha: headSha, message: headCommit.message });
    }
  }
  return result;
}

/**
 * Fetches pull request commit messages via Octokit when available, safely
 * tolerating missing methods in partial test mocks or transient API failures.
 */
export async function fetchPullRequestCommitMessages(
  octokit: any,
  params: { owner: string; repo: string; pullNumber: number },
): Promise<PrCommitMessageInput[]> {
  const listCommits = octokit?.rest?.pulls?.listCommits;
  if (typeof listCommits !== "function") {
    return [];
  }

  try {
    const response = await listCommits({
      owner: params.owner,
      repo: params.repo,
      pull_number: params.pullNumber,
      per_page: 100,
    });
    const rows = Array.isArray(response?.data) ? response.data : [];
    const commits: PrCommitMessageInput[] = [];
    for (const row of rows) {
      const msg = row?.commit?.message ?? row?.message;
      if (typeof msg === "string" && msg.trim().length > 0) {
        commits.push({
          sha: typeof row?.sha === "string" ? row.sha : null,
          message: msg,
        });
      }
    }
    return commits;
  } catch {
    return [];
  }
}

function sanitizeFindingFields(
  finding: ScanFinding,
  locationLabel: string,
  extraSecrets: string[] = [],
): ScanFinding {
  const maskedSnippet = maskFindingText(maskSnippet(finding.codeSnippet ?? "", extraSecrets));
  const cleanDescription = maskFindingText(
    finding.description?.trim()
      ? finding.description.replace(/in added line\.?$/i, `in ${locationLabel}.`)
      : `Deterministic detection: secret leaked in ${locationLabel}.`,
  );
  const cleanRemediation = maskFindingText(
    `Revoke and rotate the exposed credential immediately, and remove it from the ${locationLabel}${
      locationLabel.startsWith(PR_COMMIT_MESSAGE_PREFIX)
        ? " (rewriting git history with git commit --amend or git filter-repo)"
        : ""
    }.`,
  );

  return {
    ...finding,
    type: "Secret",
    fileLocation: locationLabel,
    codeSnippet: maskedSnippet,
    description: cleanDescription,
    remediation: cleanRemediation,
  };
}

/**
 * Runs deterministic secret detection across multi-line metadata text
 * (such as a PR title, PR description, or commit message).
 * Guarantees detected secret values are masked and never echoed.
 */
export function scanPullRequestMetadataText(
  text: string | null | undefined,
  locationLabel: string,
  options: ScanPrMetadataOptions = {},
): ScanFinding[] {
  if (typeof text !== "string" || text.trim().length === 0) {
    return [];
  }

  const customPlaceholders = options.customPlaceholders ?? [];
  const repositoryId = options.repositoryId ?? "default-repo";

  const lines = text.split(/\r?\n/).map((content, idx) => ({
    number: idx + 1,
    content,
  }));

  const findingsByLine = new Map<number, ScanFinding>();
  const rawSecretsByLine = new Map<number, string[]>();

  // 1. Reuse core deterministic secret detector (AWS, GitHub, Slack, PEM, quoted assignments, wallets)
  const baseFindings = detectSecretsInAddedLines(
    locationLabel,
    lines,
    customPlaceholders,
    repositoryId,
  );
  for (const f of baseFindings) {
    const lineNum = f.lineStart ?? 1;
    if (!findingsByLine.has(lineNum)) {
      findingsByLine.set(lineNum, sanitizeFindingFields(f, locationLabel));
    }
  }

  // 2. Scan for additional well-known bare provider tokens often pasted into PR prose / commit messages
  for (const line of lines) {
    if (findingsByLine.has(line.number)) continue;
    const matchedSecrets: string[] = [];
    let matchedFamily: SecretFamily | null = null;

    for (const family of EXTRA_METADATA_SECRET_FAMILIES) {
      family.pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = family.pattern.exec(line.content)) !== null) {
        const raw = family.extractValue ? family.extractValue(match) : match[0];
        if (!raw || isPlaceholder(raw, customPlaceholders)) continue;
        matchedSecrets.push(raw);
        if (!matchedFamily) matchedFamily = family;
      }
    }

    if (matchedFamily && matchedSecrets.length > 0) {
      rawSecretsByLine.set(line.number, matchedSecrets);
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        locationLabel,
        "Secret",
        maskSecretValue(matchedSecrets[0]!),
      );
      findingsByLine.set(
        line.number,
        sanitizeFindingFields(
          {
            type: "Secret",
            severity: matchedFamily.severity,
            description: `Deterministic detection: ${matchedFamily.name} leaked in ${locationLabel}.`,
            fileLocation: locationLabel,
            codeSnippet: line.content,
            lineStart: line.number,
            lineEnd: line.number,
            dynamicFingerprint: dynFp.fingerprint,
            signatureVersion: dynFp.signatureVersion,
            matchedSignatures: [matchedFamily.id],
            isZeroDay: false,
          },
          locationLabel,
          matchedSecrets,
        ),
      );
    }
  }

  return [...findingsByLine.entries()].sort(([a], [b]) => a - b).map(([, finding]) => finding);
}

/**
 * Scans PR title, PR description body, and PR commit messages for leaked secrets.
 */
export function scanPullRequestMetadataAndCommits(
  input: ScanPrMetadataAndCommitsInput,
): ScanFinding[] {
  const opts: ScanPrMetadataOptions = {
    customPlaceholders: input.customPlaceholders,
    repositoryId: input.repositoryId,
  };
  const allFindings: ScanFinding[] = [];

  if (input.title) {
    allFindings.push(...scanPullRequestMetadataText(input.title, PR_TITLE_LOCATION, opts));
  }

  if (input.body) {
    allFindings.push(...scanPullRequestMetadataText(input.body, PR_DESCRIPTION_LOCATION, opts));
  }

  const seenCommitKeys = new Set<string>();
  for (const commit of input.commits ?? []) {
    const msg = commit?.message;
    if (typeof msg !== "string" || msg.trim().length === 0) continue;
    const key = commit.sha?.trim() ? `sha:${commit.sha.trim()}` : `msg:${msg}`;
    if (seenCommitKeys.has(key)) continue;
    seenCommitKeys.add(key);

    const loc = formatCommitMessageLocation(commit.sha);
    allFindings.push(...scanPullRequestMetadataText(msg, loc, opts));
  }

  return allFindings;
}
