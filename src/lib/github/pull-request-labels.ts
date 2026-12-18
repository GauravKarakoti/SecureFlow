/**
 * Pull Request Status Labels (#2727)
 *
 * Manages optional GitHub PR labels reflecting the latest SecureFlow scan outcome:
 * - `secureflow: blocked`  (#d73a4a) — policy gate blocked the PR
 * - `secureflow: warnings` (#fbca04) — non-blocking findings or partial scan warnings
 * - `secureflow: clean`    (#0e8a16) — scan passed with zero active findings
 *
 * Guarantees:
 * - Disabled by default; applies labels only when explicitly enabled.
 * - Creates missing labels on demand with documented colors.
 * - Ensures at most one SecureFlow status label exists on the PR at a time.
 * - Never touches unrelated PR labels and degrades gracefully on permission errors.
 */

import { storedPolicyDecision } from "@/lib/scanner/scan-persistence";

export type PullRequestStatusLabelKey = "blocked" | "warnings" | "clean";

export interface PullRequestStatusLabelSpec {
  key: PullRequestStatusLabelKey;
  name: string;
  /** 6-character lowercase hex color without leading `#` (GitHub Labels API format). */
  color: string;
  description: string;
}

export interface PullRequestStatusLabelsConfig {
  /** Whether status labeling is enabled. Off by default (defaults to false). */
  enabled?: boolean;
  /** Optional custom label names overriding the defaults. */
  labels?: Partial<Record<PullRequestStatusLabelKey, string>>;
}

export const DEFAULT_STATUS_LABELS: Readonly<
  Record<PullRequestStatusLabelKey, PullRequestStatusLabelSpec>
> = {
  blocked: {
    key: "blocked",
    name: "secureflow: blocked",
    color: "d73a4a",
    description: "SecureFlow security scan blocked due to policy-violating findings.",
  },
  warnings: {
    key: "warnings",
    name: "secureflow: warnings",
    color: "fbca04",
    description: "SecureFlow security scan completed with non-blocking warnings.",
  },
  clean: {
    key: "clean",
    name: "secureflow: clean",
    color: "0e8a16",
    description: "SecureFlow security scan passed with no security issues detected.",
  },
} as const;

export interface StatusLabelsClient {
  rest: {
    issues: {
      listLabelsOnIssue?: (params: {
        owner: string;
        repo: string;
        issue_number: number;
        per_page?: number;
      }) => Promise<{ data: Array<{ name?: string | null } | string> }>;
      getLabel?: (params: { owner: string; repo: string; name: string }) => Promise<unknown>;
      createLabel?: (params: {
        owner: string;
        repo: string;
        name: string;
        color?: string;
        description?: string;
      }) => Promise<unknown>;
      addLabels: (params: {
        owner: string;
        repo: string;
        issue_number: number;
        labels: string[];
      }) => Promise<unknown>;
      removeLabel: (params: {
        owner: string;
        repo: string;
        issue_number: number;
        name: string;
      }) => Promise<unknown>;
    };
  };
}

export interface ResolveScanStatusLabelInput {
  decision?: unknown;
  findingsCount?: number;
  isPartial?: boolean;
}

export interface SyncPullRequestStatusLabelsParams {
  client: StatusLabelsClient;
  owner: string;
  repo: string;
  prNumber: number;
  decision?: unknown;
  findingsCount?: number;
  isPartial?: boolean;
  config?: PullRequestStatusLabelsConfig;
}

export interface SyncPullRequestStatusLabelsResult {
  action:
    | "APPLIED"
    | "SWAPPED"
    | "UNCHANGED"
    | "SKIPPED_NOT_ENABLED"
    | "SKIPPED_INVALID_PR"
    | "FAILED_GRACEFULLY";
  statusKey?: PullRequestStatusLabelKey;
  appliedLabel?: string;
  removedLabels?: string[];
  createdLabel?: string;
  warning?: string;
}

/**
 * Resolves the effective status label definitions, applying any custom label names
 * while retaining documented colors and descriptions.
 */
export function resolveStatusLabelDefinitions(
  config?: PullRequestStatusLabelsConfig,
): Record<PullRequestStatusLabelKey, PullRequestStatusLabelSpec> {
  const custom = config?.labels;
  return {
    blocked: {
      ...DEFAULT_STATUS_LABELS.blocked,
      name:
        typeof custom?.blocked === "string" && custom.blocked.trim()
          ? custom.blocked.trim()
          : DEFAULT_STATUS_LABELS.blocked.name,
    },
    warnings: {
      ...DEFAULT_STATUS_LABELS.warnings,
      name:
        typeof custom?.warnings === "string" && custom.warnings.trim()
          ? custom.warnings.trim()
          : DEFAULT_STATUS_LABELS.warnings.name,
    },
    clean: {
      ...DEFAULT_STATUS_LABELS.clean,
      name:
        typeof custom?.clean === "string" && custom.clean.trim()
          ? custom.clean.trim()
          : DEFAULT_STATUS_LABELS.clean.name,
    },
  };
}

/**
 * Maps a scan decision and finding summary to one of the three status label keys:
 * - `"blocked"` when the policy gate verdict is BLOCKED / BLOCK
 * - `"warnings"` when the verdict is REVIEW / PARTIAL, the scan is partial, or non-blocking findings exist
 * - `"clean"` when the verdict is PASS with zero active findings on a complete scan
 */
export function resolveScanStatusLabelKey(
  input: ResolveScanStatusLabelInput,
): PullRequestStatusLabelKey {
  const rawUpper = typeof input.decision === "string" ? input.decision.trim().toUpperCase() : "";

  if (
    rawUpper === "BLOCKED" ||
    rawUpper === "BLOCK" ||
    storedPolicyDecision(input.decision) === "BLOCK"
  ) {
    return "blocked";
  }

  if (
    rawUpper === "REVIEW REQUIRED" ||
    rawUpper === "REVIEW" ||
    rawUpper === "PARTIAL" ||
    input.isPartial === true
  ) {
    return "warnings";
  }

  if (typeof input.findingsCount === "number" && input.findingsCount > 0) {
    return "warnings";
  }

  return "clean";
}

function getErrorStatus(err: unknown): number | undefined {
  if (!err || typeof err !== "object") return undefined;
  const obj = err as { status?: unknown; response?: { status?: unknown } };
  if (typeof obj.status === "number") return obj.status;
  if (typeof obj.response?.status === "number") return obj.response.status;
  return undefined;
}

function extractLabelName(entry: { name?: string | null } | string): string | null {
  if (typeof entry === "string") {
    const trimmed = entry.trim();
    return trimmed || null;
  }
  if (entry && typeof entry.name === "string") {
    const trimmed = entry.name.trim();
    return trimmed || null;
  }
  return null;
}

function isAlreadyExistsError(err: unknown): boolean {
  if (getErrorStatus(err) === 422) return true;
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return msg.includes("already_exists") || msg.includes("already exists");
}

async function ensureRepositoryLabel(
  issuesClient: StatusLabelsClient["rest"]["issues"],
  owner: string,
  repo: string,
  spec: PullRequestStatusLabelSpec,
): Promise<boolean> {
  if (typeof issuesClient.getLabel === "function") {
    try {
      await issuesClient.getLabel({ owner, repo, name: spec.name });
      return false;
    } catch (err) {
      const status = getErrorStatus(err);
      if (status !== undefined && status !== 404) {
        throw err;
      }
      if (status === undefined) {
        const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
        if (!msg.includes("not found") && !msg.includes("404")) {
          throw err;
        }
      }
    }
  }

  if (typeof issuesClient.createLabel !== "function") {
    return false;
  }

  try {
    await issuesClient.createLabel({
      owner,
      repo,
      name: spec.name,
      color: spec.color,
      description: spec.description,
    });
    return true;
  } catch (err) {
    if (isAlreadyExistsError(err)) {
      return false;
    }
    throw err;
  }
}

/**
 * Synchronizes the SecureFlow status label on a pull request (#2727).
 */
export async function syncPullRequestStatusLabels(
  params: SyncPullRequestStatusLabelsParams,
): Promise<SyncPullRequestStatusLabelsResult> {
  const { client, owner, repo, prNumber, decision, findingsCount, isPartial, config } = params;

  if (!config?.enabled) {
    return { action: "SKIPPED_NOT_ENABLED" };
  }

  if (!Number.isInteger(prNumber) || prNumber <= 0) {
    return { action: "SKIPPED_INVALID_PR" };
  }

  const issuesClient = client?.rest?.issues;
  if (!issuesClient || typeof issuesClient.addLabels !== "function") {
    return {
      action: "FAILED_GRACEFULLY",
      warning: "GitHub issues label API client is unavailable.",
    };
  }

  const definitions = resolveStatusLabelDefinitions(config);
  const targetKey = resolveScanStatusLabelKey({ decision, findingsCount, isPartial });
  const targetSpec = definitions[targetKey];
  const targetLower = targetSpec.name.toLowerCase();

  const managedLowerNames = new Set(
    (Object.values(definitions) as PullRequestStatusLabelSpec[]).map((d) => d.name.toLowerCase()),
  );

  try {
    let currentLabelNames: string[] = [];
    if (typeof issuesClient.listLabelsOnIssue === "function") {
      const listed = await issuesClient.listLabelsOnIssue({
        owner,
        repo,
        issue_number: prNumber,
        per_page: 100,
      });
      currentLabelNames = Array.isArray(listed?.data)
        ? listed.data.map(extractLabelName).filter((n): n is string => Boolean(n))
        : [];
    }

    let hasTargetLabel = false;
    const labelsToRemove: string[] = [];

    for (const existingName of currentLabelNames) {
      const lower = existingName.toLowerCase();
      if (lower === targetLower) {
        hasTargetLabel = true;
      } else if (managedLowerNames.has(lower)) {
        labelsToRemove.push(existingName);
      }
    }

    if (hasTargetLabel && labelsToRemove.length === 0) {
      return {
        action: "UNCHANGED",
        statusKey: targetKey,
        appliedLabel: targetSpec.name,
      };
    }

    let createdLabel: string | undefined;
    if (!hasTargetLabel) {
      const created = await ensureRepositoryLabel(issuesClient, owner, repo, targetSpec);
      if (created) {
        createdLabel = targetSpec.name;
      }

      await issuesClient.addLabels({
        owner,
        repo,
        issue_number: prNumber,
        labels: [targetSpec.name],
      });
    }

    const removedLabels: string[] = [];
    if (typeof issuesClient.removeLabel === "function") {
      for (const staleName of labelsToRemove) {
        try {
          await issuesClient.removeLabel({
            owner,
            repo,
            issue_number: prNumber,
            name: staleName,
          });
          removedLabels.push(staleName);
        } catch (removeErr) {
          if (getErrorStatus(removeErr) !== 404) {
            console.warn(
              `[PRStatusLabels] Failed to remove stale label '${staleName}' on ${owner}/${repo}#${prNumber}:`,
              removeErr,
            );
          }
        }
      }
    }

    return {
      action: removedLabels.length > 0 ? "SWAPPED" : "APPLIED",
      statusKey: targetKey,
      appliedLabel: targetSpec.name,
      ...(removedLabels.length > 0 ? { removedLabels } : {}),
      ...(createdLabel ? { createdLabel } : {}),
    };
  } catch (err) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    console.warn(
      `[PRStatusLabels] Missing permissions or API error while syncing labels on ${owner}/${repo}#${prNumber}: ${errorMsg}`,
    );
    return {
      action: "FAILED_GRACEFULLY",
      statusKey: targetKey,
      warning: errorMsg,
    };
  }
}
