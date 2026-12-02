export const DEFAULT_SKIP_LABEL = "skip-secureflow";

export type PullRequestLabelLike = string | { name?: unknown } | null | undefined;

/**
 * Returns the matched skip label name when label-based PR skipping is enabled
 * and the PR carries a matching label (defaults to `skip-secureflow`, #2369).
 */
export function findMatchingSkipLabel(
  labels: readonly PullRequestLabelLike[] | null | undefined,
  options?: {
    enabled?: boolean | null;
    skipLabels?: readonly string[] | null;
    repoSkipLabel?: string | null;
  },
): string | null {
  if (options?.enabled === false) {
    return null;
  }
  if (!Array.isArray(labels) || labels.length === 0) {
    return null;
  }

  const targets = new Set<string>();
  const repoLabel = options?.repoSkipLabel?.trim();
  if (repoLabel) {
    targets.add(repoLabel.toLowerCase());
  }
  if (Array.isArray(options?.skipLabels)) {
    for (const lbl of options.skipLabels) {
      if (typeof lbl === "string" && lbl.trim()) {
        targets.add(lbl.trim().toLowerCase());
      }
    }
  }
  if (targets.size === 0) {
    targets.add(DEFAULT_SKIP_LABEL);
  }

  for (const label of labels) {
    const rawName =
      typeof label === "string"
        ? label
        : label && typeof label === "object" && typeof label.name === "string"
          ? label.name
          : null;
    if (!rawName) continue;
    const normalized = rawName.trim().toLowerCase();
    if (normalized && targets.has(normalized)) {
      return rawName.trim();
    }
  }

  return null;
}