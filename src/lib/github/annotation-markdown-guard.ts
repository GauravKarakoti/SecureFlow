export const GITHUB_STICKY_MARKER = "<!-- secureflow-sticky -->";
export const GITHUB_MAX_COMMENT_CHARS = 65_535;

export interface StickyCommentSanitizeResult {
  body: string;
  markerCountRemoved: number;
  truncated: boolean;
}

export function stripSpoofedStickyMarkers(markdown: string): {
  cleaned: string;
  removedCount: number;
} {
  let removedCount = 0;
  const cleaned = markdown.replace(/<!--\s*secureflow-sticky[^>]*-->/gi, () => {
    removedCount += 1;
    return "";
  });
  return { cleaned, removedCount };
}

export function enforceGithubCommentCharBudget(
  body: string,
  maxChars: number = GITHUB_MAX_COMMENT_CHARS,
): { body: string; truncated: boolean } {
  const safeMax = Math.max(64, maxChars);
  if (body.length <= safeMax) {
    return { body, truncated: false };
  }
  const suffix = "\n\n*...comment truncated to fit GitHub 65,535-character limit.*";
  const budget = Math.max(0, safeMax - suffix.length);
  return {
    body: `${body.slice(0, budget)}${suffix}`,
    truncated: true,
  };
}
