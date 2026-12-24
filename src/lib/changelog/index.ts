import rawChangelogEntries from "@/data/changelog.json";

export type ChangelogCategory = "feature" | "rule" | "security" | "improvement" | "fix";

export interface ChangelogEntry {
  id: string;
  version: string;
  date: string;
  title: string;
  summary: string;
  category: ChangelogCategory;
  highlights?: string[];
  docsUrl: string;
  docsLabel?: string;
}

export interface WhatsNewState {
  latestVersion: string;
  lastSeenVersion: string | null;
  unreadEntries: ChangelogEntry[];
  unreadCount: number;
  hasUnread: boolean;
  shouldInitializeBaseline: boolean;
}

const VALID_CATEGORIES = new Set<ChangelogCategory>([
  "feature",
  "rule",
  "security",
  "improvement",
  "fix",
]);

const SEMVER_PATTERN = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

function parseSemver(version: string): ParsedSemver | null {
  if (typeof version !== "string") return null;
  const match = version.trim().match(SEMVER_PATTERN);
  if (!match) return null;
  return {
    major: Number.parseInt(match[1], 10),
    minor: Number.parseInt(match[2], 10),
    patch: Number.parseInt(match[3], 10),
    prerelease: match[4] ? match[4].split(".") : [],
  };
}

export function isValidSemver(version: unknown): version is string {
  return typeof version === "string" && parseSemver(version) !== null;
}

/**
 * Strips leading `v`/`V` and build metadata for canonical semver storage.
 */
export function normalizeVersion(version: string): string {
  const trimmed = version.trim().replace(/^v/i, "");
  return trimmed.split("+")[0] ?? trimmed;
}

/**
 * Standard semver comparison returning `1` if `a > b`, `-1` if `a < b`, or `0` if equal.
 */
export function compareVersions(a: string, b: string): number {
  const parsedA = parseSemver(a);
  const parsedB = parseSemver(b);
  if (!parsedA && !parsedB) return 0;
  if (!parsedA) return -1;
  if (!parsedB) return 1;

  if (parsedA.major !== parsedB.major) {
    return parsedA.major > parsedB.major ? 1 : -1;
  }
  if (parsedA.minor !== parsedB.minor) {
    return parsedA.minor > parsedB.minor ? 1 : -1;
  }
  if (parsedA.patch !== parsedB.patch) {
    return parsedA.patch > parsedB.patch ? 1 : -1;
  }

  const preA = parsedA.prerelease;
  const preB = parsedB.prerelease;
  if (preA.length === 0 && preB.length === 0) return 0;
  if (preA.length === 0) return 1;
  if (preB.length === 0) return -1;

  const len = Math.max(preA.length, preB.length);
  for (let i = 0; i < len; i++) {
    const idA = preA[i];
    const idB = preB[i];
    if (idA === undefined) return -1;
    if (idB === undefined) return 1;
    const isNumA = /^\d+$/.test(idA);
    const isNumB = /^\d+$/.test(idB);
    if (isNumA && isNumB) {
      const nA = Number.parseInt(idA, 10);
      const nB = Number.parseInt(idB, 10);
      if (nA !== nB) return nA > nB ? 1 : -1;
    } else if (isNumA !== isNumB) {
      return isNumA ? -1 : 1;
    } else if (idA !== idB) {
      return idA > idB ? 1 : -1;
    }
  }
  return 0;
}

function isSafeDocsUrl(url: string): boolean {
  const trimmed = url.trim();
  if (trimmed.startsWith("/")) return !trimmed.startsWith("//");
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function sanitizeChangelogEntry(raw: unknown): ChangelogEntry | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;

  if (
    typeof obj.id !== "string" ||
    !obj.id.trim() ||
    !isValidSemver(obj.version) ||
    typeof obj.date !== "string" ||
    !obj.date.trim() ||
    typeof obj.title !== "string" ||
    !obj.title.trim() ||
    typeof obj.summary !== "string" ||
    !obj.summary.trim() ||
    typeof obj.docsUrl !== "string" ||
    !isSafeDocsUrl(obj.docsUrl)
  ) {
    return null;
  }

  const category = VALID_CATEGORIES.has(obj.category as ChangelogCategory)
    ? (obj.category as ChangelogCategory)
    : "improvement";

  const highlights = Array.isArray(obj.highlights)
    ? obj.highlights.filter(
        (item): item is string => typeof item === "string" && item.trim().length > 0,
      )
    : undefined;

  return {
    id: obj.id.trim(),
    version: normalizeVersion(obj.version),
    date: obj.date.trim(),
    title: obj.title.trim(),
    summary: obj.summary.trim(),
    category,
    ...(highlights && highlights.length > 0 ? { highlights } : {}),
    docsUrl: obj.docsUrl.trim(),
    ...(typeof obj.docsLabel === "string" && obj.docsLabel.trim()
      ? { docsLabel: obj.docsLabel.trim() }
      : {}),
  };
}

/**
 * Loads and returns all valid changelog entries sorted newest-first by version and date.
 */
export function getChangelogEntries(raw: unknown = rawChangelogEntries): ChangelogEntry[] {
  if (!Array.isArray(raw)) return [];
  const entries = raw
    .map(sanitizeChangelogEntry)
    .filter((entry): entry is ChangelogEntry => entry !== null);

  return entries.sort((a, b) => {
    const verDiff = compareVersions(b.version, a.version);
    if (verDiff !== 0) return verDiff;
    return b.date.localeCompare(a.date);
  });
}

/**
 * Returns the latest version string recorded in the changelog data file.
 */
export function getLatestChangelogVersion(
  entries: ChangelogEntry[] = getChangelogEntries(),
): string {
  return entries[0]?.version ?? "0.0.0";
}

/**
 * Returns changelog entries strictly newer than `lastSeenVersion`.
 * When `lastSeenVersion` is missing or invalid, returns an empty list so new
 * or uninitialized users are not shown an unprompted changelog popup on first login.
 */
export function getEntriesNewerThan(
  lastSeenVersion: string | null | undefined,
  entries: ChangelogEntry[] = getChangelogEntries(),
): ChangelogEntry[] {
  if (!lastSeenVersion || !isValidSemver(lastSeenVersion)) {
    return [];
  }
  const normalized = normalizeVersion(lastSeenVersion);
  return entries.filter((entry) => compareVersions(entry.version, normalized) > 0);
}

/**
 * Computes the complete What's New state for a user.
 *
 * New users (either `isNewUser: true` or `lastSeenVersion: null`) do NOT receive
 * an unread panel on first login; instead `shouldInitializeBaseline` signals the
 * server to record `latestVersion` as their starting baseline for future releases.
 */
export function resolveWhatsNewState(
  input: {
    lastSeenVersion?: string | null;
    isNewUser?: boolean;
  },
  entries: ChangelogEntry[] = getChangelogEntries(),
): WhatsNewState {
  const latestVersion = getLatestChangelogVersion(entries);
  const rawLastSeen =
    input.lastSeenVersion && isValidSemver(input.lastSeenVersion)
      ? normalizeVersion(input.lastSeenVersion)
      : null;

  if (input.isNewUser || rawLastSeen === null) {
    return {
      latestVersion,
      lastSeenVersion: rawLastSeen ?? latestVersion,
      unreadEntries: [],
      unreadCount: 0,
      hasUnread: false,
      shouldInitializeBaseline: rawLastSeen === null,
    };
  }

  const unreadEntries = getEntriesNewerThan(rawLastSeen, entries);
  return {
    latestVersion,
    lastSeenVersion: rawLastSeen,
    unreadEntries,
    unreadCount: unreadEntries.length,
    hasUnread: unreadEntries.length > 0,
    shouldInitializeBaseline: false,
  };
}
