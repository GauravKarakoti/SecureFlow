export type UpgradeRiskTier = "PATCH" | "MINOR" | "MAJOR" | "NONE";

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

export interface UpgradeAdvice {
  currentVersion: string;
  targetVersion: string | null;
  riskTier: UpgradeRiskTier;
  breakingChangeLikely: boolean;
}

const SEMVER_RE = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

export function parseSemver(raw: string): ParsedSemver | null {
  if (!raw || typeof raw !== "string") return null;
  const match = SEMVER_RE.exec(raw.trim());
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: match[2] !== undefined ? Number(match[2]) : 0,
    patch: match[3] !== undefined ? Number(match[3]) : 0,
    prerelease: match[4] ? match[4].split(".") : [],
  };
}

function comparePrerelease(a: readonly string[], b: readonly string[]): number {
  if (a.length === 0 && b.length === 0) return 0;
  if (a.length === 0) return 1;
  if (b.length === 0) return -1;

  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const segA = a[i];
    const segB = b[i];
    if (segA === undefined) return -1;
    if (segB === undefined) return 1;
    if (segA === segB) continue;

    const numA = /^\d+$/.test(segA) ? Number(segA) : null;
    const numB = /^\d+$/.test(segB) ? Number(segB) : null;
    if (numA !== null && numB !== null) return numA < numB ? -1 : 1;
    if (numA !== null) return -1;
    if (numB !== null) return 1;
    return segA < segB ? -1 : 1;
  }
  return 0;
}

export function compareSemver(aRaw: string | ParsedSemver, bRaw: string | ParsedSemver): number {
  const a = typeof aRaw === "string" ? parseSemver(aRaw) : aRaw;
  const b = typeof bRaw === "string" ? parseSemver(bRaw) : bRaw;
  if (!a || !b) return 0;

  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  return comparePrerelease(a.prerelease, b.prerelease);
}

function matchesComparator(ver: ParsedSemver, token: string): boolean {
  const trimmed = token.trim();
  if (!trimmed || trimmed === "*") return true;

  if (trimmed.startsWith("^")) {
    const base = parseSemver(trimmed.slice(1));
    if (!base || compareSemver(ver, base) < 0) return false;
    if (base.major > 0) {
      return ver.major === base.major;
    }
    if (base.minor > 0) {
      return ver.major === 0 && ver.minor === base.minor;
    }
    return ver.major === 0 && ver.minor === 0 && ver.patch === base.patch;
  }

  if (trimmed.startsWith("~")) {
    const base = parseSemver(trimmed.slice(1));
    if (!base || compareSemver(ver, base) < 0) return false;
    return ver.major === base.major && ver.minor === base.minor;
  }

  const opMatch = /^(>=|<=|>|<|=)?\s*(.+)$/.exec(trimmed);
  if (!opMatch) return false;
  const op = opMatch[1] || "=";
  const target = parseSemver(opMatch[2]!);
  if (!target) return false;

  const cmp = compareSemver(ver, target);
  switch (op) {
    case ">=":
      return cmp >= 0;
    case "<=":
      return cmp <= 0;
    case ">":
      return cmp > 0;
    case "<":
      return cmp < 0;
    default:
      return cmp === 0;
  }
}

function matchesConjunction(ver: ParsedSemver, clause: string): boolean {
  const hyphen = clause.trim().match(/^(.+?)\s+-\s+(.+)$/);
  if (hyphen) {
    return (
      matchesComparator(ver, `>=${hyphen[1]!.trim()}`) &&
      matchesComparator(ver, `<=${hyphen[2]!.trim()}`)
    );
  }
  const tokens = clause.trim().split(/\s+/).filter(Boolean);
  return tokens.every((t) => matchesComparator(ver, t));
}

export function satisfiesSemverRange(version: string, rangeExpr: string): boolean {
  const ver = parseSemver(version);
  if (!ver) return false;
  const clauses = rangeExpr
    .split("||")
    .map((c) => c.trim())
    .filter(Boolean);
  if (clauses.length === 0) return false;
  return clauses.some((c) => matchesConjunction(ver, c));
}

export function adviseDependencyUpgrade(
  currentVersion: string,
  candidateFixedVersions: readonly string[],
): UpgradeAdvice {
  const current = parseSemver(currentVersion);
  if (!current) {
    return {
      currentVersion,
      targetVersion: candidateFixedVersions[0] ?? null,
      riskTier: "NONE",
      breakingChangeLikely: false,
    };
  }

  const validUpgrades = candidateFixedVersions
    .map((raw) => ({ raw, parsed: parseSemver(raw) }))
    .filter((x): x is { raw: string; parsed: ParsedSemver } => x.parsed !== null)
    .filter((x) => compareSemver(x.parsed, current) >= 0)
    .sort((a, b) => compareSemver(a.parsed, b.parsed));

  const best = validUpgrades[0];
  if (!best) {
    return {
      currentVersion,
      targetVersion: null,
      riskTier: "NONE",
      breakingChangeLikely: false,
    };
  }

  let riskTier: UpgradeRiskTier = "NONE";
  if (best.parsed.major > current.major) {
    riskTier = "MAJOR";
  } else if (best.parsed.minor > current.minor) {
    riskTier = "MINOR";
  } else if (best.parsed.patch > current.patch || compareSemver(best.parsed, current) > 0) {
    riskTier = "PATCH";
  }

  return {
    currentVersion,
    targetVersion: best.raw,
    riskTier,
    breakingChangeLikely: riskTier === "MAJOR",
  };
}
