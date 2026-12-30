export type AdvisoryEcosystem = "npm" | "pypi" | "maven" | "gem" | "cargo" | "go";

export interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
}

export interface OsvAffectedRangeSpec {
  type: "SEMVER" | "ECOSYSTEM" | "GIT" | string;
  events: readonly OsvRangeEvent[];
}

export interface OsvRangeMatchOutcome {
  affected: boolean;
  affectedRange: string | null;
  fixedVersion: string | null;
}

const VALID_ECOSYSTEM_NAMES: Record<string, AdvisoryEcosystem> = {
  npm: "npm",
  pypi: "pypi",
  maven: "maven",
  gem: "gem",
  rubygems: "gem",
  cargo: "cargo",
  "crates.io": "cargo",
  go: "go",
};

export function normalizeAdvisoryEcosystem(raw: string): AdvisoryEcosystem | null {
  return VALID_ECOSYSTEM_NAMES[raw.trim().toLowerCase()] ?? null;
}

/**
 * Normalizes package identifiers per ecosystem rules (e.g. PEP 503 for PyPI,
 * Cargo `-`/`_` equivalence, lowercase npm names).
 */
export function normalizeEcosystemPackageName(
  ecosystem: AdvisoryEcosystem | string,
  name: string,
): string {
  const eco = normalizeAdvisoryEcosystem(String(ecosystem)) ?? "npm";
  const trimmed = name.trim();
  switch (eco) {
    case "pypi":
      return trimmed.toLowerCase().replace(/[-_.]+/g, "-");
    case "cargo":
      return trimmed.toLowerCase().replace(/[-_]+/g, "-");
    case "npm":
    case "gem":
      return trimmed.toLowerCase();
    case "maven":
    case "go":
      return trimmed;
  }
}

function cleanRangePrefix(raw: string): string {
  return raw
    .trim()
    .replace(/^(?:===|==|>=|<=|~=|!=|[=^~<>])\s*/, "")
    .trim();
}

function compareBigIntStrings(a: string, b: string): number {
  const normA = a.replace(/^0+(?=\d)/, "") || "0";
  const normB = b.replace(/^0+(?=\d)/, "") || "0";
  if (normA.length !== normB.length) return normA.length < normB.length ? -1 : 1;
  if (normA === normB) return 0;
  return normA < normB ? -1 : 1;
}

// ── SemVer 2.0.0 (npm, crates.io/cargo, Go after v-strip) ───────────────

interface ParsedSemver {
  major: string;
  minor: string;
  patch: string;
  prerelease: string[];
}

function parseSemverLike(raw: string, stripLeadingV = true): ParsedSemver | null {
  let cleaned = cleanRangePrefix(raw).split("+")[0] ?? "";
  if (stripLeadingV) cleaned = cleaned.replace(/^v(?=\d)/i, "");
  const dashIdx = cleaned.indexOf("-");
  const corePart = dashIdx === -1 ? cleaned : cleaned.slice(0, dashIdx);
  const prePart = dashIdx === -1 ? "" : cleaned.slice(dashIdx + 1);

  const coreNums = corePart.split(".");
  if (coreNums.length === 0 || coreNums.some((part) => !/^\d+$/.test(part))) {
    return null;
  }

  return {
    major: coreNums[0] ?? "0",
    minor: coreNums[1] ?? "0",
    patch: coreNums[2] ?? "0",
    prerelease: prePart ? prePart.split(".").filter(Boolean) : [],
  };
}

function compareSemverPreId(a: string, b: string): number {
  const aNum = /^\d+$/.test(a);
  const bNum = /^\d+$/.test(b);
  if (aNum && bNum) return compareBigIntStrings(a, b);
  if (aNum && !bNum) return -1; // Numeric identifiers always have lower precedence
  if (!aNum && bNum) return 1;
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function compareSemver(aRaw: string, bRaw: string): number | null {
  const a = parseSemverLike(aRaw, true);
  const b = parseSemverLike(bRaw, true);
  if (!a || !b) return null;

  for (const pair of [
    [a.major, b.major],
    [a.minor, b.minor],
    [a.patch, b.patch],
  ] as const) {
    const c = compareBigIntStrings(pair[0], pair[1]);
    if (c !== 0) return c;
  }

  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1; // Release > pre-release
  if (b.prerelease.length === 0) return -1;

  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const idA = a.prerelease[i];
    const idB = b.prerelease[i];
    if (idA === undefined) return -1; // Smaller set of pre-release fields has lower precedence
    if (idB === undefined) return 1;
    const cmp = compareSemverPreId(idA, idB);
    if (cmp !== 0) return cmp;
  }
  return 0;
}

// ── PyPI PEP 440 ────────────────────────────────────────────────────────

interface ParsedPep440 {
  epoch: string;
  release: string[];
  pre: { tag: "a" | "b" | "rc"; num: string } | null;
  post: string | null;
  dev: string | null;
}

const PEP440_PATTERN =
  /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|rc|c)[-_.]?(\d*))?(?:[-_.]?(?:post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+[a-z0-9._-]+)?$/i;

function normalizePep440PreTag(raw?: string): "a" | "b" | "rc" | null {
  if (!raw) return null;
  const lower = raw.toLowerCase();
  if (lower === "a" || lower === "alpha") return "a";
  if (lower === "b" || lower === "beta") return "b";
  return "rc";
}

function parsePep440(raw: string): ParsedPep440 | null {
  const cleaned = cleanRangePrefix(raw);
  const m = cleaned.match(PEP440_PATTERN);
  if (!m?.[2]) return null;

  const preTag = normalizePep440PreTag(m[3]);
  const hasPost = /(?:^|[-_.])(?:post|rev|r)(?:[-_.]?\d+)?/i.test(cleaned.split("+")[0] ?? "");
  const hasDev = /(?:^|[-_.])dev(?:[-_.]?\d+)?/i.test(cleaned.split("+")[0] ?? "");

  return {
    epoch: m[1] ?? "0",
    release: m[2].split("."),
    pre: preTag ? { tag: preTag, num: m[4] || "0" } : null,
    post: hasPost ? m[5] || "0" : null,
    dev: hasDev ? m[6] || "0" : null,
  };
}

function comparePep440(aRaw: string, bRaw: string): number | null {
  const a = parsePep440(aRaw);
  const b = parsePep440(bRaw);
  if (!a || !b) return null;

  const epochCmp = compareBigIntStrings(a.epoch, b.epoch);
  if (epochCmp !== 0) return epochCmp;

  const relLen = Math.max(a.release.length, b.release.length);
  for (let i = 0; i < relLen; i += 1) {
    const cmp = compareBigIntStrings(a.release[i] ?? "0", b.release[i] ?? "0");
    if (cmp !== 0) return cmp;
  }

  // PEP 440 phase ordering for equal epoch+release:
  // .dev (0) < a/b/rc (1) < final (2) < .post.dev (3) < .post (4)
  const phase = (v: ParsedPep440): number => {
    if (v.post !== null) return v.dev !== null ? 3 : 4;
    if (v.pre !== null) return 1;
    if (v.dev !== null) return 0;
    return 2;
  };
  const phaseA = phase(a);
  const phaseB = phase(b);
  if (phaseA !== phaseB) return phaseA < phaseB ? -1 : 1;

  if (phaseA === 1 && a.pre && b.pre) {
    const preOrder = { a: 0, b: 1, rc: 2 } as const;
    if (preOrder[a.pre.tag] !== preOrder[b.pre.tag]) {
      return preOrder[a.pre.tag] < preOrder[b.pre.tag] ? -1 : 1;
    }
    const preNumCmp = compareBigIntStrings(a.pre.num, b.pre.num);
    if (preNumCmp !== 0) return preNumCmp;
    if ((a.dev !== null) !== (b.dev !== null)) return a.dev !== null ? -1 : 1;
    if (a.dev !== null && b.dev !== null) return compareBigIntStrings(a.dev, b.dev);
    return 0;
  }

  if ((phaseA === 3 || phaseA === 4) && a.post !== null && b.post !== null) {
    const postCmp = compareBigIntStrings(a.post, b.post);
    if (postCmp !== 0) return postCmp;
    if (a.dev !== null && b.dev !== null) return compareBigIntStrings(a.dev, b.dev);
    return 0;
  }

  if (phaseA === 0 && a.dev !== null && b.dev !== null) {
    return compareBigIntStrings(a.dev, b.dev);
  }

  return 0;
}

// ── Maven ComparableVersion-style ordering ──────────────────────────────

const MAVEN_QUALIFIER_RANK: Record<string, number> = {
  alpha: -5,
  a: -5,
  beta: -4,
  b: -4,
  milestone: -3,
  m: -3,
  rc: -2,
  cr: -2,
  snapshot: -1,
  ga: 0,
  final: 0,
  release: 0,
  "": 0,
  sp: 1,
};

type MavenItem = { kind: "num"; value: string } | { kind: "str"; value: string };

function tokenizeMaven(raw: string): MavenItem[] {
  const cleaned = cleanRangePrefix(raw).toLowerCase();
  const tokens: MavenItem[] = [];
  for (const part of cleaned.match(/\d+|[a-z]+/g) ?? []) {
    if (/^\d+$/.test(part)) {
      tokens.push({ kind: "num", value: part.replace(/^0+(?=\d)/, "") || "0" });
    } else {
      const normalized = part === "ga" || part === "final" || part === "release" ? "" : part;
      if (normalized) tokens.push({ kind: "str", value: normalized });
    }
  }
  while (tokens.length > 0) {
    const last = tokens[tokens.length - 1]!;
    if (last.kind === "num" && last.value === "0") {
      tokens.pop();
    } else {
      break;
    }
  }
  return tokens;
}

function compareMaven(aRaw: string, bRaw: string): number {
  const a = tokenizeMaven(aRaw);
  const b = tokenizeMaven(bRaw);
  const len = Math.max(a.length, b.length);

  for (let i = 0; i < len; i += 1) {
    const left = a[i];
    const right = b[i];
    if (!left && !right) continue;
    if (!left) {
      if (right!.kind === "num" && right!.value === "0") continue;
      return right!.kind === "num" ? -1 : (MAVEN_QUALIFIER_RANK[right!.value] ?? 2) > 0 ? -1 : 1;
    }
    if (!right) {
      if (left.kind === "num" && left.value === "0") continue;
      return left.kind === "num" ? 1 : (MAVEN_QUALIFIER_RANK[left.value] ?? 2) > 0 ? 1 : -1;
    }
    if (left.kind === "num" && right.kind === "num") {
      const c = compareBigIntStrings(left.value, right.value);
      if (c !== 0) return c;
    } else if (left.kind === "str" && right.kind === "str") {
      const rankL = MAVEN_QUALIFIER_RANK[left.value] ?? 2;
      const rankR = MAVEN_QUALIFIER_RANK[right.value] ?? 2;
      if (rankL !== rankR) return rankL < rankR ? -1 : 1;
      if (left.value !== right.value) return left.value < right.value ? -1 : 1;
    } else {
      // Numbers sort after qualifiers except `sp` in Maven; for alpha/beta/rc/snapshot vs numeric release segment
      return left.kind === "num" ? 1 : -1;
    }
  }
  return 0;
}

// ── RubyGems Gem::Version ───────────────────────────────────────────────

function tokenizeGemVersion(raw: string): Array<string | number> {
  const parts = cleanRangePrefix(raw)
    .toLowerCase()
    .split(".")
    .flatMap((seg) => seg.match(/\d+|[a-z]+/g) ?? []);
  const canonical: Array<string | number> = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : p));
  // Strip trailing zeros before first letter (Gem::Version::canonical_segments)
  const firstLetter = canonical.findIndex((s) => typeof s === "string");
  const numericSlice = firstLetter === -1 ? canonical : canonical.slice(0, firstLetter);
  while (numericSlice.length > 1 && numericSlice[numericSlice.length - 1] === 0) {
    numericSlice.pop();
  }
  return firstLetter === -1 ? numericSlice : [...numericSlice, ...canonical.slice(firstLetter)];
}

function compareGemVersion(aRaw: string, bRaw: string): number {
  const a = tokenizeGemVersion(aRaw);
  const b = tokenizeGemVersion(bRaw);
  const limit = Math.max(a.length, b.length);
  for (let i = 0; i < limit; i += 1) {
    const segA = a[i] ?? 0;
    const segB = b[i] ?? 0;
    if (segA === segB) continue;
    if (typeof segA === "number" && typeof segB === "number") {
      return segA < segB ? -1 : 1;
    }
    if (typeof segA === "string" && typeof segB === "string") {
      return segA < segB ? -1 : 1;
    }
    // Gem::Version: numeric segment > string prerelease segment (even when padding 0)
    return typeof segA === "number" ? 1 : -1;
  }
  return 0;
}

/**
 * Compares two versions strictly using the target ecosystem's ordering specification.
 * Returns `< 0` if `a < b`, `0` if equal, `> 0` if `a > b`.
 */
export function compareEcosystemVersions(
  ecosystem: AdvisoryEcosystem | string,
  a: string,
  b: string,
): number {
  const eco = normalizeAdvisoryEcosystem(String(ecosystem)) ?? "npm";
  switch (eco) {
    case "npm":
    case "cargo":
    case "go": {
      const cmp = compareSemver(a, b);
      if (cmp !== null) return cmp;
      return compareMaven(a, b);
    }
    case "pypi": {
      const cmp = comparePep440(a, b);
      if (cmp !== null) return cmp;
      return compareMaven(a, b);
    }
    case "maven":
      return compareMaven(a, b);
    case "gem":
      return compareGemVersion(a, b);
  }
}

interface RangeInterval {
  introduced: string;
  fixed: string | null;
  lastAffected: string | null;
}

function buildRangeIntervals(range: OsvAffectedRangeSpec): RangeInterval[] {
  const intervals: RangeInterval[] = [];
  let introducedOpen: string | null = null;

  for (const ev of range.events ?? []) {
    if (ev.introduced !== undefined) {
      if (introducedOpen !== null) {
        intervals.push({ introduced: introducedOpen, fixed: null, lastAffected: null });
      }
      introducedOpen = ev.introduced;
    } else if (ev.fixed !== undefined) {
      intervals.push({
        introduced: introducedOpen ?? "0",
        fixed: ev.fixed,
        lastAffected: null,
      });
      introducedOpen = null;
    } else if (ev.last_affected !== undefined) {
      intervals.push({
        introduced: introducedOpen ?? "0",
        fixed: null,
        lastAffected: ev.last_affected,
      });
      introducedOpen = null;
    }
  }

  if (introducedOpen !== null) {
    intervals.push({ introduced: introducedOpen, fixed: null, lastAffected: null });
  }
  return intervals;
}

function formatInterval(interval: RangeInterval): string {
  const lower = interval.introduced === "0" ? ">=0" : `>=${interval.introduced}`;
  if (interval.fixed !== null) return `${lower} <${interval.fixed}`;
  if (interval.lastAffected !== null) return `${lower} <=${interval.lastAffected}`;
  return lower;
}

function intervalContains(
  ecosystem: AdvisoryEcosystem,
  version: string,
  interval: RangeInterval,
): boolean {
  if (
    interval.introduced !== "0" &&
    compareEcosystemVersions(ecosystem, version, interval.introduced) < 0
  ) {
    return false;
  }
  if (interval.fixed !== null) {
    return compareEcosystemVersions(ecosystem, version, interval.fixed) < 0;
  }
  if (interval.lastAffected !== null) {
    return compareEcosystemVersions(ecosystem, version, interval.lastAffected) <= 0;
  }
  return true;
}

/**
 * Evaluates whether `installedVersion` falls inside any OSV `ranges` entry using
 * the ecosystem's version comparator, returning formatted affected range & fix metadata.
 */
export function isVersionInOsvRanges(
  ecosystem: AdvisoryEcosystem | string,
  installedVersion: string,
  ranges: readonly OsvAffectedRangeSpec[],
): OsvRangeMatchOutcome {
  const eco = normalizeAdvisoryEcosystem(String(ecosystem));
  const cleanVersion = installedVersion.trim();
  if (!eco || !cleanVersion || cleanVersion === "unknown") {
    return { affected: false, affectedRange: null, fixedVersion: null };
  }

  const allIntervals = ranges
    .filter((r) => r.type !== "GIT")
    .flatMap((r) => buildRangeIntervals(r));

  if (allIntervals.length === 0) {
    return { affected: false, affectedRange: null, fixedVersion: null };
  }

  const matchingIntervals = allIntervals.filter((interval) =>
    intervalContains(eco, cleanVersion, interval),
  );
  if (matchingIntervals.length === 0) {
    return { affected: false, affectedRange: null, fixedVersion: null };
  }

  const fixes = matchingIntervals
    .map((i) => i.fixed)
    .filter((f): f is string => Boolean(f))
    .sort((a, b) => compareEcosystemVersions(eco, a, b));

  const fallbackUpgradeFixes = allIntervals
    .map((i) => i.fixed)
    .filter((f): f is string => Boolean(f && compareEcosystemVersions(eco, f, cleanVersion) > 0))
    .sort((a, b) => compareEcosystemVersions(eco, a, b));

  return {
    affected: true,
    affectedRange: matchingIntervals.map(formatInterval).join(" || "),
    fixedVersion: fixes[0] ?? fallbackUpgradeFixes[0] ?? null,
  };
}
