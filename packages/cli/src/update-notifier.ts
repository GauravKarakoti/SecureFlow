import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const CLI_PACKAGE_NAME = "secureflow-cli";
export const DEFAULT_UPDATE_REGISTRY_URL = `https://registry.npmjs.org/${CLI_PACKAGE_NAME}/latest`;
export const UPDATE_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const DEFAULT_UPDATE_TIMEOUT_MS = 1500;

export interface UpdateCheckCache {
  lastCheckedAt: number;
  latestVersion: string;
  lastNotifiedAt?: number;
  lastNotifiedVersion?: string;
}

export interface UpdateCheckOptions {
  currentVersion: string;
  cachePath?: string;
  registryUrl?: string;
  now?: number;
  timeoutMs?: number;
  env?: Readonly<Record<string, string | undefined>>;
  fetchFn?: typeof fetch;
}

export interface UpdateCheckResult {
  checked: boolean;
  skippedReason?: "opt_out" | "ci" | "cached_recent" | "network_error";
  updateAvailable: boolean;
  latestVersion?: string;
  notice?: string;
}

const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

const CI_ENV_VARS = [
  "CI",
  "CONTINUOUS_INTEGRATION",
  "GITHUB_ACTIONS",
  "GITLAB_CI",
  "CIRCLECI",
  "TRAVIS",
  "BUILDKITE",
  "TF_BUILD",
  "JENKINS_URL",
  "BITBUCKET_COMMIT",
  "HEROKU_TEST_RUN_ID",
] as const;

function isTruthyEnv(value: string | undefined): boolean {
  if (!value) return false;
  const normalized = value.trim().toLowerCase();
  return normalized === "1" || normalized === "true" || normalized === "yes" || normalized === "on";
}

function isFalsyEnv(value: string | undefined): boolean {
  if (!value) return false;
  const normalized = value.trim().toLowerCase();
  return (
    normalized === "0" || normalized === "false" || normalized === "no" || normalized === "off"
  );
}

/**
 * Returns `true` when running inside a CI environment where update checks
 * should be skipped by default.
 */
export function isCiEnvironment(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  return CI_ENV_VARS.some((name) => {
    const val = env[name];
    if (!val) return false;
    return !isFalsyEnv(val);
  });
}

/**
 * Returns `true` when the user opted out of CLI update checks via environment variables.
 */
export function isUpdateCheckOptedOut(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  if (isTruthyEnv(env.SECUREFLOW_NO_UPDATE_CHECK) || isTruthyEnv(env.NO_UPDATE_NOTIFIER)) {
    return true;
  }
  if (isFalsyEnv(env.SECUREFLOW_UPDATE_NOTIFIER)) {
    return true;
  }
  return false;
}

export function resolveUpdateCachePath(
  env: Readonly<Record<string, string | undefined>> = process.env,
): string {
  const override = env.SECUREFLOW_UPDATE_CACHE_FILE?.trim();
  if (override) {
    return override;
  }
  const homeDir = env.HOME?.trim() || env.USERPROFILE?.trim() || os.homedir() || os.tmpdir();
  return path.join(homeDir, ".secureflow", "update-check.json");
}

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

function parseSemver(version: string): ParsedSemver | null {
  const match = version.trim().match(SEMVER_RE);
  if (!match) return null;
  return {
    major: Number.parseInt(match[1]!, 10),
    minor: Number.parseInt(match[2]!, 10),
    patch: Number.parseInt(match[3]!, 10),
    prerelease: match[4] ? match[4].split(".") : [],
  };
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;

  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;

  if (pa.prerelease.length === 0 && pb.prerelease.length === 0) return 0;
  if (pa.prerelease.length === 0) return 1;
  if (pb.prerelease.length === 0) return -1;

  const len = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < len; i++) {
    const segA = pa.prerelease[i];
    const segB = pb.prerelease[i];
    if (segA === undefined) return -1;
    if (segB === undefined) return 1;
    const numA = /^\d+$/.test(segA);
    const numB = /^\d+$/.test(segB);
    if (numA && numB) {
      const diff = Number.parseInt(segA, 10) - Number.parseInt(segB, 10);
      if (diff !== 0) return diff > 0 ? 1 : -1;
    } else if (numA !== numB) {
      return numA ? -1 : 1;
    } else if (segA !== segB) {
      return segA > segB ? 1 : -1;
    }
  }
  return 0;
}

function normalizeSemver(version: string): string {
  return version.trim().replace(/^v/i, "").split("+")[0] ?? version.trim();
}

export function isNewerVersion(latestVersion: string, currentVersion: string): boolean {
  const parsedLatest = parseSemver(latestVersion);
  const parsedCurrent = parseSemver(currentVersion);
  if (!parsedLatest || !parsedCurrent) return false;
  if (parsedLatest.prerelease.length > 0 && parsedCurrent.prerelease.length === 0) {
    return false;
  }
  return compareSemver(latestVersion, currentVersion) > 0;
}

export function formatCliUpdateNotice(currentVersion: string, latestVersion: string): string {
  const cur = normalizeSemver(currentVersion);
  const next = normalizeSemver(latestVersion);
  return `Update available: ${CLI_PACKAGE_NAME} ${cur} -> ${next}. Run: npm install -g ${CLI_PACKAGE_NAME}@latest`;
}

function readUpdateCache(cachePath: string): UpdateCheckCache | null {
  try {
    if (!fs.existsSync(cachePath)) return null;
    const raw = fs.readFileSync(cachePath, "utf8");
    const parsed = JSON.parse(raw) as Partial<UpdateCheckCache>;
    if (
      typeof parsed?.lastCheckedAt === "number" &&
      Number.isFinite(parsed.lastCheckedAt) &&
      typeof parsed.latestVersion === "string" &&
      parseSemver(parsed.latestVersion) !== null
    ) {
      return {
        lastCheckedAt: parsed.lastCheckedAt,
        latestVersion: normalizeSemver(parsed.latestVersion),
        ...(typeof parsed.lastNotifiedAt === "number" && Number.isFinite(parsed.lastNotifiedAt)
          ? { lastNotifiedAt: parsed.lastNotifiedAt }
          : {}),
        ...(typeof parsed.lastNotifiedVersion === "string"
          ? { lastNotifiedVersion: parsed.lastNotifiedVersion }
          : {}),
      };
    }
    return null;
  } catch {
    return null;
  }
}

function writeUpdateCache(cachePath: string, data: UpdateCheckCache): void {
  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    fs.writeFileSync(cachePath, JSON.stringify(data, null, 2), "utf8");
  } catch {
    // Non-fatal: cache write errors must never fail a scan
  }
}

/**
 * Checks for a newer `secureflow-cli` release at most once every 24 hours,
 * caches both the lookup and notice timestamp, skips network requests in CI
 * or when opted out, and fails silently on any network or I/O error (#3078).
 */
export async function checkForCliUpdate(options: UpdateCheckOptions): Promise<UpdateCheckResult> {
  const env = options.env ?? process.env;

  if (isUpdateCheckOptedOut(env)) {
    return { checked: false, skippedReason: "opt_out", updateAvailable: false };
  }

  if (isCiEnvironment(env)) {
    return { checked: false, skippedReason: "ci", updateAvailable: false };
  }

  const currentParsed = parseSemver(options.currentVersion);
  if (!currentParsed || normalizeSemver(options.currentVersion) === "0.0.0-dev") {
    return { checked: false, updateAvailable: false };
  }

  const now = options.now ?? Date.now();
  const cachePath = options.cachePath ?? resolveUpdateCachePath(env);
  const existingCache = readUpdateCache(cachePath);

  let checked = false;
  let latestVersion = existingCache?.latestVersion;
  let nextCache: UpdateCheckCache | null = existingCache ? { ...existingCache } : null;

  const isCacheFresh =
    existingCache !== null && now - existingCache.lastCheckedAt < UPDATE_CHECK_INTERVAL_MS;

  if (!isCacheFresh) {
    const fetchFn = options.fetchFn ?? globalThis.fetch;
    if (typeof fetchFn !== "function") {
      return { checked: false, skippedReason: "network_error", updateAvailable: false };
    }

    const controller = new AbortController();
    const timeoutMs = options.timeoutMs ?? DEFAULT_UPDATE_TIMEOUT_MS;
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    if (typeof timer === "object" && typeof timer.unref === "function") {
      timer.unref();
    }

    try {
      const registryUrl =
        options.registryUrl ??
        env.SECUREFLOW_UPDATE_REGISTRY_URL?.trim() ??
        DEFAULT_UPDATE_REGISTRY_URL;
      const response = await fetchFn(registryUrl, {
        method: "GET",
        headers: { accept: "application/json" },
        signal: controller.signal,
      });

      if (!response.ok) {
        return { checked: false, skippedReason: "network_error", updateAvailable: false };
      }

      const payload = (await response.json()) as { version?: unknown } | null;
      if (!payload || typeof payload.version !== "string" || !parseSemver(payload.version)) {
        return { checked: false, skippedReason: "network_error", updateAvailable: false };
      }

      checked = true;
      latestVersion = normalizeSemver(payload.version);
      nextCache = {
        lastCheckedAt: now,
        latestVersion,
        ...(existingCache?.lastNotifiedAt !== undefined
          ? { lastNotifiedAt: existingCache.lastNotifiedAt }
          : {}),
        ...(existingCache?.lastNotifiedVersion !== undefined
          ? { lastNotifiedVersion: existingCache.lastNotifiedVersion }
          : {}),
      };
      writeUpdateCache(cachePath, nextCache);
    } catch {
      return { checked: false, skippedReason: "network_error", updateAvailable: false };
    } finally {
      clearTimeout(timer);
    }
  }

  if (!latestVersion || !isNewerVersion(latestVersion, options.currentVersion)) {
    return {
      checked,
      ...(isCacheFresh ? { skippedReason: "cached_recent" as const } : {}),
      updateAvailable: false,
      ...(latestVersion ? { latestVersion } : {}),
    };
  }

  const notifiedRecently =
    nextCache?.lastNotifiedAt !== undefined &&
    now - nextCache.lastNotifiedAt < UPDATE_CHECK_INTERVAL_MS;

  if (notifiedRecently) {
    return {
      checked,
      ...(isCacheFresh ? { skippedReason: "cached_recent" as const } : {}),
      updateAvailable: true,
      latestVersion,
    };
  }

  const updatedCache: UpdateCheckCache = {
    lastCheckedAt: nextCache?.lastCheckedAt ?? now,
    latestVersion,
    lastNotifiedAt: now,
    lastNotifiedVersion: latestVersion,
  };
  writeUpdateCache(cachePath, updatedCache);

  return {
    checked,
    ...(isCacheFresh ? { skippedReason: "cached_recent" as const } : {}),
    updateAvailable: true,
    latestVersion,
    notice: formatCliUpdateNotice(options.currentVersion, latestVersion),
  };
}
