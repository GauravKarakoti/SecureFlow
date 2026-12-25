import fs from "node:fs";
import path from "node:path";

export interface LicenseException {
  package: string;
  license?: string;
  reason: string;
}

export interface LicensePolicyConfig {
  allowlist: string[];
  exceptions: LicenseException[];
}

export interface ProductionPackageLicense {
  lockPath: string;
  name: string;
  version: string;
  license: string;
  source: "lockfile" | "node_modules" | "unknown";
}

export interface LicenseViolation {
  packageName: string;
  lockPath: string;
  version: string;
  license: string;
  reason: string;
}

export interface AppliedLicenseException {
  packageName: string;
  lockPath: string;
  license: string;
  exceptionPattern: string;
  reason: string;
}

export interface LicenseCheckReport {
  totalProductionPackages: number;
  licenseSummary: Record<string, number>;
  appliedExceptions: AppliedLicenseException[];
  violations: LicenseViolation[];
  configErrors: string[];
}

export const DEFAULT_POLICY_RELATIVE_PATH = ".github/license-policy.json";
export const DEFAULT_LOCKFILE_RELATIVE_PATH = "package-lock.json";
const MIN_EXCEPTION_REASON_LENGTH = 15;

export function inferPackageName(lockPath: string, manifestName?: string): string {
  if (manifestName && manifestName.trim()) return manifestName.trim();
  const marker = "node_modules/";
  const idx = lockPath.lastIndexOf(marker);
  if (idx >= 0) {
    return lockPath.slice(idx + marker.length);
  }
  return lockPath;
}

function readPackageJsonLicense(pkgDir: string): string | undefined {
  const pkgJsonPath = path.join(pkgDir, "package.json");
  if (!fs.existsSync(pkgJsonPath)) return undefined;

  try {
    const parsed = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8")) as {
      license?: string | { type?: string };
      licenses?: Array<string | { type?: string }>;
    };
    if (typeof parsed.license === "string" && parsed.license.trim()) {
      return parsed.license.trim();
    }
    if (parsed.license && typeof parsed.license === "object" && parsed.license.type) {
      return String(parsed.license.type).trim();
    }
    if (Array.isArray(parsed.licenses) && parsed.licenses.length > 0) {
      const mapped = parsed.licenses
        .map((entry) => (typeof entry === "string" ? entry : entry?.type))
        .filter((x): x is string => Boolean(x && x.trim()));
      if (mapped.length > 0) return mapped.join(" OR ");
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export function loadLicensePolicy(policyPath: string): {
  policy: LicensePolicyConfig | null;
  errors: string[];
} {
  if (!fs.existsSync(policyPath)) {
    return {
      policy: null,
      errors: [`Missing license policy config file: ${policyPath}`],
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(policyPath, "utf8"));
  } catch (err) {
    return {
      policy: null,
      errors: [
        `Invalid JSON in ${policyPath}: ${err instanceof Error ? err.message : String(err)}`,
      ],
    };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { policy: null, errors: [`${policyPath} must contain a JSON object.`] };
  }

  const obj = parsed as Record<string, unknown>;
  const errors: string[] = [];

  if (!Array.isArray(obj.allowlist) || obj.allowlist.length === 0) {
    errors.push(
      `${policyPath}: "allowlist" must be a non-empty array of SPDX license identifiers.`,
    );
  }
  const allowlist = Array.isArray(obj.allowlist)
    ? obj.allowlist.filter((x): x is string => typeof x === "string" && x.trim().length > 0)
    : [];

  const rawExceptions = obj.exceptions ?? [];
  if (!Array.isArray(rawExceptions)) {
    errors.push(`${policyPath}: "exceptions" must be an array.`);
  }

  const exceptions: LicenseException[] = [];
  if (Array.isArray(rawExceptions)) {
    rawExceptions.forEach((raw, idx) => {
      const entry = raw as Partial<LicenseException>;
      const pkg = typeof entry?.package === "string" ? entry.package.trim() : "";
      const reason = typeof entry?.reason === "string" ? entry.reason.trim() : "";
      const license =
        typeof entry?.license === "string" && entry.license.trim()
          ? entry.license.trim()
          : undefined;

      if (!pkg) {
        errors.push(`${policyPath}: exceptions[${idx}] is missing a non-empty "package" pattern.`);
      }
      if (!reason || reason.length < MIN_EXCEPTION_REASON_LENGTH) {
        errors.push(
          `${policyPath}: exceptions[${idx}] (${pkg || "unknown"}) must include a descriptive "reason" (>= ${MIN_EXCEPTION_REASON_LENGTH} characters).`,
        );
      }

      if (pkg && reason.length >= MIN_EXCEPTION_REASON_LENGTH) {
        exceptions.push({
          package: pkg,
          ...(license ? { license } : {}),
          reason,
        });
      }
    });
  }

  return {
    policy: { allowlist, exceptions },
    errors,
  };
}

function globToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`);
}

function matchException(
  pkgName: string,
  license: string,
  exceptions: readonly LicenseException[],
): LicenseException | undefined {
  return exceptions.find((exc) => {
    const pkgMatches = globToRegExp(exc.package).test(pkgName);
    if (!pkgMatches) return false;
    if (exc.license && exc.license.trim().toLowerCase() !== license.trim().toLowerCase()) {
      return false;
    }
    return true;
  });
}

type SpdxNode =
  { kind: "id"; value: string } | { kind: "or" | "and"; left: SpdxNode; right: SpdxNode };

function tokenizeSpdx(expr: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "(" || ch === ")") {
      tokens.push(ch);
      i++;
      continue;
    }
    let j = i;
    while (j < expr.length && !/[\s()]/.test(expr[j])) {
      j++;
    }
    tokens.push(expr.slice(i, j));
    i = j;
  }
  return tokens;
}

function parseSpdx(expr: string): SpdxNode | null {
  const tokens = tokenizeSpdx(expr.trim());
  if (tokens.length === 0) return null;
  let pos = 0;

  function parseOr(): SpdxNode | null {
    let node = parseAnd();
    if (!node) return null;
    while (pos < tokens.length && tokens[pos].toUpperCase() === "OR") {
      pos++;
      const right = parseAnd();
      if (!right) return null;
      node = { kind: "or", left: node, right };
    }
    return node;
  }

  function parseAnd(): SpdxNode | null {
    let node = parseAtom();
    if (!node) return null;
    while (pos < tokens.length && tokens[pos].toUpperCase() === "AND") {
      pos++;
      const right = parseAtom();
      if (!right) return null;
      node = { kind: "and", left: node, right };
    }
    return node;
  }

  function parseAtom(): SpdxNode | null {
    if (pos >= tokens.length) return null;
    if (tokens[pos] === "(") {
      pos++;
      const inner = parseOr();
      if (!inner || tokens[pos] !== ")") return null;
      pos++;
      return inner;
    }
    if (tokens[pos] === ")") return null;
    return { kind: "id", value: tokens[pos++] };
  }

  const root = parseOr();
  if (!root || pos !== tokens.length) return null;
  return root;
}

export function isLicenseAllowedBySpdx(
  license: string,
  allowSetLower: ReadonlySet<string>,
): boolean {
  const trimmed = license.trim();
  if (!trimmed || trimmed.toUpperCase() === "UNKNOWN" || trimmed.toUpperCase() === "UNLICENSED") {
    return false;
  }
  if (/^SEE LICENSE/i.test(trimmed)) {
    return false;
  }
  if (allowSetLower.has(trimmed.toLowerCase())) {
    return true;
  }

  const ast = parseSpdx(trimmed);
  if (!ast) return false;

  const evalNode = (node: SpdxNode): boolean => {
    if (node.kind === "id") {
      return allowSetLower.has(node.value.toLowerCase());
    }
    if (node.kind === "or") {
      return evalNode(node.left) || evalNode(node.right);
    }
    return evalNode(node.left) && evalNode(node.right);
  };

  return evalNode(ast);
}

interface LockPackageEntry {
  name?: string;
  version?: string;
  license?: string;
  dev?: boolean;
  devOptional?: boolean;
  link?: boolean;
  resolved?: string;
}

/**
 * Dereferences npm lockfile workspace/local symlink entries (`link: true` with
 * `resolved`) to their target workspace entry so version and license metadata
 * resolve accurately even when `node_modules` symlinks are not materialized.
 */
function resolveLockPackageEntry(
  lockPath: string,
  entry: LockPackageEntry,
  packages: Record<string, LockPackageEntry>,
): {
  effectivePath: string;
  name: string;
  version: string;
  license?: string;
  isDev: boolean;
} {
  let currentPath = lockPath;
  let current = entry;
  let visited: Set<string> | undefined;

  while (current.link && typeof current.resolved === "string" && current.resolved.trim()) {
    const targetPath = current.resolved.trim().replaceAll("\\", "/");
    visited ??= new Set([currentPath]);
    if (visited.has(targetPath)) break;
    visited.add(targetPath);

    currentPath = targetPath;
    const target = packages[targetPath];
    if (!target) break;
    current = target;
  }

  const directLicense =
    typeof entry.license === "string" && entry.license.trim() ? entry.license.trim() : undefined;
  const targetLicense =
    typeof current.license === "string" && current.license.trim()
      ? current.license.trim()
      : undefined;

  return {
    effectivePath: currentPath,
    name: inferPackageName(lockPath, entry.name ?? current.name),
    version: entry.version ?? current.version ?? "0.0.0",
    license: directLicense ?? targetLicense,
    isDev: Boolean(entry.dev || entry.devOptional || current.dev || current.devOptional),
  };
}

export function collectProductionDependencies(
  repoRoot: string,
  lockfileRelPath = DEFAULT_LOCKFILE_RELATIVE_PATH,
): ProductionPackageLicense[] {
  const lockfilePath = path.resolve(repoRoot, lockfileRelPath);
  const lock = JSON.parse(fs.readFileSync(lockfilePath, "utf8")) as {
    packages?: Record<string, LockPackageEntry>;
  };

  const packages = lock.packages ?? {};
  const results: ProductionPackageLicense[] = [];

  for (const [lockPath, entry] of Object.entries(packages)) {
    if (!lockPath || entry.dev || entry.devOptional) continue;
    // Skip non-node_modules workspace root entries (workspaces themselves are internal).
    if (!lockPath.includes("node_modules/")) continue;

    const resolved = resolveLockPackageEntry(lockPath, entry, packages);
    if (resolved.isDev) continue;

    if (resolved.license) {
      results.push({
        lockPath,
        name: resolved.name,
        version: resolved.version,
        license: resolved.license,
        source: "lockfile",
      });
      continue;
    }

    const candidatePaths =
      resolved.effectivePath !== lockPath ? [resolved.effectivePath, lockPath] : [lockPath];
    let diskLicense: string | undefined;
    for (const candidateRelPath of candidatePaths) {
      diskLicense = readPackageJsonLicense(path.resolve(repoRoot, candidateRelPath));
      if (diskLicense) break;
    }
    if (diskLicense) {
      results.push({
        lockPath,
        name: resolved.name,
        version: resolved.version,
        license: diskLicense,
        source: "node_modules",
      });
      continue;
    }

    results.push({
      lockPath,
      name: resolved.name,
      version: resolved.version,
      license: "UNKNOWN",
      source: "unknown",
    });
  }

  return results.sort((a, b) => a.lockPath.localeCompare(b.lockPath));
}

export function evaluateProductionLicenses(
  repoRoot: string,
  options: { policyRelPath?: string; lockfileRelPath?: string } = {},
): LicenseCheckReport {
  const policyPath = path.resolve(repoRoot, options.policyRelPath ?? DEFAULT_POLICY_RELATIVE_PATH);
  const { policy, errors } = loadLicensePolicy(policyPath);

  if (!policy || errors.length > 0) {
    return {
      totalProductionPackages: 0,
      licenseSummary: {},
      appliedExceptions: [],
      violations: [],
      configErrors: errors,
    };
  }

  const allowSetLower = new Set(policy.allowlist.map((l) => l.trim().toLowerCase()));
  const deps = collectProductionDependencies(repoRoot, options.lockfileRelPath);

  const summaryMap = new Map<string, number>();
  const appliedExceptions: AppliedLicenseException[] = [];
  const violations: LicenseViolation[] = [];

  for (const dep of deps) {
    summaryMap.set(dep.license, (summaryMap.get(dep.license) ?? 0) + 1);

    if (isLicenseAllowedBySpdx(dep.license, allowSetLower)) {
      continue;
    }

    const exception = matchException(dep.name, dep.license, policy.exceptions);
    if (exception) {
      appliedExceptions.push({
        packageName: dep.name,
        lockPath: dep.lockPath,
        license: dep.license,
        exceptionPattern: exception.package,
        reason: exception.reason,
      });
      continue;
    }

    const isUnknown = dep.license === "UNKNOWN" || dep.license === "UNLICENSED";
    violations.push({
      packageName: dep.name,
      lockPath: dep.lockPath,
      version: dep.version,
      license: dep.license,
      reason: isUnknown
        ? `Unknown or unlicensed package "${dep.name}@${dep.version}" (${dep.license}) is not permitted without an exception.`
        : `License "${dep.license}" on "${dep.name}@${dep.version}" is outside the documented allowlist.`,
    });
  }

  const licenseSummary = Object.fromEntries(
    [...summaryMap.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
  );

  return {
    totalProductionPackages: deps.length,
    licenseSummary,
    appliedExceptions,
    violations,
    configErrors: [],
  };
}

function main(): void {
  const report = evaluateProductionLicenses(process.cwd());

  if (report.configErrors.length > 0) {
    console.error("❌ License policy configuration error:");
    for (const err of report.configErrors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  console.log(
    `Production Dependency License Summary (${report.totalProductionPackages} package entries):`,
  );
  for (const [license, count] of Object.entries(report.licenseSummary)) {
    console.log(`  - ${license}: ${count}`);
  }

  if (report.appliedExceptions.length > 0) {
    console.log(`\nDocumented License Exceptions Applied (${report.appliedExceptions.length}):`);
    for (const exc of report.appliedExceptions) {
      console.log(
        `  - ${exc.packageName} (${exc.license}) [rule: ${exc.exceptionPattern}] — ${exc.reason}`,
      );
    }
  }

  if (report.violations.length > 0) {
    console.error(
      `\n❌ Found ${report.violations.length} disallowed or unknown production dependency license(s):`,
    );
    for (const v of report.violations) {
      console.error(`  - ${v.packageName}@${v.version} (${v.lockPath}): ${v.reason}`);
    }
    console.error(
      "Update dependencies or document an explicit justification in .github/license-policy.json.",
    );
    process.exit(1);
  }

  console.log("\n✅ All production dependency licenses satisfy the allowlist policy.");
}

const isMain = process.argv[1] && /check-dependency-licenses(\.ts|\.js)?$/.test(process.argv[1]);
if (isMain) {
  main();
}
