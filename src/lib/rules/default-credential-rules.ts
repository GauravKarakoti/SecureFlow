/**
 * Deterministic Default & Weak Credential Detection Rules (#2165)
 *
 * Flags common default credential pairs (e.g. `admin/admin`, `root:toor`,
 * `postgres:postgres`) and weak literal passwords (e.g. `password123`,
 * `admin123`, `123456`) in config, seed, Docker Compose, and CI files.
 *
 * Safeguards against noise and duplicates:
 * - Skips files named as examples (`.env.example`, `*.sample.*`) or tests
 *   (`*.test.*`, `tests/**`) unless the literal is also used in a
 *   production-looking file.
 * - Ignores placeholder templates (`changeme`, `${VAR}`, `<SECRET>`, `your_*`).
 * - Deduplicates against the deterministic secret pre-scanner (`runDeterministicPrecheck`)
 *   so no duplicate findings are emitted on the same line.
 */

import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import { isPlaceholder } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { compileIgnorePatterns } from "@/lib/armor/ignore-rules";
import { runDeterministicPrecheck } from "@/lib/armor/precheck";
import type { Severity } from "@/lib/severity";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export const DEFAULT_CREDENTIAL_RULE_IDS = {
  DEFAULT_CREDENTIAL_PAIR: "SEC_DEFAULT_CREDENTIAL_PAIR",
  WEAK_DEFAULT_PASSWORD: "SEC_WEAK_DEFAULT_PASSWORD",
} as const;

export type DefaultCredentialRuleId =
  (typeof DEFAULT_CREDENTIAL_RULE_IDS)[keyof typeof DEFAULT_CREDENTIAL_RULE_IDS];

export type TargetCredentialFileKind =
  "compose" | "ci" | "seed" | "config" | "example" | "test" | "other";

export interface DefaultCredentialRuleOptions {
  enabled?: boolean;
  disabledRules?: string[];
  repositoryId?: string;
  customPlaceholders?: string[];
  customIgnores?: string[];
  /** Optional pre-computed findings from `runDeterministicPrecheck` to avoid duplicate work/findings. */
  precheckFindings?: readonly ScanFinding[];
}

interface AnalyzedLine {
  number: number;
  content: string;
}

interface CandidateMatch {
  ruleId: DefaultCredentialRuleId;
  severity: Severity;
  fileLocation: string;
  fileKind: Exclude<TargetCredentialFileKind, "other">;
  lineNumber: number;
  snippet: string;
  literalValue: string;
  pairValues?: readonly string[];
  variableName?: string;
  reason: string;
}

const DEFAULT_REMEDIATION =
  "Remove default or weak hard-coded credentials. Read secrets at runtime from environment variables (without insecure fallback defaults) or a dedicated secret manager (such as AWS Secrets Manager, HashiCorp Vault, or CI/CD encrypted secrets).";

/** Common weak or default literal passwords (lowercased). */
export const WEAK_DEFAULT_PASSWORDS: ReadonlySet<string> = new Set([
  "admin",
  "admin123",
  "admin1234",
  "administrator",
  "root",
  "root123",
  "toor",
  "password",
  "password1",
  "password123",
  "pass",
  "pass123",
  "passwd",
  "p@ssw0rd",
  "p@ssword",
  "letmein",
  "welcome",
  "welcome1",
  "qwerty",
  "qwerty123",
  "1234",
  "12345",
  "123456",
  "1234567",
  "12345678",
  "123456789",
  "1234567890",
  "111111",
  "000000",
  "abc123",
  "secret",
  "secret123",
  "mysecret",
  "supersecret",
  "default",
  "guest",
  "test",
  "test123",
  "test1234",
  "postgres",
  "mysql",
  "mariadb",
  "mongo",
  "mongodb",
  "redis",
  "oracle",
  "minioadmin",
  "jenkins",
  "grafana",
  "alpine",
  "foobar",
  "devpassword",
  "localdev",
  "dragon",
  "monkey",
  "iluvyou",
]);

/** Known default (username, password) combinations. */
const DEFAULT_CREDENTIAL_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ["admin", "admin"],
  ["admin", "password"],
  ["admin", "password123"],
  ["admin", "admin123"],
  ["admin", "1234"],
  ["admin", "123456"],
  ["root", "root"],
  ["root", "toor"],
  ["root", "password"],
  ["root", "password123"],
  ["root", "123456"],
  ["user", "user"],
  ["user", "password"],
  ["guest", "guest"],
  ["test", "test"],
  ["postgres", "postgres"],
  ["mysql", "mysql"],
  ["minioadmin", "minioadmin"],
  ["sa", "sa"],
  ["elastic", "changeme"],
];

const INLINE_DEFAULT_PAIR_REGEX =
  /(?<![/\w.-])(admin[:/]admin|admin[:/]admin123|admin[:/]password123?|root[:/]root|root[:/]toor|user[:/]user|guest[:/]guest|test[:/]test|postgres[:/]postgres|mysql[:/]mysql|minioadmin[:/]minioadmin)(?![/\w.-])/i;

const CONNECTION_URI_DEFAULT_PAIR_REGEX =
  /\b(?:postgres(?:ql)?|mysql2?|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql):\/\/([a-zA-Z0-9_.-]+):([^@\s"'`]{2,40})@/gi;

const CREDENTIAL_KEY_REGEX =
  /^(?:[a-zA-Z0-9_.-]*(?:pass(?:word)?|passwd|pwd|secret|token|auth[_-]?key|api[_-]?key|master[_-]?key|signing[_-]?key|encryption[_-]?key|root[_-]?pass(?:word)?|admin[_-]?pass(?:word)?))$/i;

const USERNAME_KEY_REGEX =
  /^(?:[a-zA-Z0-9_.-]*(?:user(?:name)?|login|admin[_-]?user|root[_-]?user|default[_-]?user|db[_-]?user))$/i;

const CONFIG_EXTENSIONS = new Set([
  ".yml",
  ".yaml",
  ".json",
  ".toml",
  ".ini",
  ".conf",
  ".cfg",
  ".properties",
  ".env",
]);

const NON_CREDENTIAL_METADATA_FILES = new Set([
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "tsconfig.json",
  "jsconfig.json",
  "openapi.yaml",
  "openapi.yml",
]);

function normalizePath(filename: string): string {
  return filename.replace(/\\/g, "/").replace(/^\.\//, "");
}

function getBasename(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf("/");
  return idx >= 0 ? normalizedPath.slice(idx + 1) : normalizedPath;
}

/**
 * Classifies a repository path into the credential-scanning category (#2165).
 */
export function classifyCredentialTargetFile(filename: string): TargetCredentialFileKind {
  const normalized = normalizePath(filename);
  const lower = normalized.toLowerCase();
  const base = getBasename(lower);

  if (NON_CREDENTIAL_METADATA_FILES.has(base)) {
    return "other";
  }

  // Example / template / doc files (explicitly checked first)
  if (
    /^\.env\.(?:example|sample|template|dist)(?:\..*)?$/i.test(base) ||
    /[._-](?:example|sample|template)\.[a-z0-9]+$/i.test(base) ||
    /(?:^|\/)(?:examples?|samples?|templates?|docs?|documentation)\//i.test(lower)
  ) {
    return "example";
  }

  // Test / mock / spec files
  if (
    /\.(?:test|spec)\.[a-z0-9]+$/i.test(base) ||
    /_(?:test|spec)\.[a-z0-9]+$/i.test(base) ||
    /(?:^|\/)(?:tests?|__tests__|__mocks__|specs?)\//i.test(lower) ||
    /\/fixtures?\//i.test(lower)
  ) {
    return "test";
  }

  // Docker Compose manifests
  if (/^(?:docker-)?compose(?:\.[^/]+)?\.ya?ml$/i.test(base)) {
    return "compose";
  }

  // CI pipeline workflows and configs
  if (
    /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(lower) ||
    base === ".gitlab-ci.yml" ||
    base === ".gitlab-ci.yaml" ||
    lower === ".circleci/config.yml" ||
    lower === ".circleci/config.yaml" ||
    base === "azure-pipelines.yml" ||
    base === "azure-pipelines.yaml" ||
    base === "bitbucket-pipelines.yml" ||
    base === "bitbucket-pipelines.yaml" ||
    base === ".travis.yml" ||
    base === "jenkinsfile" ||
    base.startsWith("jenkinsfile.")
  ) {
    return "ci";
  }

  // Database seed / bootstrap scripts and SQL fixtures
  if (
    /(?:^|\/)(?:seeds?|seeders?|seed[_-][^/]+|[^/]*[_-]seed|init[_-]?db)\.[a-z0-9]+$/i.test(
      lower,
    ) ||
    /(?:^|\/)(?:prisma|db|database|sql|migrations)\/.*seed[^/]*\.[a-z0-9]+$/i.test(lower)
  ) {
    return "seed";
  }

  // Environment files & configuration files
  if (/^\.env(?:\.[^/]+)?$/i.test(base)) {
    return "config";
  }
  const dotIdx = base.lastIndexOf(".");
  const ext = dotIdx >= 0 ? base.slice(dotIdx) : "";
  if (
    CONFIG_EXTENSIONS.has(ext) ||
    base.startsWith("dockerfile") ||
    base === "settings.py" ||
    /^settings\.[a-z0-9]+$/i.test(base) ||
    /\.config\.(?:js|ts|mjs|cjs)$/i.test(base) ||
    /(?:^|\/)(?:config|configs|k8s|helm|charts|deploy)\//i.test(lower)
  ) {
    return "config";
  }

  return "other";
}

function isCommentLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  return (
    trimmed.startsWith("#") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("--") ||
    trimmed.startsWith("<!--")
  );
}

function extractAddedLines(file: FileChange): AnalyzedLine[] {
  const raw = file.patch || file.content || "";
  if (!raw.trim()) return [];

  if (file.patch) {
    if (file.patch.includes("@@")) {
      return addedLines(parseUnifiedPatch(file.patch)).map((entry) => ({
        number: entry.number,
        content: entry.content,
      }));
    }

    const lines = file.patch.split(/\r?\n/);
    const result: AnalyzedLine[] = [];
    let lineNum = 1;
    for (const line of lines) {
      if (line.startsWith("+++") || line.startsWith("---")) continue;
      if (line.startsWith("+")) {
        result.push({ number: lineNum, content: line.slice(1) });
        lineNum++;
      } else if (!line.startsWith("-")) {
        lineNum++;
      }
    }
    return result;
  }

  return raw.split(/\r?\n/).map((content, idx) => ({
    number: idx + 1,
    content,
  }));
}

function stripQuotesAndTrailingComma(rawValue: string): string {
  let trimmed = rawValue.trim().replace(/,+\s*$/, "");
  // Strip inline YAML/env comment outside quotes
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) ||
    (trimmed.startsWith("`") && trimmed.endsWith("`") && trimmed.length >= 2)
  ) {
    return trimmed.slice(1, -1).trim();
  }
  const commentIdx = trimmed.search(/\s+#(?![0-9a-fA-F]{3,8}\b)/);
  if (commentIdx > 0) {
    trimmed = trimmed.slice(0, commentIdx).trim();
  }
  return trimmed;
}

function isDynamicOrTemplateValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (
    trimmed.includes("${") ||
    trimmed.includes("$(") ||
    trimmed.includes("{{") ||
    trimmed.startsWith("$") ||
    /^<[^>]+>$/.test(trimmed) ||
    /^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|System\.getenv|secrets\.|vars\.|env\.)/i.test(
      trimmed,
    )
  ) {
    return true;
  }
  return false;
}

function isIgnoredPlaceholderValue(value: string, customPlaceholders: string[] = []): boolean {
  if (isDynamicOrTemplateValue(value)) return true;
  const trimmed = value.trim();
  if (isPlaceholder(trimmed, customPlaceholders)) return true;
  if (/^(?:replace[_-]?this|todo|tbd|n\/a|none|null|empty|xxx+|\*+|\.\.\.)$/i.test(trimmed)) {
    return true;
  }
  return false;
}

function parseAssignment(
  line: string,
): Array<{ key: string; value: string; kind: "credential" | "username" | "other" }> {
  const results: Array<{ key: string; value: string; kind: "credential" | "username" | "other" }> =
    [];

  // Strip YAML list bullet (`- KEY=VAL` or `- KEY: VAL`)
  const normalizedLine = line.replace(/^\s*-\s+/, "").trim();

  // 1. Start-of-line Key=Val or Key: Val (YAML, JSON, .env, INI, TOML, Python kwargs)
  const assignMatch = normalizedLine.match(
    /^["'`]?([a-zA-Z_][a-zA-Z0-9_.-]*)["'`]?\s*(?:[:=])\s*(.+)$/,
  );
  if (assignMatch) {
    const key = assignMatch[1]!;
    const rawVal = assignMatch[2]!;
    if (!rawVal.trim().startsWith("{") && !rawVal.trim().startsWith("[")) {
      const value = stripQuotesAndTrailingComma(rawVal);
      if (CREDENTIAL_KEY_REGEX.test(key)) {
        results.push({ key, value, kind: "credential" });
      } else if (USERNAME_KEY_REGEX.test(key)) {
        results.push({ key, value, kind: "username" });
      }
    }
  }

  // 2. Inline key=val pairs inside single-line JS/TS objects or JSON fragments
  const inlineKvRegex =
    /(?:^|[{\s,;])["'`]?([a-zA-Z_][a-zA-Z0-9_.-]*)["'`]?\s*[:=]\s*(["'`][^"'`\n]*["'`]|[^\s,;}\]]+)/g;
  let kvMatch: RegExpExecArray | null;
  while ((kvMatch = inlineKvRegex.exec(normalizedLine)) !== null) {
    const key = kvMatch[1]!;
    const rawVal = kvMatch[2]!;
    if (rawVal.startsWith("{") || rawVal.startsWith("[")) continue;
    const value = stripQuotesAndTrailingComma(rawVal);
    if (
      CREDENTIAL_KEY_REGEX.test(key) &&
      !results.some((r) => r.key === key && r.value === value)
    ) {
      results.push({ key, value, kind: "credential" });
    } else if (
      USERNAME_KEY_REGEX.test(key) &&
      !results.some((r) => r.key === key && r.value === value)
    ) {
      results.push({ key, value, kind: "username" });
    }
  }

  // 3. CLI password flags (`--password=admin`, `--password "password123"`)
  const cliFlagRegex =
    /--(?:password|passwd|pass|secret|root-password)(?:\s+|=)(["'`]?[^\s"'`]+["'`]?)/gi;
  let cliMatch: RegExpExecArray | null;
  while ((cliMatch = cliFlagRegex.exec(normalizedLine)) !== null) {
    const value = stripQuotesAndTrailingComma(cliMatch[1]!);
    results.push({ key: "cli_password", value, kind: "credential" });
  }

  // 4. SQL IDENTIFIED BY / WITH PASSWORD literals and VALUES (...) string literals
  const sqlAuthRegex = /(?:IDENTIFIED\s+BY|WITH\s+PASSWORD)\s+(["'])([^"'\n]+)\1/gi;
  let sqlMatch: RegExpExecArray | null;
  while ((sqlMatch = sqlAuthRegex.exec(normalizedLine)) !== null) {
    results.push({ key: "sql_password", value: sqlMatch[2]!, kind: "credential" });
  }

  const valuesMatch = normalizedLine.match(/\bVALUES\s*\(([^)\n]+)\)/i);
  if (valuesMatch) {
    const tupleBody = valuesMatch[1]!;
    const literalRegex = /(['"])([^'"\n]+)\1/g;
    const tupleValues: string[] = [];
    let litMatch: RegExpExecArray | null;
    while ((litMatch = literalRegex.exec(tupleBody)) !== null) {
      tupleValues.push(litMatch[2]!);
    }
    if (tupleValues.length >= 2) {
      // Check adjacent pairs and any weak literal in VALUES(...) tuple
      for (let i = 0; i < tupleValues.length; i++) {
        const val = tupleValues[i]!;
        if (WEAK_DEFAULT_PASSWORDS.has(val.trim().toLowerCase())) {
          const prevVal = i > 0 ? tupleValues[i - 1] : undefined;
          if (prevVal && isKnownDefaultPair(prevVal, val)) {
            results.push({ key: "sql_values_user", value: prevVal, kind: "username" });
          }
          results.push({ key: "sql_values_password", value: val, kind: "credential" });
        }
      }
    }
  }

  return results;
}

function isKnownDefaultPair(username: string, password: string): boolean {
  const u = username.trim().toLowerCase();
  const p = password.trim().toLowerCase();
  if (!u || !p) return false;
  if (
    u === p &&
    (u === "admin" ||
      u === "root" ||
      u === "user" ||
      u === "guest" ||
      u === "test" ||
      u === "postgres" ||
      u === "mysql" ||
      u === "minioadmin" ||
      u === "sa")
  ) {
    return true;
  }
  return DEFAULT_CREDENTIAL_PAIRS.some(([du, dp]) => du === u && dp === p);
}

function isWeakLiteralPassword(value: string): boolean {
  const lower = value.trim().toLowerCase();
  if (!lower) return false;
  if (WEAK_DEFAULT_PASSWORDS.has(lower)) return true;
  // Simple sequential numbers or repeated chars of length 4..12 (e.g. "123456", "00000")
  if (/^(.)\1{3,15}$/.test(lower)) return true;
  return false;
}

function extractCandidatesForFile(
  file: FileChange,
  fileKind: Exclude<TargetCredentialFileKind, "other">,
  customPlaceholders: string[],
): CandidateMatch[] {
  const lines = extractAddedLines(file);
  if (lines.length === 0) return [];

  const matches: CandidateMatch[] = [];
  const observedUsernames = new Set<string>();

  for (const line of lines) {
    if (isCommentLine(line.content)) continue;

    // Track username declarations on earlier/same lines for pair correlation
    const assignments = parseAssignment(line.content);
    for (const item of assignments) {
      if (item.kind === "username" && !isIgnoredPlaceholderValue(item.value, customPlaceholders)) {
        observedUsernames.add(item.value.trim().toLowerCase());
      }
    }

    // Check inline URI credentials first (`postgresql://postgres:postgres@...`)
    CONNECTION_URI_DEFAULT_PAIR_REGEX.lastIndex = 0;
    let uriMatch: RegExpExecArray | null;
    let lineMatched = false;
    while ((uriMatch = CONNECTION_URI_DEFAULT_PAIR_REGEX.exec(line.content)) !== null) {
      const user = uriMatch[1]!;
      const pass = uriMatch[2]!;
      if (
        !isIgnoredPlaceholderValue(pass, customPlaceholders) &&
        (isKnownDefaultPair(user, pass) || isWeakLiteralPassword(pass))
      ) {
        matches.push({
          ruleId: isKnownDefaultPair(user, pass)
            ? DEFAULT_CREDENTIAL_RULE_IDS.DEFAULT_CREDENTIAL_PAIR
            : DEFAULT_CREDENTIAL_RULE_IDS.WEAK_DEFAULT_PASSWORD,
          severity: fileKind === "compose" || fileKind === "config" ? "HIGH" : "MEDIUM",
          fileLocation: file.filename,
          fileKind,
          lineNumber: line.number,
          snippet: maskFindingText(line.content.trim()),
          literalValue: pass.trim().toLowerCase(),
          pairValues: [`${user}:${pass}`.toLowerCase(), pass.trim().toLowerCase()],
          reason: `Default or weak credentials ('${user}:***') embedded in connection string inside ${fileKind} file.`,
        });
        lineMatched = true;
        break;
      }
    }
    if (lineMatched) continue;

    // Check inline pair (`admin/admin`, `admin:admin`, `root:toor`, etc.)
    const inlinePairMatch = INLINE_DEFAULT_PAIR_REGEX.exec(line.content);
    if (inlinePairMatch) {
      const pairText = inlinePairMatch[1]!;
      const parts = pairText.split(/[:/]/);
      const user = parts[0] || "";
      const pass = parts[1] || "";
      if (!isIgnoredPlaceholderValue(pass, customPlaceholders) && isKnownDefaultPair(user, pass)) {
        matches.push({
          ruleId: DEFAULT_CREDENTIAL_RULE_IDS.DEFAULT_CREDENTIAL_PAIR,
          severity: "HIGH",
          fileLocation: file.filename,
          fileKind,
          lineNumber: line.number,
          snippet: maskFindingText(line.content.trim()),
          literalValue: pairText.toLowerCase(),
          pairValues: [pairText.toLowerCase(), pass.toLowerCase()],
          reason: `Common default credential pair '${pairText}' detected in ${fileKind} file.`,
        });
        continue;
      }
    }

    // Check variable assignments / SQL literals / CLI password flags
    for (const item of assignments) {
      if (item.kind !== "credential") continue;
      if (isIgnoredPlaceholderValue(item.value, customPlaceholders)) continue;

      const lowerVal = item.value.trim().toLowerCase();
      const matchedUsernamePair = Array.from(observedUsernames).find((u) =>
        isKnownDefaultPair(u, lowerVal),
      );

      if (matchedUsernamePair) {
        matches.push({
          ruleId: DEFAULT_CREDENTIAL_RULE_IDS.DEFAULT_CREDENTIAL_PAIR,
          severity: "HIGH",
          fileLocation: file.filename,
          fileKind,
          lineNumber: line.number,
          snippet: maskFindingText(line.content.trim()),
          literalValue: lowerVal,
          pairValues: [lowerVal, `${matchedUsernamePair}:${lowerVal}`],
          variableName: item.key,
          reason: `Default credential pair ('${matchedUsernamePair}' / '${lowerVal}') assigned to '${item.key}' in ${fileKind} file.`,
        });
        break;
      }

      if (isWeakLiteralPassword(lowerVal)) {
        matches.push({
          ruleId: DEFAULT_CREDENTIAL_RULE_IDS.WEAK_DEFAULT_PASSWORD,
          severity: fileKind === "seed" ? "MEDIUM" : "HIGH",
          fileLocation: file.filename,
          fileKind,
          lineNumber: line.number,
          snippet: maskFindingText(line.content.trim()),
          literalValue: lowerVal,
          variableName: item.key,
          reason: `Weak or default literal password assigned to '${item.key}' in ${fileKind} file.`,
        });
        break;
      }
    }
  }

  return matches;
}

import {
  analyzeDefaultCredentialPatch,
  runDefaultCredentialHardeningRules,
} from "./default-credential-hardening";

export { analyzeDefaultCredentialPatch, runDefaultCredentialHardeningRules };

/**
 * Runs deterministic default & weak credential detection across config, seed,
 * Docker Compose, and CI files (#2165).
 */
export function runDefaultCredentialRules(
  files: readonly FileChange[],
  options: DefaultCredentialRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false || files.length === 0) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("default-credentials") ||
    disabledSet.has("defaultCredentials") ||
    disabledSet.has("defaultCredentialRules")
  ) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const compiledIgnores = compileIgnorePatterns(options.customIgnores ?? []);

  // Build deduplication set of lines already caught by deterministic secret pre-scanner
  const precheck =
    options.precheckFindings ??
    runDeterministicPrecheck([...files], {
      customPlaceholders,
      customIgnores: options.customIgnores ?? [],
      repositoryId,
    });
  const precheckLineKeys = new Set<string>(
    precheck.map((f) => `${f.fileLocation}:${f.lineStart ?? 0}`),
  );

  // Partition target files into production-looking vs example/test files
  const productionCandidates: CandidateMatch[] = [];
  const exampleOrTestCandidates: CandidateMatch[] = [];
  const productionLiteralValues = new Set<string>();

  for (const file of files) {
    const normalized = normalizePath(file.filename);
    if (compiledIgnores.some((re) => re.test(normalized))) {
      continue;
    }

    const kind = classifyCredentialTargetFile(file.filename);
    if (kind === "other") {
      // Even in general source files, collect non-placeholder weak/default literals
      // so we know if an example/test credential value leaked into production code.
      const added = extractAddedLines(file);
      for (const line of added) {
        if (isCommentLine(line.content)) continue;
        for (const item of parseAssignment(line.content)) {
          if (
            item.kind === "credential" &&
            !isIgnoredPlaceholderValue(item.value, customPlaceholders) &&
            isWeakLiteralPassword(item.value)
          ) {
            productionLiteralValues.add(item.value.trim().toLowerCase());
          }
        }
        const inlinePair = INLINE_DEFAULT_PAIR_REGEX.exec(line.content);
        if (inlinePair) {
          productionLiteralValues.add(inlinePair[1]!.toLowerCase());
        }
      }
      continue;
    }

    const candidates = extractCandidatesForFile(file, kind, customPlaceholders);
    if (kind === "example" || kind === "test") {
      exampleOrTestCandidates.push(...candidates);
    } else {
      productionCandidates.push(...candidates);
      for (const candidate of candidates) {
        productionLiteralValues.add(candidate.literalValue);
        for (const pv of candidate.pairValues ?? []) {
          productionLiteralValues.add(pv);
        }
      }
    }
  }

  // Keep example/test findings ONLY when the same non-placeholder credential literal
  // is actively used in a production-looking file.
  const promotedExampleOrTest = exampleOrTestCandidates.filter((candidate) => {
    if (productionLiteralValues.has(candidate.literalValue)) return true;
    return (candidate.pairValues ?? []).some((pv) => productionLiteralValues.has(pv));
  });

  const allCandidates = [...productionCandidates, ...promotedExampleOrTest].filter(
    (c) => !disabledSet.has(c.ruleId),
  );

  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const candidate of allCandidates) {
    const lineKey = `${candidate.fileLocation}:${candidate.lineNumber}`;
    if (precheckLineKeys.has(lineKey) || seenKeys.has(lineKey)) {
      continue;
    }
    seenKeys.add(lineKey);

    const standardFp = computeFingerprint(
      repositoryId,
      candidate.fileLocation,
      "Secret",
      candidate.snippet,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      candidate.fileLocation,
      candidate.ruleId,
      candidate.snippet,
    );

    findings.push({
      type: "Secret",
      severity: candidate.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic default credential rule: ${candidate.ruleId}`,
      description: `[${candidate.ruleId}] (CWE-798) ${candidate.reason} Recommendation: ${DEFAULT_REMEDIATION}`,
      fileLocation: candidate.fileLocation,
      lineStart: candidate.lineNumber,
      lineEnd: candidate.lineNumber,
      codeSnippet: candidate.snippet,
      remediation: DEFAULT_REMEDIATION,
      matchedSignatures: [candidate.ruleId],
      cwe: "CWE-798",
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
      signatureVersion: dynFp.signatureVersion,
    });
  }

  const covered = new Set(
    findings.map((f) => `${f.fileLocation ?? f.file ?? ""}:${f.lineStart ?? f.line ?? 0}`),
  );
  const hardening = runDefaultCredentialHardeningRules(files, repositoryId).filter(
    (f) => !covered.has(`${f.fileLocation ?? ""}:${f.lineStart ?? 0}`),
  );
  findings.push(...hardening);

  return findings;
}
