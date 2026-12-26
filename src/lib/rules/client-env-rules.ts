/**
 * Deterministic Client-Exposed Environment Variable Secret Rules (#2840)
 *
 * Detects added or changed variables whose names use a client-exposed prefix
 * (such as `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `NUXT_PUBLIC_`, `PUBLIC_`,
 * `EXPO_PUBLIC_`, `GATSBY_`, `VUE_APP_`, or custom prefixes configured in
 * `.secureflow.json`) in `.env` files, framework configs, and source code.
 *
 * Flags values matching secret patterns or variable names containing terms such
 * as `SECRET`, `PRIVATE`, or `TOKEN`, while excluding known public values
 * (analytics IDs, Stripe/Clerk/Mapbox publishable keys, PostHog project keys, etc.).
 */

import { addedLines, parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { isPlaceholder, maskSecretValue, SECRET_FAMILIES } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";
import { isSupabaseAnonJwt } from "./data-platform-rules";

export const CLIENT_ENV_RULE_IDS = {
  CLIENT_EXPOSED_SECRET_ENV: "SEC_CLIENT_EXPOSED_SECRET_ENV",
} as const;

export type ClientEnvRuleId = (typeof CLIENT_ENV_RULE_IDS)[keyof typeof CLIENT_ENV_RULE_IDS];

export const DEFAULT_CLIENT_ENV_PREFIXES: readonly string[] = [
  "NEXT_PUBLIC_",
  "VITE_",
  "REACT_APP_",
  "NUXT_PUBLIC_",
  "PUBLIC_",
  "EXPO_PUBLIC_",
  "GATSBY_",
  "VUE_APP_",
];

export interface ClientEnvRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  prefixes?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

const SENSITIVE_NAME_PATTERN =
  /(?:SECRET|PRIVATE|TOKEN|PASSWORD|PASSWD|CREDENTIAL|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|ACCESS[_-]?KEY|MASTER[_-]?KEY|API[_-]?KEY|AUTH[_-]?KEY|PRIVATE[_-]?KEY|WEBHOOK[_-]?SECRET|JWT[_-]?(?:KEY|SECRET))/i;

const KNOWN_PUBLIC_NAME_PATTERN =
  /(?:ANALYTICS|GA[_-]?ID|GTM[_-]?ID|MEASUREMENT[_-]?ID|POSTHOG|SENTRY[_-]?DSN|PUBLISHABLE|SITE[_-]?KEY|RECAPTCHA|TURNSTILE|ANON[_-]?KEY|APP[_-]?URL|API[_-]?URL|BASE[_-]?URL|PUBLIC[_-]?URL|CLIENT[_-]?ID|ALGOLIA[_-]?SEARCH|GOOGLE[_-]?MAPS)/i;

const KNOWN_PUBLIC_VALUE_PATTERNS: readonly RegExp[] = [
  /^pk_(?:test|live)_[A-Za-z0-9=_-]{10,}\$?$/, // Stripe / Clerk publishable keys
  /^pk\.eyJ[A-Za-z0-9_.-]+$/, // Mapbox public token
  /^phc_[A-Za-z0-9]{16,}$/, // PostHog public project API key
  /^(?:G-[A-Z0-9]{6,}|UA-\d{4,}-\d+|GT-[A-Z0-9]{6,}|GTM-[A-Z0-9]{5,}|AW-\d{6,})$/, // Google Analytics / Ads / Tag Manager
  /^https?:\/\/[A-Za-z0-9._-]+(?::\d+)?(?:\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]*)?$/i, // Public URLs without embedded password
  /^(?:true|false|yes|no|on|off|null|undefined|\d+(?:\.\d+)?|en|en-US)$/i,
];

const EXTRA_SECRET_VALUE_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  { name: "Stripe Secret Key", pattern: /\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9]{12,}\b/ },
  { name: "Stripe Webhook Secret", pattern: /\bwhsec_[A-Za-z0-9]{16,}\b/ },
  {
    name: "OpenAI / Anthropic API Key",
    pattern: /\bsk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,}\b/,
  },
  { name: "Bearer Token", pattern: /\bBearer\s+[A-Za-z0-9\-._~+/]{16,}=*/i },
  { name: "JWT", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  {
    name: "Database URL with Credentials",
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^/\s:]+:[^/\s@]+@/i,
  },
];

function extractAddedLines(patch: string): Array<{ number: number; content: string }> {
  if (!patch) return [];
  if (patch.includes("@@")) {
    return addedLines(parseUnifiedPatch(patch));
  }
  const result: Array<{ number: number; content: string }> = [];
  let lineNum = 1;
  for (const rawLine of patch.split("\n")) {
    if (rawLine.startsWith("+++") || rawLine.startsWith("---")) continue;
    if (rawLine.startsWith("+")) {
      result.push({ number: lineNum, content: rawLine.slice(1) });
      lineNum++;
    } else if (!rawLine.startsWith("-")) {
      lineNum++;
    }
  }
  return result;
}

function isDockerfile(filename: string): boolean {
  const base = (filename.replace(/\\/g, "/").split("/").pop() || "").toLowerCase();
  return (
    base === "dockerfile" ||
    base === "containerfile" ||
    base.startsWith("dockerfile.") ||
    base.endsWith(".dockerfile")
  );
}

function isTargetFileForClientEnv(filename: string): boolean {
  if (isDockerfile(filename)) {
    return true;
  }
  const lower = filename.toLowerCase();
  const base = lower.split("/").pop() || lower;
  if (
    base.startsWith(".env") ||
    lower.endsWith(".env") ||
    /\.(?:yaml|yml|json|toml|ts|tsx|js|jsx|mjs|cjs|vue|svelte|astro)$/.test(lower)
  ) {
    return true;
  }
  return false;
}

function normalizePrefixes(prefixes?: readonly string[]): string[] {
  const source = prefixes && prefixes.length > 0 ? prefixes : DEFAULT_CLIENT_ENV_PREFIXES;
  const normalized: string[] = [];
  for (const p of source) {
    if (typeof p !== "string") continue;
    const trimmed = p.trim();
    if (!trimmed) continue;
    if (!normalized.includes(trimmed)) {
      normalized.push(trimmed);
    }
  }
  return normalized.length > 0 ? normalized : [...DEFAULT_CLIENT_ENV_PREFIXES];
}

function escapeRegExp(input: string): string {
  return input.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function stripOuterQuotes(val: string): string {
  const trimmed = val.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
    (trimmed.startsWith("`") && trimmed.endsWith("`"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function isUrlWithEmbeddedCredentials(value: string): boolean {
  return /^https?:\/\/[^/\s:@]+:[^/\s@]+@/i.test(value);
}

function matchesStrongSecretPattern(value: string): string | null {
  for (const family of SECRET_FAMILIES) {
    if (family.id === "quoted-secret-assignment") continue;
    const flags = family.pattern.flags.replace("g", "");
    const re = new RegExp(family.pattern.source, flags);
    if (re.test(value)) {
      return family.name;
    }
  }
  for (const extra of EXTRA_SECRET_VALUE_PATTERNS) {
    if (extra.pattern.test(value)) {
      return extra.name;
    }
  }
  return null;
}

function isKnownPublicValue(value: string): boolean {
  if (!value) return true;
  if (isUrlWithEmbeddedCredentials(value)) return false;
  return KNOWN_PUBLIC_VALUE_PATTERNS.some((pattern) => pattern.test(value));
}

function isCommentLine(line: string, isEnvOrYaml: boolean): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (isEnvOrYaml) {
    return trimmed.startsWith("#");
  }
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
}

interface ExtractedEnvCandidate {
  varName: string;
  matchedPrefix: string;
  rawValue: string | null;
}

function extractDockerfileEnvCandidates(
  line: string,
  prefixes: readonly string[],
): ExtractedEnvCandidate[] {
  const prefixAlternation = prefixes.map(escapeRegExp).join("|");
  if (!prefixAlternation) return [];

  const trimmed = line
    .trim()
    .replace(/\s*\\$/, "")
    .trim();
  if (!trimmed) return [];

  const results: ExtractedEnvCandidate[] = [];
  const seenNames = new Set<string>();

  // 1. Key=Value pairs across ENV, ARG, or RUN lines (supports multiple pairs per line)
  const kvRegex = new RegExp(
    `(?:^|\\s)["']?((?:${prefixAlternation})[A-Za-z0-9_]+)["']?=((?:"(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|[^\\s#]+))`,
    "g",
  );
  let match: RegExpExecArray | null;
  while ((match = kvRegex.exec(trimmed)) !== null) {
    const varName = match[1]!;
    const rawValue = match[2]!.trim();
    const matchedPrefix = prefixes.find((p) => varName.startsWith(p)) || "";
    if (!matchedPrefix) continue;
    seenNames.add(varName);
    results.push({ varName, matchedPrefix, rawValue });
  }

  // 2. Legacy whitespace `ENV <VAR> <VALUE>` syntax without `=`
  const legacyEnvRegex = new RegExp(
    `^ENV\\s+((?:${prefixAlternation})[A-Za-z0-9_]+)\\s+([^\\s=#][^#\\r\\n]*)$`,
    "i",
  );
  const legacyMatch = legacyEnvRegex.exec(trimmed);
  if (legacyMatch) {
    const varName = legacyMatch[1]!;
    const rawValue = legacyMatch[2]!.trim();
    const matchedPrefix = prefixes.find((p) => varName.startsWith(p)) || "";
    if (matchedPrefix && !seenNames.has(varName)) {
      seenNames.add(varName);
      results.push({ varName, matchedPrefix, rawValue });
    }
  }

  return results;
}

function extractClientEnvCandidates(
  line: string,
  prefixes: readonly string[],
  dockerfileMode = false,
): ExtractedEnvCandidate[] {
  if (dockerfileMode) {
    return extractDockerfileEnvCandidates(line, prefixes);
  }
  const prefixAlternation = prefixes.map(escapeRegExp).join("|");
  if (!prefixAlternation) return [];

  const results: ExtractedEnvCandidate[] = [];
  const seenNames = new Set<string>();

  // 1. Assignments / object keys / .env / YAML / TOML / JS const declarations:
  //    NEXT_PUBLIC_FOO=bar
  //    "NEXT_PUBLIC_FOO": "bar"
  //    process.env.VITE_FOO = "bar"
  const assignRegex = new RegExp(
    `(?:^|[\\s,{.(]|export\\s+|const\\s+|let\\s+|var\\s+|process\\.env\\.|import\\.meta\\.env\\.)["']?((?:${prefixAlternation})[A-Za-z0-9_]+)["']?\\s*(?:=|:)\\s*([^\\r\\n]+)`,
    "g",
  );

  let match: RegExpExecArray | null;
  while ((match = assignRegex.exec(line)) !== null) {
    const varName = match[1]!;
    const rawTail = match[2]!.trim();
    const matchedPrefix = prefixes.find((p) => varName.startsWith(p)) || "";
    if (!matchedPrefix) continue;

    // Trim trailing comma / semicolon / inline comment carefully
    let valuePart = rawTail;
    if (valuePart.startsWith("JSON.stringify(")) {
      const inner = /^JSON\.stringify\(\s*(['"`][\s\S]*?['"`])\s*\)/.exec(valuePart);
      if (inner) valuePart = inner[1]!;
    } else if (/^["'`]/.test(valuePart)) {
      const q = valuePart[0]!;
      const closed = new RegExp(`^${q}((?:\\\\.|[^${q}\\\\])*)${q}`).exec(valuePart);
      if (closed) {
        valuePart = `${q}${closed[1]}${q}`;
      }
    } else {
      valuePart = valuePart
        .replace(/[,;]\s*(?:#.*|\/\/.*)?$/, "")
        .replace(/\s+#.*$/, "")
        .trim();
    }

    seenNames.add(varName);
    results.push({
      varName,
      matchedPrefix,
      rawValue: valuePart,
    });
  }

  // 2. Direct env reads in client code (process.env.NEXT_PUBLIC_... or import.meta.env.VITE_...)
  const refRegex = new RegExp(
    `(?:process\\.env|import\\.meta\\.env)\\.((?:${prefixAlternation})[A-Za-z0-9_]+)\\b`,
    "g",
  );
  while ((match = refRegex.exec(line)) !== null) {
    const varName = match[1]!;
    if (seenNames.has(varName)) continue;
    const matchedPrefix = prefixes.find((p) => varName.startsWith(p)) || "";
    if (!matchedPrefix) continue;
    seenNames.add(varName);
    results.push({
      varName,
      matchedPrefix,
      rawValue: null,
    });
  }

  return results;
}

function shouldFlagCandidate(
  candidate: ExtractedEnvCandidate,
  customPlaceholders: readonly string[] = [],
): { flagged: boolean; reason: string; secretToMask?: string } {
  const { varName, matchedPrefix, rawValue } = candidate;
  const suffixName = varName.slice(matchedPrefix.length);

  if (rawValue !== null) {
    const unquoted = stripOuterQuotes(rawValue);
    if (
      !unquoted ||
      isPlaceholder(unquoted, [...customPlaceholders]) ||
      /^<[A-Za-z0-9_.\-\s]+>$/.test(unquoted)
    ) {
      return { flagged: false, reason: "" };
    }

    // Dynamic variable lookup like process.env.OTHER_VAR, $VAR, or ${VAR} without fallback literal
    if (/^(?:\$\{?[A-Za-z0-9_]+\}?|[A-Za-z0-9_.]+\.env\b)/.test(unquoted)) {
      return { flagged: false, reason: "" };
    }

    const strongSecretName = matchesStrongSecretPattern(unquoted);
    if (strongSecretName) {
      if (strongSecretName === "JWT" && isSupabaseAnonJwt(unquoted)) {
        return { flagged: false, reason: "" };
      }
      return {
        flagged: true,
        reason: `value matches a sensitive secret pattern (${strongSecretName})`,
        secretToMask: unquoted,
      };
    }

    if (isKnownPublicValue(unquoted)) {
      return { flagged: false, reason: "" };
    }

    if (SENSITIVE_NAME_PATTERN.test(suffixName) && !KNOWN_PUBLIC_NAME_PATTERN.test(suffixName)) {
      return {
        flagged: true,
        reason: `variable name "${varName}" indicates a sensitive credential`,
        secretToMask: unquoted,
      };
    }

    return { flagged: false, reason: "" };
  }

  // Referenced without literal value on the same line (e.g. process.env.NEXT_PUBLIC_JWT_SECRET)
  if (SENSITIVE_NAME_PATTERN.test(suffixName) && !KNOWN_PUBLIC_NAME_PATTERN.test(suffixName)) {
    return {
      flagged: true,
      reason: `browser-exposed variable name "${varName}" indicates a secret or token`,
    };
  }

  return { flagged: false, reason: "" };
}

/**
 * Evaluates all changed files deterministically for secret-like variables under
 * client-exposed environment variable prefixes (#2840).
 */
export function runClientEnvSecurityRules(
  fileChanges: readonly FileChange[],
  options: ClientEnvRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) {
    return [];
  }

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has(CLIENT_ENV_RULE_IDS.CLIENT_EXPOSED_SECRET_ENV) ||
    disabledSet.has("clientEnv") ||
    disabledSet.has("client-env")
  ) {
    return [];
  }

  const prefixes = normalizePrefixes(options.prefixes);
  const findings: ScanFinding[] = [];
  const seenLocations = new Set<string>();

  for (const file of fileChanges) {
    if (!file.patch || !isTargetFileForClientEnv(file.filename)) {
      continue;
    }

    const lower = file.filename.toLowerCase();
    const dockerfileMode = isDockerfile(file.filename);
    const isHashCommentFile =
      dockerfileMode ||
      lower.split("/").pop()?.startsWith(".env") ||
      lower.endsWith(".env") ||
      lower.endsWith(".yml") ||
      lower.endsWith(".yaml") ||
      lower.endsWith(".toml");

    const lines = extractAddedLines(file.patch);
    for (const line of lines) {
      if (isCommentLine(line.content, Boolean(isHashCommentFile))) {
        continue;
      }

      const candidates = extractClientEnvCandidates(line.content, prefixes, dockerfileMode);
      for (const candidate of candidates) {
        const verdict = shouldFlagCandidate(candidate, options.customPlaceholders);
        if (!verdict.flagged) continue;

        const dedupLocation = `${file.filename}:${line.number}:${candidate.varName}`;
        if (seenLocations.has(dedupLocation)) continue;
        seenLocations.add(dedupLocation);

        let safeSnippet = line.content.trim();
        if (verdict.secretToMask && safeSnippet.includes(verdict.secretToMask)) {
          safeSnippet = safeSnippet
            .split(verdict.secretToMask)
            .join(maskSecretValue(verdict.secretToMask));
        }
        safeSnippet = maskFindingText(safeSnippet);

        const title = `Client-Exposed Secret Variable (${candidate.varName})`;
        const description =
          `The variable "${candidate.varName}" uses the client-exposed prefix "${candidate.matchedPrefix}" (${verdict.reason}). ` +
          `Variables with this prefix are embedded directly into the browser bundle at build time and shipped to every visitor.`;
        const remediation =
          `Move this credential server-side by removing the "${candidate.matchedPrefix}" prefix, ` +
          `reading it only inside server actions, API routes, or backend services, and rotating the exposed value.`;

        const severity: Severity = "HIGH";
        const repoId = options.repositoryId || "default";
        const baseFingerprint = computeFingerprint(repoId, file.filename, title, safeSnippet);
        const dynFp = computeDynamicFingerprint(repoId, file.filename, title, safeSnippet);

        findings.push({
          type: title,
          severity,
          description,
          remediation,
          fileLocation: file.filename,
          lineStart: line.number,
          lineEnd: line.number,
          codeSnippet: safeSnippet,
          fingerprint: baseFingerprint,
          dynamicFingerprint: dynFp.fingerprint,
          matchedSignatures: [CLIENT_ENV_RULE_IDS.CLIENT_EXPOSED_SECRET_ENV],
          confidence: "HIGH",
          confidenceReason: `Deterministic match for client-exposed variable "${candidate.varName}"`,
        });
      }
    }
  }

  return findings;
}
