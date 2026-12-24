/**
 * Deterministic Message Broker & Search Engine Credential Rules (#3070)
 *
 * Detects leaked connection URLs and privileged keys for message brokers and
 * search engines:
 *  1. AMQP / AMQPS URLs with embedded credentials (`SEC_BROKER_AMQP_CREDENTIALS`)
 *  2. NATS `.creds` credential files, NKey seeds, and credentialed URLs (`SEC_BROKER_NATS_CREDENTIALS`)
 *  3. Meilisearch master/admin API keys and search-only keys (`SEC_SEARCH_MEILISEARCH_KEY`)
 *  4. Typesense admin API keys and search-only keys (`SEC_SEARCH_TYPESENSE_KEY`)
 *
 * Severity policy:
 *  - Broker URL passwords, NATS `.creds`/NKey/tokens, and Search master/admin keys -> `HIGH`
 *  - Search-only keys (`searchKey`, `SEARCH_ONLY_API_KEY`, `SearchClient`, `NEXT_PUBLIC_*`) -> `LOW`
 *
 * Safeguards:
 *  - Masks embedded passwords inside URLs as well as all tokens/keys across
 *    `codeSnippet`, `description`, and fingerprints.
 *  - Ignores placeholders, empty strings, env lookups, and credential-less URLs.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText, REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const BROKER_SEARCH_RULE_IDS = {
  AMQP_CREDENTIALS: "SEC_BROKER_AMQP_CREDENTIALS",
  NATS_CREDENTIALS: "SEC_BROKER_NATS_CREDENTIALS",
  MEILISEARCH_KEY: "SEC_SEARCH_MEILISEARCH_KEY",
  TYPESENSE_KEY: "SEC_SEARCH_TYPESENSE_KEY",
} as const;

export type BrokerSearchRuleId =
  (typeof BROKER_SEARCH_RULE_IDS)[keyof typeof BROKER_SEARCH_RULE_IDS];

export type SearchKeyScope = "admin" | "search-only";

export interface BrokerSearchRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

interface ServiceMeta {
  ruleId: BrokerSearchRuleId;
  service: string;
  remediation: string;
}

const SERVICE_META: Record<BrokerSearchRuleId, ServiceMeta> = {
  [BROKER_SEARCH_RULE_IDS.AMQP_CREDENTIALS]: {
    ruleId: BROKER_SEARCH_RULE_IDS.AMQP_CREDENTIALS,
    service: "AMQP / RabbitMQ",
    remediation: [
      "1. Change the broker password immediately in RabbitMQ / AMQP management or rotate the cloud broker service credentials.",
      "2. Remove credentials from `amqp://` / `amqps://` connection URLs committed in code and inject `AMQP_URL` at runtime from a secret store.",
      "3. Prefer TLS (`amqps://`) with mTLS client certificates or scoped virtual-host permissions.",
    ].join("\n"),
  },
  [BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS]: {
    ruleId: BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS,
    service: "NATS",
    remediation: [
      "1. Revoke the leaked NATS user/NKey seed via `nsc` operator revocation list and issue a fresh `.creds` / NKey pair.",
      "2. Remove `.creds` files from version control (`git rm --cached *.creds`), add `*.creds` to `.gitignore`, and inject credentials via mounted runtime secrets.",
      "3. Enable TLS and per-subject publish/subscribe permissions on NATS accounts.",
    ].join("\n"),
  },
  [BROKER_SEARCH_RULE_IDS.MEILISEARCH_KEY]: {
    ruleId: BROKER_SEARCH_RULE_IDS.MEILISEARCH_KEY,
    service: "Meilisearch",
    remediation: [
      "1. Rotate the compromised Meilisearch master or API key immediately (restarting the server with a new `--master-key` or deleting/rolling the key via `DELETE /keys/{key}` / `PATCH /keys/{key}`).",
      "2. Never expose master or admin keys in repositories or frontend code; load them only on trusted backend servers.",
      "3. Issue strictly scoped, index-restricted search-only API keys for client queries.",
    ].join("\n"),
  },
  [BROKER_SEARCH_RULE_IDS.TYPESENSE_KEY]: {
    ruleId: BROKER_SEARCH_RULE_IDS.TYPESENSE_KEY,
    service: "Typesense",
    remediation: [
      "1. Rotate the leaked Typesense API key immediately (replace `--api-key` bootstrap key or revoke via `DELETE /keys/{id}`).",
      "2. Store admin/bootstrap keys solely in backend secret managers and never commit them to client or application source.",
      "3. Generate scoped, collection-restricted search-only or ephemeral scoped keys (`client.keys().generateScopedSearchKey`) for frontend search.",
    ].join("\n"),
  },
};

const GENERIC_PLACEHOLDER_RE =
  /^(?:your[_-][A-Za-z0-9_-]*|placeholder[A-Za-z0-9_-]*|dummy[A-Za-z0-9_-]*|example[A-Za-z0-9_-]*|sample[A-Za-z0-9_-]*|changeme[A-Za-z0-9_-]*|replace[_-]me[A-Za-z0-9_-]*|test[_-](?:api[_-]?)?(?:key|secret|token|pass)[A-Za-z0-9_-]*|fake[A-Za-z0-9_-]*|mock[A-Za-z0-9_-]*|redacted|masked|omitted|hidden|none|null|undefined|\$\{[^}]+\}|\$\([^)]+\)|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>|process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv)/i;

// 1. AMQP / AMQPS URL with embedded username:password@host
const AMQP_URL_CRED_RE =
  /\b(amqps?):\/\/([^:/\s"'`<>]{1,128}):([^@\s"'`<>]{3,256})@([A-Za-z0-9._-]+(?::\d{1,5})?(?:\/[^\s"'`<>]*)?)/gi;

// 2. NATS .creds, NKey seeds, and credentialed URLs
const NATS_CREDS_BEGIN_RE =
  /-----BEGIN[ \t]+(?:NATS[ \t]+USER[ \t]+JWT|USER[ \t]+NKEY[ \t]+SEED)-{5,}/i;
const NATS_NKEY_SEED_RE = /\b(S[UAO][A-Z2-7]{52,60})\b/g;
const NATS_URL_CRED_RE =
  /\b(nats(?:s|tls)?):\/\/([^:/\s"'`<>]{1,128}):([^@\s"'`<>]{3,256})@([A-Za-z0-9._-]+(?::\d{1,5})?)/gi;
const NATS_URL_TOKEN_RE =
  /\b(nats(?:s|tls)?):\/\/([A-Za-z0-9_-]{16,128})@([A-Za-z0-9._-]+(?::\d{1,5})?)/gi;
const NATS_EXPLICIT_SECRET_RE =
  /\b(NATS_(?:TOKEN|AUTH_TOKEN|USER_JWT|NKEY_SEED|SEED|PASSWORD|CREDS_CONTENT)|nats_?(?:token|nkey_?seed|password)|natsToken)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{12,256})["']?/gi;

// 3. Meilisearch master/admin and search-only keys
const MEILISEARCH_FILE_CTX_RE = /\b(?:meilisearch|MeiliSearch|MEILI_|MEILISEARCH_)\b/i;
const MEILI_EXPLICIT_ADMIN_KEY_RE =
  /\b(MEILISEARCH_(?:MASTER|ADMIN|PRIVATE)_KEY|MEILI_(?:MASTER|ADMIN)_KEY|MEILISEARCH_API_KEY|MEILI_API_KEY|meiliMasterKey|meilisearchAdminKey)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{12,256})["']?/gi;
const MEILI_EXPLICIT_SEARCH_KEY_RE =
  /\b((?:NEXT_PUBLIC_|VITE_)?(?:MEILISEARCH|MEILI)_(?:PUBLIC_)?SEARCH(?:_ONLY)?(?:_API)?_KEY|meiliSearchKey|meilisearchSearchKey)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{12,256})["']?/gi;
const MEILI_CTX_KEY_RE =
  /\b(masterKey|adminApiKey|adminKey|apiKey|searchKey|searchApiKey|publicSearchKey)\b["']?[ \t]*[:=][ \t]*["']([A-Za-z0-9_-]{16,256})["']/g;

// 4. Typesense admin/bootstrap and search-only keys
const TYPESENSE_FILE_CTX_RE = /\b(?:typesense|Typesense|TYPESENSE_|X-TYPESENSE-API-KEY)\b/i;
const TYPESENSE_EXPLICIT_ADMIN_KEY_RE =
  /\b(TYPESENSE_(?:ADMIN_API|ADMIN|MASTER|BOOTSTRAP|API)_KEY|X-TYPESENSE-API-KEY|typesenseAdminApiKey|typesenseApiKey)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{12,256})["']?/gi;
const TYPESENSE_EXPLICIT_SEARCH_KEY_RE =
  /\b((?:NEXT_PUBLIC_|VITE_)?TYPESENSE_(?:PUBLIC_)?SEARCH(?:_ONLY)?(?:_API)?_KEY|typesenseSearchKey|typesenseSearchOnlyKey)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{12,256})["']?/gi;
const TYPESENSE_CTX_KEY_RE =
  /\b(adminApiKey|apiKey|api_key|searchOnlyApiKey|searchKey)\b["']?[ \t]*[:=][ \t]*["']([A-Za-z0-9_-]{16,256})["']/g;

const SEARCH_ONLY_CUE_RE = /(?:search[_-]?only|SearchClient|default search|public[_-]?search)/i;
const ADMIN_CUE_RE = /(?:master|admin|bootstrap|default admin|all indexes)/i;

const MAX_SCAN_LINES = 4000;
const MAX_LINE_CHARS = 8192;

function extractLines(file: FileChange): AnalyzedLine[] {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content
      .replace(/\r\n/g, "\n")
      .split("\n")
      .slice(0, MAX_SCAN_LINES)
      .map((content, idx) => ({
        number: idx + 1,
        content: content.length > MAX_LINE_CHARS ? content.slice(0, MAX_LINE_CHARS) : content,
        kind: "added" as const,
      }));
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return [];
  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines.slice(0, MAX_SCAN_LINES).map((line) => ({
          number: line.number,
          content:
            line.content.length > MAX_LINE_CHARS
              ? line.content.slice(0, MAX_LINE_CHARS)
              : line.content,
          kind: line.kind,
        }));
      }
    } catch {
      // Fall through
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .slice(0, MAX_SCAN_LINES)
    .map((content, idx) => ({
      number: idx + 1,
      content: content.length > MAX_LINE_CHARS ? content.slice(0, MAX_LINE_CHARS) : content,
      kind: "added" as const,
    }));
}

function stripOuterQuotes(val: string): string {
  const trimmed = val.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith("`") && trimmed.endsWith("`")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isLowEntropyRepeats(val: string): boolean {
  if (/^(.)\1{8,}$/.test(val)) return true;
  const unique = new Set(val).size;
  return val.length >= 12 && unique <= 3;
}

function isSkippableSecret(
  raw: string,
  customPlaceholders: readonly string[],
  minLen = 12,
): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < minLen) return true;
  if (GENERIC_PLACEHOLDER_RE.test(trimmed)) return true;
  if (isLowEntropyRepeats(trimmed)) return true;
  if (/^(?:[xX*.-]{4,}|0{6,}|123456\d*)$/.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

function execAll(pattern: RegExp, text: string, onMatch: (match: RegExpExecArray) => void): void {
  pattern.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = pattern.exec(text)) !== null) {
    if (m.index === pattern.lastIndex) pattern.lastIndex += 1;
    onMatch(m);
    if (!pattern.global) break;
  }
}

function isNatsCredsFilename(filename: string): boolean {
  const base = path.posix.basename(filename.trim().replace(/\\/g, "/")).toLowerCase();
  return base.endsWith(".creds");
}

function classifySearchScope(varNameOrLine: string, fileLineText: string): SearchKeyScope {
  if (/search/i.test(varNameOrLine) || SEARCH_ONLY_CUE_RE.test(fileLineText)) {
    if (!ADMIN_CUE_RE.test(varNameOrLine)) {
      return "search-only";
    }
  }
  return "admin";
}

/**
 * Runs deterministic detectors for AMQP/AMQPS credentialed URLs, NATS `.creds`/NKey/URLs,
 * and Meilisearch & Typesense master/admin vs search-only API keys (#3070).
 */
export function runBrokerSearchRules(
  fileChanges: readonly FileChange[],
  options: BrokerSearchRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "brokerSearch",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  const emitFinding = (params: {
    file: FileChange;
    line: AnalyzedLine;
    ruleId: BrokerSearchRuleId;
    severity: Severity;
    detailLabel: string;
    rawSecret: string;
    fingerprintTag: string;
  }): void => {
    const { file, line, ruleId, severity, detailLabel, rawSecret, fingerprintTag } = params;
    if (filter.isRuleDisabled(ruleId)) return;

    const dedupKey = `${file.filename}:${line.number}:${ruleId}:${fingerprintTag}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const meta = SERVICE_META[ruleId];
    const maskedVal = maskSecretValue(rawSecret);
    const trimmedLine = line.content.trim();
    const snippetBase =
      rawSecret.length >= 3 && trimmedLine.includes(rawSecret)
        ? trimmedLine.split(rawSecret).join(REDACTION_PLACEHOLDER)
        : trimmedLine;
    const maskedSnippet = maskFindingText(snippetBase);

    const description = `[${meta.ruleId}] (${meta.service} / CWE-798) Exposed ${detailLabel} (\`${maskedVal}\`) in \`${file.filename}\` (line ${line.number}).\n\n${meta.remediation}`;
    const standardFp = computeFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${meta.ruleId}:${fingerprintTag}:${maskedVal}`,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${meta.ruleId}:${fingerprintTag}:${maskedVal}`,
    );

    findings.push({
      type: "Secret",
      category: "secret",
      severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic ${meta.service} credential rule: ${meta.ruleId}`,
      fileLocation: file.filename,
      lineStart: line.number,
      lineEnd: line.number,
      codeSnippet: maskedSnippet,
      description,
      remediation: meta.remediation,
      guidance: meta.remediation,
      cwe: "CWE-798",
      matchedSignatures: [meta.ruleId],
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
    });
  };

  for (const file of fileChanges) {
    const lines = extractLines(file);
    if (lines.length === 0) continue;

    const fileText = `${file.filename}\n${lines.map((l) => l.content).join("\n")}`;
    const hasMeiliCtx = MEILISEARCH_FILE_CTX_RE.test(fileText);
    const hasTypesenseCtx = TYPESENSE_FILE_CTX_RE.test(fileText);
    const isNatsFile = isNatsCredsFilename(file.filename) || NATS_CREDS_BEGIN_RE.test(fileText);

    let inNatsCredsBlock = false;
    let emittedNatsCredsFileNotice = false;

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;
      const text = line.content;
      const trimmed = text.trim();

      if (NATS_CREDS_BEGIN_RE.test(trimmed)) {
        inNatsCredsBlock = true;
        if (!emittedNatsCredsFileNotice) {
          emittedNatsCredsFileNotice = true;
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS,
            severity: "HIGH",
            detailLabel: "NATS `.creds` credential block",
            rawSecret: trimmed,
            fingerprintTag: "nats-creds-header",
          });
        }
        continue;
      }
      if (
        /-----END[ \t]+(?:NATS[ \t]+USER[ \t]+JWT|USER[ \t]+NKEY[ \t]+SEED)-{5,}/i.test(trimmed)
      ) {
        inNatsCredsBlock = false;
        continue;
      }

      if (trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith("*")) continue;

      // 1. AMQP / AMQPS URLs with embedded credentials
      if (!filter.isRuleDisabled(BROKER_SEARCH_RULE_IDS.AMQP_CREDENTIALS)) {
        execAll(AMQP_URL_CRED_RE, text, (m) => {
          const scheme = m[1]!;
          const password = m[3]!;
          if (isSkippableSecret(password, customPlaceholders, 3)) return;
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.AMQP_CREDENTIALS,
            severity: "HIGH",
            detailLabel: `${scheme.toUpperCase()} URL embedded password`,
            rawSecret: password,
            fingerprintTag: `amqp-url:${scheme.toLowerCase()}`,
          });
        });
      }

      // 2. NATS .creds, NKey seeds, tokens, and credentialed URLs
      if (!filter.isRuleDisabled(BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS)) {
        execAll(NATS_NKEY_SEED_RE, text, (m) => {
          const seed = m[1]!;
          if (isSkippableSecret(seed, customPlaceholders, 24)) return;
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS,
            severity: "HIGH",
            detailLabel: "NATS private NKey seed",
            rawSecret: seed,
            fingerprintTag: "nats-nkey-seed",
          });
        });

        if (
          isNatsFile &&
          inNatsCredsBlock &&
          /^eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}/.test(trimmed)
        ) {
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS,
            severity: "HIGH",
            detailLabel: "NATS user JWT credential",
            rawSecret: trimmed,
            fingerprintTag: "nats-user-jwt",
          });
        }

        execAll(NATS_URL_CRED_RE, text, (m) => {
          const password = m[3]!;
          if (isSkippableSecret(password, customPlaceholders, 3)) return;
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS,
            severity: "HIGH",
            detailLabel: "NATS URL embedded password",
            rawSecret: password,
            fingerprintTag: "nats-url-password",
          });
        });

        execAll(NATS_URL_TOKEN_RE, text, (m) => {
          const token = m[2]!;
          if (isSkippableSecret(token, customPlaceholders, 16)) return;
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS,
            severity: "HIGH",
            detailLabel: "NATS URL embedded auth token",
            rawSecret: token,
            fingerprintTag: "nats-url-token",
          });
        });

        execAll(NATS_EXPLICIT_SECRET_RE, text, (m) => {
          const secret = stripOuterQuotes(m[2]!);
          if (isSkippableSecret(secret, customPlaceholders, 12)) return;
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS,
            severity: "HIGH",
            detailLabel: `NATS credential (\`${m[1]}\`)`,
            rawSecret: secret,
            fingerprintTag: `nats-var:${m[1]}`,
          });
        });
      }

      // 3. Meilisearch master/admin vs search-only API keys
      if (!filter.isRuleDisabled(BROKER_SEARCH_RULE_IDS.MEILISEARCH_KEY)) {
        execAll(MEILI_EXPLICIT_ADMIN_KEY_RE, text, (m) => {
          const varName = m[1]!;
          const rawKey = stripOuterQuotes(m[2]!);
          if (isSkippableSecret(rawKey, customPlaceholders, 12)) return;
          const scope = classifySearchScope(varName, text);
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.MEILISEARCH_KEY,
            severity: scope === "search-only" ? "LOW" : "HIGH",
            detailLabel:
              scope === "search-only"
                ? "Meilisearch search-only API key"
                : "Meilisearch master/admin API key",
            rawSecret: rawKey,
            fingerprintTag: `meili:${scope}:${varName}`,
          });
        });

        execAll(MEILI_EXPLICIT_SEARCH_KEY_RE, text, (m) => {
          const varName = m[1]!;
          const rawKey = stripOuterQuotes(m[2]!);
          if (isSkippableSecret(rawKey, customPlaceholders, 12)) return;
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.MEILISEARCH_KEY,
            severity: "LOW",
            detailLabel: "Meilisearch search-only API key",
            rawSecret: rawKey,
            fingerprintTag: `meili:search-only:${varName}`,
          });
        });

        if (hasMeiliCtx) {
          execAll(MEILI_CTX_KEY_RE, text, (m) => {
            const propName = m[1]!;
            const rawKey = m[2]!;
            if (isSkippableSecret(rawKey, customPlaceholders, 16)) return;
            const scope = classifySearchScope(propName, text);
            emitFinding({
              file,
              line,
              ruleId: BROKER_SEARCH_RULE_IDS.MEILISEARCH_KEY,
              severity: scope === "search-only" ? "LOW" : "HIGH",
              detailLabel:
                scope === "search-only"
                  ? `Meilisearch search-only key (\`${propName}\`)`
                  : `Meilisearch master/admin key (\`${propName}\`)`,
              rawSecret: rawKey,
              fingerprintTag: `meili:${scope}:${propName}`,
            });
          });
        }
      }

      // 4. Typesense admin vs search-only API keys
      if (!filter.isRuleDisabled(BROKER_SEARCH_RULE_IDS.TYPESENSE_KEY)) {
        execAll(TYPESENSE_EXPLICIT_ADMIN_KEY_RE, text, (m) => {
          const varName = m[1]!;
          const rawKey = stripOuterQuotes(m[2]!);
          if (isSkippableSecret(rawKey, customPlaceholders, 12)) return;
          const scope = classifySearchScope(varName, text);
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.TYPESENSE_KEY,
            severity: scope === "search-only" ? "LOW" : "HIGH",
            detailLabel:
              scope === "search-only" ? "Typesense search-only API key" : "Typesense admin API key",
            rawSecret: rawKey,
            fingerprintTag: `typesense:${scope}:${varName}`,
          });
        });

        execAll(TYPESENSE_EXPLICIT_SEARCH_KEY_RE, text, (m) => {
          const varName = m[1]!;
          const rawKey = stripOuterQuotes(m[2]!);
          if (isSkippableSecret(rawKey, customPlaceholders, 12)) return;
          emitFinding({
            file,
            line,
            ruleId: BROKER_SEARCH_RULE_IDS.TYPESENSE_KEY,
            severity: "LOW",
            detailLabel: "Typesense search-only API key",
            rawSecret: rawKey,
            fingerprintTag: `typesense:search-only:${varName}`,
          });
        });

        if (hasTypesenseCtx) {
          execAll(TYPESENSE_CTX_KEY_RE, text, (m) => {
            const propName = m[1]!;
            const rawKey = m[2]!;
            if (isSkippableSecret(rawKey, customPlaceholders, 16)) return;
            const scope = classifySearchScope(propName, text);
            emitFinding({
              file,
              line,
              ruleId: BROKER_SEARCH_RULE_IDS.TYPESENSE_KEY,
              severity: scope === "search-only" ? "LOW" : "HIGH",
              detailLabel:
                scope === "search-only"
                  ? `Typesense search-only key (\`${propName}\`)`
                  : `Typesense admin key (\`${propName}\`)`,
              rawSecret: rawKey,
              fingerprintTag: `typesense:${scope}:${propName}`,
            });
          });
        }
      }
    }
  }

  return findings;
}
