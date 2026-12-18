/**
 * Deterministic Security Rules for Exported API Collections & HAR Captures (#2836)
 *
 * Recognises:
 *  - Postman Collections (`*.postman_collection.json` or schema/structure match)
 *  - Postman Environments (`*.postman_environment.json` or `_postman_variable_scope: "environment"`)
 *  - HTTP Archive Captures (`*.har` or `{ "log": { "entries": [...] } }`)
 *
 * Inspects auth blocks (bearer, apikey, basic, oauth2, etc.), request/response headers
 * (Authorization, Proxy-Authorization, X-API-Key, Cookie, Set-Cookie, etc.), variable
 * entries, and HAR cookies for credentials and session tokens, reporting the request
 * or variable name and masking secret literals in every finding.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { isPlaceholder, maskSecretValue, SECRET_FAMILIES } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import type { Severity } from "@/lib/severity";

export type ApiArtifactKind = "postman-collection" | "postman-environment" | "har";

export const API_COLLECTION_HAR_RULE_IDS = {
  POSTMAN_COLLECTION_CREDENTIAL: "SEC_POSTMAN_COLLECTION_CREDENTIAL",
  POSTMAN_ENV_SECRET: "SEC_POSTMAN_ENV_SECRET",
  HAR_CREDENTIAL_OR_COOKIE: "SEC_HAR_CREDENTIAL_OR_COOKIE",
} as const;

export type ApiCollectionHarRuleId =
  (typeof API_COLLECTION_HAR_RULE_IDS)[keyof typeof API_COLLECTION_HAR_RULE_IDS];

export interface ApiCollectionHarRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface TextLine {
  number: number;
  content: string;
  isAdded: boolean;
}

const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "api-key",
  "apikey",
  "x-functions-key",
  "x-amz-security-token",
  "cookie",
  "set-cookie",
  "x-csrf-token",
  "x-xsrf-token",
]);

const SENSITIVE_KEY_NAME_PATTERN =
  /(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API[_-]?KEY|APIKEY|AUTH|BEARER|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CLIENT[_-]?SECRET|SESSION|COOKIE|JWT|CREDENTIAL|SIGNING[_-]?KEY)/i;

const EXTRA_CREDENTIAL_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  { name: "Stripe Secret Key", pattern: /\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9]{12,}\b/ },
  { name: "Stripe Webhook Secret", pattern: /\bwhsec_[A-Za-z0-9]{16,}\b/ },
  {
    name: "OpenAI / Anthropic API Key",
    pattern: /\bsk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,}\b/,
  },
  { name: "GitLab Personal Access Token", pattern: /\bglpat-[A-Za-z0-9_-]{16,}\b/ },
  { name: "JWT", pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { name: "Bearer Token", pattern: /\bBearer\s+([A-Za-z0-9\-._~+/]{10,}=*)/i },
  { name: "Basic Auth Header", pattern: /\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})/i },
];

function isJsonOrHarFilename(filename: string): boolean {
  const lower = filename.toLowerCase();
  return lower.endsWith(".json") || lower.endsWith(".har");
}

function getFilenameHint(filename: string): ApiArtifactKind | null {
  const lower = filename.toLowerCase();
  if (lower.endsWith(".har") || /(?:^|\/)[^/]*\.har$/.test(lower)) {
    return "har";
  }
  if (lower.endsWith(".postman_collection.json") || lower.includes("postman_collection")) {
    return "postman-collection";
  }
  if (lower.endsWith(".postman_environment.json") || lower.includes("postman_environment")) {
    return "postman-environment";
  }
  return null;
}

function detectArtifactKindFromParsed(
  data: unknown,
  filenameHint: ApiArtifactKind | null,
): ApiArtifactKind | null {
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return null;
  }
  const obj = data as Record<string, unknown>;

  if (
    obj.log &&
    typeof obj.log === "object" &&
    !Array.isArray(obj.log) &&
    Array.isArray((obj.log as Record<string, unknown>).entries)
  ) {
    return "har";
  }

  if (
    obj._postman_variable_scope === "environment" ||
    (Array.isArray(obj.values) &&
      typeof obj.name === "string" &&
      (filenameHint === "postman-environment" ||
        typeof obj._postman_exported_at === "string" ||
        typeof obj._postman_exported_using === "string"))
  ) {
    return "postman-environment";
  }

  if (
    obj.info &&
    typeof obj.info === "object" &&
    !Array.isArray(obj.info) &&
    (String((obj.info as Record<string, unknown>).schema || "").includes("getpostman.com") ||
      typeof (obj.info as Record<string, unknown>)._postman_id === "string" ||
      Array.isArray(obj.item))
  ) {
    return "postman-collection";
  }

  if (filenameHint === "postman-collection" && Array.isArray(obj.item)) {
    return "postman-collection";
  }

  return null;
}

function extractSourceAndLines(file: FileChange): { rawText: string; lines: TextLine[] } | null {
  if (file.content && file.content.trim()) {
    const patchAddedSet = new Set<number>();
    if (file.patch && file.patch.includes("@@")) {
      try {
        const parsed = parseUnifiedPatch(file.patch);
        for (const l of parsed.lines) {
          if (l.kind === "added") patchAddedSet.add(l.number);
        }
      } catch {
        // Ignore malformed patch header
      }
    }
    const rawLines = file.content.replace(/\r\n/g, "\n").split("\n");
    return {
      rawText: file.content,
      lines: rawLines.map((content, idx) => ({
        number: idx + 1,
        content,
        isAdded: patchAddedSet.size > 0 ? patchAddedSet.has(idx + 1) : true,
      })),
    };
  }

  if (!file.patch || !file.patch.trim()) return null;

  if (file.patch.includes("@@")) {
    try {
      const parsed = parseUnifiedPatch(file.patch);
      if (parsed.lines.length > 0) {
        return {
          rawText: parsed.lines.map((l) => l.content).join("\n"),
          lines: parsed.lines.map((l) => ({
            number: l.number,
            content: l.content,
            isAdded: l.kind === "added",
          })),
        };
      }
    } catch {
      // Fall through to resilient extraction
    }
  }

  const rawLines = file.patch.replace(/\r\n/g, "\n").split("\n");
  const hasDiffPrefix = rawLines.some((l) => l.startsWith("+") || l.startsWith("-"));
  const lines: TextLine[] = [];
  let lineNum = 1;
  for (const raw of rawLines) {
    if (hasDiffPrefix && (raw.startsWith("+++") || raw.startsWith("---"))) continue;
    if (hasDiffPrefix && raw.startsWith("+")) {
      lines.push({ number: lineNum, content: raw.slice(1), isAdded: true });
      lineNum++;
    } else if (hasDiffPrefix && raw.startsWith("-")) {
      continue;
    } else if (hasDiffPrefix && raw.startsWith(" ")) {
      lines.push({ number: lineNum, content: raw.slice(1), isAdded: false });
      lineNum++;
    } else {
      lines.push({ number: lineNum, content: raw, isAdded: true });
      lineNum++;
    }
  }
  return {
    rawText: lines.map((l) => l.content).join("\n"),
    lines,
  };
}

function isPlaceholderOrTemplateValue(
  value: string,
  customPlaceholders: readonly string[] = [],
): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;

  // Postman {{var}}, shell ${VAR}, template <placeholder>
  if (/^\{\{[^}]+\}\}$/.test(trimmed)) return true;
  if (/^\$\{[^}]+\}$/.test(trimmed)) return true;
  if (/^<[A-Za-z0-9_.\-\s]+>$/.test(trimmed)) return true;
  if (/^(?:Bearer|Basic|Token|ApiKey)\s+(?:\{\{[^}]+\}\}|\$\{[^}]+\}|<[^>]+>)$/i.test(trimmed)) {
    return true;
  }
  if (/^(?:true|false|null|undefined|none|empty)$/i.test(trimmed)) return true;

  if (isPlaceholder(trimmed, [...customPlaceholders])) {
    return true;
  }

  return false;
}

function matchStrongCredential(value: string): string | null {
  for (const family of SECRET_FAMILIES) {
    if (family.id === "quoted-secret-assignment") continue;
    const flags = family.pattern.flags.replace("g", "");
    const re = new RegExp(family.pattern.source, flags);
    const m = re.exec(value);
    if (m) return m[0];
  }
  for (const extra of EXTRA_CREDENTIAL_PATTERNS) {
    const m = extra.pattern.exec(value);
    if (m) {
      return m[1] || m[0];
    }
  }
  return null;
}

function findValueLine(
  lines: readonly TextLine[],
  value: string,
  preferAdded = true,
): TextLine | null {
  const escaped = value.slice(0, 80);
  const candidates = lines.filter((l) => l.content.includes(escaped));
  if (candidates.length === 0) return null;
  if (preferAdded) {
    const added = candidates.find((c) => c.isAdded);
    if (added) return added;
  }
  return candidates[0] ?? null;
}

function maskSecretInSnippet(rawLine: string, secretValue: string): string {
  const trimmed = rawLine.trim();
  const masked = maskSecretValue(secretValue);
  const replaced = trimmed.includes(secretValue)
    ? trimmed.split(secretValue).join(masked)
    : trimmed;
  return maskFindingText(replaced);
}

interface RawArtifactFinding {
  ruleId: ApiCollectionHarRuleId;
  severity: Severity;
  title: string;
  targetName: string;
  line: number;
  codeSnippet: string;
  description: string;
  remediation: string;
}

function inspectAuthObject(
  auth: unknown,
  contextLabel: string,
  lines: readonly TextLine[],
  customPlaceholders: readonly string[],
  findings: RawArtifactFinding[],
): void {
  if (!auth || typeof auth !== "object" || Array.isArray(auth)) return;
  const authObj = auth as Record<string, unknown>;
  const authType = typeof authObj.type === "string" ? authObj.type : "auth";

  const entries = authObj[authType];
  const candidateArrays: unknown[] = [];
  if (Array.isArray(entries)) candidateArrays.push(entries);
  for (const key of ["bearer", "apikey", "basic", "oauth2", "oauth1", "digest", "hawk"]) {
    if (Array.isArray(authObj[key]) && authObj[key] !== entries) {
      candidateArrays.push(authObj[key]);
    }
  }

  for (const arr of candidateArrays) {
    for (const entry of arr as unknown[]) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const item = entry as Record<string, unknown>;
      const keyName = typeof item.key === "string" ? item.key : authType;
      const rawValue = typeof item.value === "string" ? item.value.trim() : "";
      if (!rawValue || isPlaceholderOrTemplateValue(rawValue, customPlaceholders)) continue;

      const isCredentialField =
        keyName.toLowerCase() === "token" ||
        keyName.toLowerCase() === "password" ||
        keyName.toLowerCase() === "value" ||
        keyName.toLowerCase() === "accesstoken" ||
        keyName.toLowerCase() === "clientsecret" ||
        keyName.toLowerCase() === "secret" ||
        SENSITIVE_KEY_NAME_PATTERN.test(keyName);

      const strong = matchStrongCredential(rawValue);
      if (!isCredentialField && !strong) continue;

      const secretToMask = strong || rawValue;
      const matchedLine = findValueLine(lines, rawValue);
      const lineNum = matchedLine?.number ?? 1;
      const snippet = matchedLine
        ? maskSecretInSnippet(matchedLine.content, secretToMask)
        : `${keyName}: ${maskSecretValue(secretToMask)}`;

      findings.push({
        ruleId: API_COLLECTION_HAR_RULE_IDS.POSTMAN_COLLECTION_CREDENTIAL,
        severity: "HIGH",
        title: `Exposed Credential in Postman Auth (${contextLabel})`,
        targetName: contextLabel,
        line: lineNum,
        codeSnippet: snippet,
        description: `Postman collection request/scope "${contextLabel}" stores a hardcoded ${authType} credential (${keyName}) in its auth block.`,
        remediation: `Replace the literal credential in "${contextLabel}" with a Postman variable (e.g., {{${keyName.toUpperCase()}}}) and scrub exported collections before committing.`,
      });
    }
  }
}

function inspectPostmanCollection(
  doc: Record<string, unknown>,
  lines: readonly TextLine[],
  customPlaceholders: readonly string[],
): RawArtifactFinding[] {
  const findings: RawArtifactFinding[] = [];
  const collectionName =
    doc.info &&
    typeof doc.info === "object" &&
    typeof (doc.info as Record<string, unknown>).name === "string"
      ? String((doc.info as Record<string, unknown>).name)
      : "Collection";

  // Top-level auth block
  if (doc.auth) {
    inspectAuthObject(doc.auth, collectionName, lines, customPlaceholders, findings);
  }

  // Top-level collection variables
  if (Array.isArray(doc.variable)) {
    for (const v of doc.variable) {
      if (!v || typeof v !== "object" || Array.isArray(v)) continue;
      const vObj = v as Record<string, unknown>;
      const varName =
        typeof vObj.key === "string"
          ? vObj.key
          : typeof vObj.id === "string"
            ? vObj.id
            : "variable";
      const val = typeof vObj.value === "string" ? vObj.value.trim() : "";
      if (!val || isPlaceholderOrTemplateValue(val, customPlaceholders)) continue;
      const strong = matchStrongCredential(val);
      if (!strong && !SENSITIVE_KEY_NAME_PATTERN.test(varName)) continue;

      const matchedLine = findValueLine(lines, val);
      findings.push({
        ruleId: API_COLLECTION_HAR_RULE_IDS.POSTMAN_COLLECTION_CREDENTIAL,
        severity: "HIGH",
        title: `Exposed Collection Variable Credential (${varName})`,
        targetName: varName,
        line: matchedLine?.number ?? 1,
        codeSnippet: matchedLine
          ? maskSecretInSnippet(matchedLine.content, strong || val)
          : `${varName}=${maskSecretValue(strong || val)}`,
        description: `Postman collection variable "${varName}" contains a hardcoded secret or token value.`,
        remediation: `Clear the initial value of "${varName}" before exporting the Postman collection.`,
      });
    }
  }

  const walkItems = (items: unknown, prefixPath: string[]) => {
    if (!Array.isArray(items)) return;
    for (const item of items) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const entry = item as Record<string, unknown>;
      const itemName =
        typeof entry.name === "string" && entry.name.trim() ? entry.name.trim() : "Unnamed Request";
      const fullPath = [...prefixPath, itemName].join(" / ");

      if (entry.auth) {
        inspectAuthObject(entry.auth, fullPath, lines, customPlaceholders, findings);
      }

      if (entry.request && typeof entry.request === "object" && !Array.isArray(entry.request)) {
        const req = entry.request as Record<string, unknown>;
        if (req.auth) {
          inspectAuthObject(req.auth, fullPath, lines, customPlaceholders, findings);
        }

        if (Array.isArray(req.header)) {
          for (const hdr of req.header) {
            if (!hdr || typeof hdr !== "object" || Array.isArray(hdr)) continue;
            const hdrObj = hdr as Record<string, unknown>;
            if (hdrObj.disabled === true) continue;
            const hdrName = typeof hdrObj.key === "string" ? hdrObj.key.trim() : "";
            const hdrVal = typeof hdrObj.value === "string" ? hdrObj.value.trim() : "";
            if (!hdrName || !hdrVal || isPlaceholderOrTemplateValue(hdrVal, customPlaceholders)) {
              continue;
            }
            const strong = matchStrongCredential(hdrVal);
            if (!SENSITIVE_HEADER_NAMES.has(hdrName.toLowerCase()) && !strong) {
              continue;
            }
            const secretToMask = strong || hdrVal;
            const matchedLine = findValueLine(lines, hdrVal);
            findings.push({
              ruleId: API_COLLECTION_HAR_RULE_IDS.POSTMAN_COLLECTION_CREDENTIAL,
              severity: "HIGH",
              title: `Exposed Header Credential in Postman Request (${fullPath})`,
              targetName: fullPath,
              line: matchedLine?.number ?? 1,
              codeSnippet: matchedLine
                ? maskSecretInSnippet(matchedLine.content, secretToMask)
                : `${hdrName}: ${maskSecretValue(secretToMask)}`,
              description: `Postman request "${fullPath}" contains a hardcoded credential in header "${hdrName}".`,
              remediation: `Use a Postman variable placeholder (e.g., {{${hdrName.toUpperCase().replace(/-/g, "_")}}}) in "${fullPath}" instead of exporting live header values.`,
            });
          }
        }
      }

      if (Array.isArray(entry.item)) {
        walkItems(entry.item, [...prefixPath, itemName]);
      }
    }
  };

  walkItems(doc.item, []);
  return findings;
}

function inspectPostmanEnvironment(
  doc: Record<string, unknown>,
  lines: readonly TextLine[],
  customPlaceholders: readonly string[],
): RawArtifactFinding[] {
  const findings: RawArtifactFinding[] = [];
  if (!Array.isArray(doc.values)) return findings;

  for (const v of doc.values) {
    if (!v || typeof v !== "object" || Array.isArray(v)) continue;
    const entry = v as Record<string, unknown>;
    if (entry.enabled === false) continue;

    const varName = typeof entry.key === "string" ? entry.key.trim() : "";
    const val = typeof entry.value === "string" ? entry.value.trim() : "";
    if (!varName || !val || isPlaceholderOrTemplateValue(val, customPlaceholders)) {
      continue;
    }

    const strong = matchStrongCredential(val);
    const isSecretType = entry.type === "secret" || SENSITIVE_KEY_NAME_PATTERN.test(varName);
    if (!strong && !isSecretType) continue;

    const secretToMask = strong || val;
    const matchedLine = findValueLine(lines, val);
    findings.push({
      ruleId: API_COLLECTION_HAR_RULE_IDS.POSTMAN_ENV_SECRET,
      severity: "HIGH",
      title: `Exposed Secret in Postman Environment (${varName})`,
      targetName: varName,
      line: matchedLine?.number ?? 1,
      codeSnippet: matchedLine
        ? maskSecretInSnippet(matchedLine.content, secretToMask)
        : `${varName}=${maskSecretValue(secretToMask)}`,
      description: `Postman environment variable "${varName}" stores a real credential or API key.`,
      remediation: `Clear sensitive values in the exported Postman environment JSON (set "${varName}" to "" or use a non-committed Current Value in Postman) and rotate the exposed credential.`,
    });
  }

  return findings;
}

function inspectHarCapture(
  doc: Record<string, unknown>,
  lines: readonly TextLine[],
  customPlaceholders: readonly string[],
): RawArtifactFinding[] {
  const findings: RawArtifactFinding[] = [];
  const log = doc.log as Record<string, unknown> | undefined;
  const entries = Array.isArray(log?.entries) ? (log!.entries as unknown[]) : [];

  for (let idx = 0; idx < entries.length; idx++) {
    const rawEntry = entries[idx];
    if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) continue;
    const entry = rawEntry as Record<string, unknown>;

    const req =
      entry.request && typeof entry.request === "object" && !Array.isArray(entry.request)
        ? (entry.request as Record<string, unknown>)
        : null;
    const res =
      entry.response && typeof entry.response === "object" && !Array.isArray(entry.response)
        ? (entry.response as Record<string, unknown>)
        : null;

    const method = typeof req?.method === "string" ? req.method : "REQUEST";
    const urlStr = typeof req?.url === "string" ? req.url.split("?")[0] : `entry#${idx + 1}`;
    const requestLabel = `${method} ${urlStr}`;

    const inspectHarHeaders = (headers: unknown, direction: "request" | "response") => {
      if (!Array.isArray(headers)) return;
      for (const h of headers) {
        if (!h || typeof h !== "object" || Array.isArray(h)) continue;
        const hObj = h as Record<string, unknown>;
        const name = typeof hObj.name === "string" ? hObj.name.trim() : "";
        const value = typeof hObj.value === "string" ? hObj.value.trim() : "";
        if (!name || !value || isPlaceholderOrTemplateValue(value, customPlaceholders)) continue;

        const lower = name.toLowerCase();
        const strong = matchStrongCredential(value);
        if (!SENSITIVE_HEADER_NAMES.has(lower) && !strong) continue;

        const secretToMask = strong || value;
        const matchedLine = findValueLine(lines, value);
        findings.push({
          ruleId: API_COLLECTION_HAR_RULE_IDS.HAR_CREDENTIAL_OR_COOKIE,
          severity: "HIGH",
          title: `Exposed ${name} Header in HAR Capture (${requestLabel})`,
          targetName: requestLabel,
          line: matchedLine?.number ?? 1,
          codeSnippet: matchedLine
            ? maskSecretInSnippet(matchedLine.content, secretToMask)
            : `${name}: ${maskSecretValue(secretToMask)}`,
          description: `HAR ${direction} "${requestLabel}" exposes sensitive "${name}" header credentials.`,
          remediation: `Sanitize HAR captures to strip Authorization headers, API keys, and session cookies before committing or sharing.`,
        });
      }
    };

    const inspectHarCookies = (cookies: unknown, direction: "request" | "response") => {
      if (!Array.isArray(cookies)) return;
      for (const c of cookies) {
        if (!c || typeof c !== "object" || Array.isArray(c)) continue;
        const cObj = c as Record<string, unknown>;
        const cookieName = typeof cObj.name === "string" ? cObj.name.trim() : "cookie";
        const cookieValue = typeof cObj.value === "string" ? cObj.value.trim() : "";
        if (!cookieValue || isPlaceholderOrTemplateValue(cookieValue, customPlaceholders)) {
          continue;
        }

        const matchedLine = findValueLine(lines, cookieValue);
        findings.push({
          ruleId: API_COLLECTION_HAR_RULE_IDS.HAR_CREDENTIAL_OR_COOKIE,
          severity: "HIGH",
          title: `Exposed Session Cookie "${cookieName}" in HAR Capture (${requestLabel})`,
          targetName: `${requestLabel} (${cookieName})`,
          line: matchedLine?.number ?? 1,
          codeSnippet: matchedLine
            ? maskSecretInSnippet(matchedLine.content, cookieValue)
            : `${cookieName}=${maskSecretValue(cookieValue)}`,
          description: `HAR ${direction} "${requestLabel}" contains non-redacted cookie "${cookieName}".`,
          remediation: `Redact cookie values from HAR exports and invalidate captured sessions.`,
        });
      }
    };

    if (req) {
      inspectHarHeaders(req.headers, "request");
      inspectHarCookies(req.cookies, "request");
    }
    if (res) {
      inspectHarHeaders(res.headers, "response");
      inspectHarCookies(res.cookies, "response");
    }
  }

  return findings;
}

/**
 * Evaluates changed files for credentials, tokens, and session cookies inside
 * Postman Collections, Postman Environments, and HAR HTTP captures (#2836).
 */
export function runApiCollectionHarRules(
  fileChanges: readonly FileChange[],
  options: ApiCollectionHarRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) {
    return [];
  }

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("apiCollectionHar") ||
    disabledSet.has("api-collection-har") ||
    disabledSet.has("postman") ||
    disabledSet.has("har")
  ) {
    return [];
  }

  const customPlaceholders = options.customPlaceholders ?? [];
  const repositoryId = options.repositoryId || "default-repo";
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    if (!file.filename || !isJsonOrHarFilename(file.filename)) continue;

    const extracted = extractSourceAndLines(file);
    if (!extracted || !extracted.rawText.trim()) continue;

    const filenameHint = getFilenameHint(file.filename);
    let parsedDoc: unknown = null;
    try {
      parsedDoc = JSON.parse(extracted.rawText);
    } catch {
      // Malformed / partial JSON is handled safely without throwing
      continue;
    }

    const artifactKind = detectArtifactKindFromParsed(parsedDoc, filenameHint);
    if (!artifactKind) continue;

    const doc = parsedDoc as Record<string, unknown>;
    let rawFindings: RawArtifactFinding[] = [];
    if (artifactKind === "postman-collection") {
      rawFindings = inspectPostmanCollection(doc, extracted.lines, customPlaceholders);
    } else if (artifactKind === "postman-environment") {
      rawFindings = inspectPostmanEnvironment(doc, extracted.lines, customPlaceholders);
    } else {
      rawFindings = inspectHarCapture(doc, extracted.lines, customPlaceholders);
    }

    const langInfo = detectFileLanguage(file.filename, extracted.rawText);
    for (const item of rawFindings) {
      if (disabledSet.has(item.ruleId)) continue;

      const dedupKey = `${file.filename}:${item.line}:${item.ruleId}:${item.targetName}:${item.codeSnippet}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      const baseFp = computeFingerprint(repositoryId, file.filename, item.title, item.codeSnippet);
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        item.title,
        item.codeSnippet,
      );

      findings.push({
        type: item.title,
        severity: item.severity,
        cwe: "CWE-312",
        description: `[${item.ruleId}] ${item.description}`,
        remediation: item.remediation,
        fileLocation: file.filename,
        lineStart: item.line,
        lineEnd: item.line,
        codeSnippet: item.codeSnippet,
        fingerprint: baseFp,
        dynamicFingerprint: dynFp.fingerprint,
        matchedSignatures: [item.ruleId, artifactKind],
        confidence: "HIGH",
        confidenceReason: `Deterministic ${artifactKind} credential inspection for "${item.targetName}"`,
        language: langInfo.language,
      });
    }
  }

  return findings;
}
