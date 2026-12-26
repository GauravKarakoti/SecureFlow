import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { StoredSeverity } from "@/lib/severity";

/**
 * Deterministic Mobile Configuration Security Rules (#2849)
 *
 * Parses mobile app configuration files cleanly and separates high-risk backend /
 * signing secrets (`HIGH`) from public client-side identifiers (`INFO`), while
 * skipping malformed or binary files without failing the scan:
 * - Firebase config & service-account JSON (`google-services.json`, `*firebase*.json`, `*service-account*.json`)
 * - iOS Property Lists (`GoogleService-Info.plist`, `Info.plist`, `*.plist`, `*.entitlements`)
 * - Android XML resources (`strings.xml`, `secrets.xml`)
 * - Android / JVM properties (`gradle.properties`, `keystore.properties`, `signing.properties`, `local.properties`)
 */

export const MOBILE_CONFIG_RULE_IDS = {
  SERVICE_ACCOUNT_CREDENTIAL: "SEC_MOBILE_SERVICE_ACCOUNT_CREDENTIAL",
  SIGNING_OR_PRIVATE_KEY: "SEC_MOBILE_SIGNING_OR_PRIVATE_KEY",
  PUBLIC_CLIENT_IDENTIFIER: "SEC_MOBILE_PUBLIC_CLIENT_IDENTIFIER",
  IOS_ATS_ARBITRARY_LOADS: "SEC_MOBILE_IOS_ATS_ARBITRARY_LOADS",
  IOS_ATS_INSECURE_HTTP_DOMAIN: "SEC_MOBILE_IOS_ATS_INSECURE_HTTP_DOMAIN",
  IOS_ATS_LOCAL_NETWORKING: "SEC_MOBILE_IOS_ATS_LOCAL_NETWORKING",
} as const;

export type MobileConfigRuleId =
  (typeof MOBILE_CONFIG_RULE_IDS)[keyof typeof MOBILE_CONFIG_RULE_IDS];

export type MobileConfigFormat =
  "firebase-json" | "ios-plist" | "android-strings-xml" | "gradle-properties";

export interface MobileConfigFinding {
  ruleId: MobileConfigRuleId;
  format: MobileConfigFormat;
  cwe: string;
  severity: StoredSeverity;
  type: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  remediation: string;
}

export interface MobileConfigRuleOptions {
  repositoryId?: string;
  enabled?: boolean;
  disabledRules?: readonly string[];
}

const HIGH_SENSITIVITY_KEY_REGEX =
  /(?:private[_.-]?key|private_key_id|client[_.-]?secret|app[_.-]?secret|api[_.-]?secret|signing[_.-]?(?:password|pass|pwd|key|secret)|keystore[_.-]?(?:password|pass|pwd)|store[_.-]?password|key[_.-]?password|release[_.-]?(?:store|key)[_.-]?password|certificate[_.-]?password|p12[_.-]?password|keychain[_.-]?password|service[_.-]?account|admin[_.-]?key|server[_.-]?key|firebase[_.-]?secret|database[_.-]?secret|maven[_.-]?password|ossrh[_.-]?password|sonatype[_.-]?password|master[_.-]?key|webhook[_.-]?secret|access[_.-]?token|refresh[_.-]?token|bearer[_.-]?token|auth[_.-]?secret|storePassword|keyPassword|privateKey|clientSecret)/i;

const PRIVATE_VALUE_PATTERN =
  /(?:-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|^(?:ghp_|github_pat_|sk_live_|rk_live_|AKIA|ASIA|xox[baprse]-|Bearer\s+[A-Za-z0-9._-]+))/;

const PUBLIC_CLIENT_ID_KEY_REGEX =
  /^(?:API_KEY|GOOGLE_APP_ID|PROJECT_ID|CLIENT_ID|REVERSED_CLIENT_ID|GCM_SENDER_ID|DATABASE_URL|STORAGE_BUCKET|BUNDLE_ID|CFBundleIdentifier|GIDClientID|FacebookAppID|google_api_key|google_crash_reporting_api_key|google_app_id|firebase_database_url|gcm_defaultSenderId|default_web_client_id|google_storage_bucket|firebase_project_id|project_id|project_number|firebase_url|storage_bucket|mobilesdk_app_id|package_name|current_key|client_id|facebook_app_id|admob_app_id|sentry_dsn|FIREBASE_APP_ID|FIREBASE_PROJECT_ID|GOOGLE_APP_ID|OAUTH_CLIENT_ID|APPLICATION_ID|ADMOB_APP_ID)$/i;

const PUBLIC_CLIENT_SUFFIX_REGEX =
  /(?:_api_key|_app_id|_client_id|_project_id|_sender_id|_measurement_id)$/i;

const MOBILE_PLACEHOLDER_VALUE_REGEX =
  /^(?:your[_-].*|actual[_-].*|placeholder.*|change[_-]?me|replace[_-]?me|xxx+|none|null|undefined|true|false|0|1|""|''|<[^>]+>)$/i;

function isPlaceholderOrTemplateValue(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return true;
  if (/^\$\{[^}]+\}$/.test(trimmed) || /^@[a-zA-Z0-9_]+\//.test(trimmed)) return true;
  if (/^(?:System\.getenv|process\.env|project\.findProperty|findProperty)\s*\(/.test(trimmed)) {
    return true;
  }
  return MOBILE_PLACEHOLDER_VALUE_REGEX.test(trimmed);
}

function maskMobileSecretSnippet(text: string): string {
  const masked = maskFindingText(text);
  if (masked !== text) return masked;
  return text.replace(
    /([=:]\s*["']?)([^"'\s,;<>]{4})([^"'\s,;<>]{2,})(["']?)/g,
    "$1$2...[MASKED]$4",
  );
}

function maskXmlElementSnippet(name: string, value: string, isSecret: boolean): string {
  if (!isSecret) return `${name}=${value}`;
  if (value.includes("BEGIN") && value.includes("PRIVATE KEY")) {
    return `${name}=-----BEGIN PRIVATE KEY [MASKED]-----`;
  }
  const preview = value.length > 6 ? `${value.slice(0, 4)}...[MASKED]` : "***[MASKED]";
  return `${name}=${preview}`;
}

function detectLineNumber(source: string, keyPattern: string, fallback: number = 1): number {
  const lines = source.split("\n");
  const idx = lines.findIndex((line) => line.includes(keyPattern));
  return idx >= 0 ? idx + 1 : fallback;
}

export function classifyMobileConfigFormat(filename: string): MobileConfigFormat | null {
  const normalized = filename.replace(/\\/g, "/").toLowerCase();
  const base = normalized.split("/").pop() ?? normalized;

  if (base === "google-services.json") return "firebase-json";
  if (
    base.endsWith(".json") &&
    /(?:firebase|service[-_]?account|firebase[-_]?adminsdk|google[-_]?credentials|gcp[-_]?key)/i.test(
      base,
    )
  ) {
    return "firebase-json";
  }

  if (base.endsWith(".plist") || base.endsWith(".entitlements")) {
    return "ios-plist";
  }

  if (
    base === "strings.xml" ||
    (normalized.includes("/res/values") && base.endsWith(".xml")) ||
    base === "secrets.xml"
  ) {
    return "android-strings-xml";
  }

  if (
    base === "gradle.properties" ||
    base === "keystore.properties" ||
    base === "signing.properties" ||
    base === "local.properties" ||
    base.endsWith(".gradle.properties")
  ) {
    return "gradle-properties";
  }

  return null;
}

function parseFirebaseJsonFindings(source: string, filename: string): MobileConfigFinding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(source);
  } catch {
    return [];
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return [];
  }

  const findings: MobileConfigFinding[] = [];
  const obj = parsed as Record<string, unknown>;
  const isServiceAccount =
    obj.type === "service_account" ||
    typeof obj.private_key === "string" ||
    typeof obj.private_key_id === "string";

  const visit = (node: unknown, keyPath: string) => {
    if (Array.isArray(node)) {
      node.forEach((item, index) => visit(item, `${keyPath}[${index}]`));
      return;
    }
    if (!node || typeof node !== "object") return;

    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      const fullPath = keyPath ? `${keyPath}.${key}` : key;
      if (typeof value === "string") {
        if (isPlaceholderOrTemplateValue(value)) continue;
        const lineStart = detectLineNumber(source, `"${key}"`, 1);

        if (
          HIGH_SENSITIVITY_KEY_REGEX.test(key) ||
          PRIVATE_VALUE_PATTERN.test(value) ||
          (isServiceAccount && (key === "private_key" || key === "private_key_id"))
        ) {
          findings.push({
            ruleId: MOBILE_CONFIG_RULE_IDS.SERVICE_ACCOUNT_CREDENTIAL,
            format: "firebase-json",
            cwe: "CWE-798",
            severity: "HIGH",
            type: "Secret",
            fileLocation: filename,
            lineStart,
            lineEnd: lineStart,
            snippet: maskXmlElementSnippet(fullPath, value, true),
            description: `High-sensitivity service-account or private credential (${fullPath}) found in Firebase config.`,
            remediation:
              "Remove service-account credentials and private keys from committed Firebase JSON files. Load them via secret manager or environment variables on trusted backend servers only.",
          });
          continue;
        }

        if (PUBLIC_CLIENT_ID_KEY_REGEX.test(key) || PUBLIC_CLIENT_SUFFIX_REGEX.test(key)) {
          findings.push({
            ruleId: MOBILE_CONFIG_RULE_IDS.PUBLIC_CLIENT_IDENTIFIER,
            format: "firebase-json",
            cwe: "CWE-200",
            severity: "INFO",
            type: "Configuration",
            fileLocation: filename,
            lineStart,
            lineEnd: lineStart,
            snippet: `${fullPath}=${value}`,
            description: `Public Firebase client identifier (${fullPath}) detected. Informational only; enforce backend access via Firebase Security Rules and App Check.`,
            remediation:
              "Public Firebase client identifiers are expected in client builds; verify API key restrictions (package/SHA-1 or bundle ID) and Firebase Security Rules.",
          });
        }
      } else if (value && typeof value === "object") {
        visit(value, fullPath);
      }
    }
  };

  visit(obj, "");
  return findings;
}

export function unescapeXmlEntities(value: string): string {
  return value
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

interface ParsedPlistEntry {
  key: string;
  keyPath: string;
  valueType: "string" | "data" | "boolean" | "number" | "date";
  value: string;
  keyLine: number;
  valueLine: number;
}

const ATS_LOCALHOST_DOMAINS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

function isLocalhostAtsDomain(domain: string): boolean {
  const normalized = domain.trim().toLowerCase().replace(/\.$/, "");
  if (!normalized) return false;
  if (ATS_LOCALHOST_DOMAINS.has(normalized)) return true;
  return normalized.endsWith(".localhost") && normalized.length > ".localhost".length;
}

function isDebugOrTestPlistPath(filename: string): boolean {
  const normalized = filename.replace(/\\/g, "/");
  if (/release/i.test(normalized)) return false;
  return /(?:^|[/._-])(?:debug|dev|development|test|tests|uitests?|simulator)(?:[/._-]|$)/i.test(
    normalized,
  );
}

/**
 * Computes the 1-based line number for a character offset inside normalized text.
 */
export function lineNumberAtOffset(source: string, offset: number): number {
  let line = 1;
  const limit = Math.min(offset, source.length);
  for (let i = 0; i < limit; i++) {
    if (source.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * Parses balanced XML property lists linearly while tracking nested `<dict>` key paths
 * and accurate 1-based line numbers for both keys and values.
 */
export function parseIosPlistEntries(source: string): ParsedPlistEntry[] {
  const trimmed = source.trim();
  if (!trimmed || trimmed.startsWith("bplist")) {
    return [];
  }

  // Require balanced root <plist> and <dict> structure so malformed plist XML is skipped safely.
  if (!/<plist[\s>]/i.test(trimmed) || !/<\/plist>/i.test(trimmed)) {
    return [];
  }
  if (!/<dict[\s>]/i.test(trimmed) || !/<\/dict>/i.test(trimmed)) {
    return [];
  }
  const openDictCount = (trimmed.match(/<dict\b[^>]*>/gi) ?? []).length;
  const closeDictCount = (trimmed.match(/<\/dict>/gi) ?? []).length;
  const openKeyCount = (trimmed.match(/<key\b[^>]*>/gi) ?? []).length;
  const closeKeyCount = (trimmed.match(/<\/key>/gi) ?? []).length;
  if (openDictCount !== closeDictCount || openKeyCount !== closeKeyCount) {
    return [];
  }

  interface ContainerFrame {
    kind: "dict" | "array";
    pathPrefix: string[];
    pendingKey: string | null;
    pendingKeyLine: number;
  }

  const entries: ParsedPlistEntry[] = [];
  const stack: ContainerFrame[] = [];
  let pos = 0;

  while (pos < source.length) {
    const lt = source.indexOf("<", pos);
    if (lt < 0) break;

    if (source.startsWith("<!--", lt)) {
      const commentEnd = source.indexOf("-->", lt + 4);
      pos = commentEnd < 0 ? source.length : commentEnd + 3;
      continue;
    }

    if (source.startsWith("<?", lt) || source.startsWith("<!", lt)) {
      const declEnd = source.indexOf(">", lt + 2);
      pos = declEnd < 0 ? source.length : declEnd + 1;
      continue;
    }

    const gt = source.indexOf(">", lt + 1);
    if (gt < 0) break;

    const rawTag = source.slice(lt + 1, gt).trim();
    const selfClosing = rawTag.endsWith("/");
    const tagBody = (selfClosing ? rawTag.slice(0, -1) : rawTag).trim();
    const isClosing = tagBody.startsWith("/");
    const tagName = (isClosing ? tagBody.slice(1) : tagBody).split(/\s+/)[0]?.toLowerCase() ?? "";

    const topFrame = stack[stack.length - 1];
    const currentKey = topFrame?.kind === "dict" ? topFrame.pendingKey : null;
    const currentKeyLine = topFrame?.pendingKeyLine ?? lineNumberAtOffset(source, lt);

    if (tagName === "key" && !isClosing && !selfClosing) {
      const closeTag = source.indexOf("</key>", gt + 1);
      if (closeTag < 0) return [];
      const keyText = unescapeXmlEntities(source.slice(gt + 1, closeTag).trim());
      if (topFrame?.kind === "dict") {
        topFrame.pendingKey = keyText;
        topFrame.pendingKeyLine = lineNumberAtOffset(source, lt);
      }
      pos = closeTag + "</key>".length;
      continue;
    }

    if (tagName === "dict") {
      if (isClosing) {
        if (stack.length > 0 && stack[stack.length - 1]?.kind === "dict") {
          stack.pop();
        }
      } else {
        const nextPrefix =
          topFrame && currentKey
            ? [...topFrame.pathPrefix, currentKey]
            : (topFrame?.pathPrefix ?? []);
        if (topFrame) topFrame.pendingKey = null;
        if (!selfClosing) {
          stack.push({
            kind: "dict",
            pathPrefix: nextPrefix,
            pendingKey: null,
            pendingKeyLine: lineNumberAtOffset(source, lt),
          });
        }
      }
      pos = gt + 1;
      continue;
    }

    if (tagName === "array") {
      if (isClosing) {
        if (stack.length > 0 && stack[stack.length - 1]?.kind === "array") {
          stack.pop();
        }
      } else {
        const nextPrefix =
          topFrame && currentKey
            ? [...topFrame.pathPrefix, currentKey]
            : (topFrame?.pathPrefix ?? []);
        if (topFrame) topFrame.pendingKey = null;
        if (!selfClosing) {
          stack.push({
            kind: "array",
            pathPrefix: nextPrefix,
            pendingKey: null,
            pendingKeyLine: lineNumberAtOffset(source, lt),
          });
        }
      }
      pos = gt + 1;
      continue;
    }

    if ((tagName === "true" || tagName === "false") && !isClosing) {
      let nextPos = gt + 1;
      if (!selfClosing) {
        const closeBool = source.indexOf(`</${tagName}>`, nextPos);
        if (closeBool >= 0) {
          nextPos = closeBool + `</${tagName}>`.length;
        }
      }
      if (topFrame && currentKey) {
        entries.push({
          key: currentKey,
          keyPath: [...topFrame.pathPrefix, currentKey].join("."),
          valueType: "boolean",
          value: tagName,
          keyLine: currentKeyLine,
          valueLine: lineNumberAtOffset(source, lt),
        });
        topFrame.pendingKey = null;
      }
      pos = nextPos;
      continue;
    }

    if (
      (tagName === "string" ||
        tagName === "data" ||
        tagName === "integer" ||
        tagName === "real" ||
        tagName === "date") &&
      !isClosing
    ) {
      let rawVal = "";
      let nextPos = gt + 1;
      if (!selfClosing) {
        const closeVal = source.indexOf(`</${tagName}>`, gt + 1);
        if (closeVal < 0) return [];
        rawVal = source.slice(gt + 1, closeVal);
        nextPos = closeVal + `</${tagName}>`.length;
      }
      if (topFrame && currentKey) {
        const valueType: ParsedPlistEntry["valueType"] =
          tagName === "data"
            ? "data"
            : tagName === "integer" || tagName === "real"
              ? "number"
              : tagName === "date"
                ? "date"
                : "string";
        entries.push({
          key: currentKey,
          keyPath: [...topFrame.pathPrefix, currentKey].join("."),
          valueType,
          value: unescapeXmlEntities(rawVal.trim()),
          keyLine: currentKeyLine,
          valueLine: lineNumberAtOffset(source, lt),
        });
        topFrame.pendingKey = null;
      }
      pos = nextPos;
      continue;
    }

    pos = gt + 1;
  }

  return entries;
}

function inspectIosAtsEntry(entry: ParsedPlistEntry, filename: string): MobileConfigFinding | null {
  if (entry.valueType !== "boolean" || entry.value !== "true") {
    return null;
  }

  const segments = entry.keyPath.split(".");
  if (segments[0] !== "NSAppTransportSecurity") {
    return null;
  }

  const atsGuidance =
    "Disable broad App Transport Security bypasses, migrate endpoints to HTTPS/TLS, and limit any remaining `NSExceptionDomains` exceptions strictly to specific unavoidable domains with documented justification.";

  // 1. NSAppTransportSecurity.NSAllowsArbitraryLoads = true
  if (
    entry.keyPath === "NSAppTransportSecurity.NSAllowsArbitraryLoads" ||
    entry.keyPath === "NSAppTransportSecurity.NSAllowsArbitraryLoadsInWebContent"
  ) {
    return {
      ruleId: MOBILE_CONFIG_RULE_IDS.IOS_ATS_ARBITRARY_LOADS,
      format: "ios-plist",
      cwe: "CWE-319",
      severity: "HIGH",
      type: "Misconfig",
      fileLocation: filename,
      lineStart: entry.keyLine,
      lineEnd: entry.valueLine,
      snippet: `${entry.keyPath}=true`,
      description: `Insecure App Transport Security (ATS) configuration disables TLS enforcement at key path \`${entry.keyPath}\` in \`${filename}\`, allowing cleartext HTTP connections (CWE-319).`,
      remediation: `${atsGuidance} Remove \`${entry.keyPath}\` and enforce HTTPS across application targets.`,
    };
  }

  // 2. NSAppTransportSecurity.NSExceptionDomains.<domain>.NSExceptionAllowsInsecureHTTPLoads = true
  if (
    segments.length >= 4 &&
    segments[1] === "NSExceptionDomains" &&
    (entry.key === "NSExceptionAllowsInsecureHTTPLoads" ||
      entry.key === "NSTemporaryExceptionAllowsInsecureHTTPLoads")
  ) {
    const domain = segments.slice(2, -1).join(".");
    if (isLocalhostAtsDomain(domain)) {
      return null;
    }

    return {
      ruleId: MOBILE_CONFIG_RULE_IDS.IOS_ATS_INSECURE_HTTP_DOMAIN,
      format: "ios-plist",
      cwe: "CWE-319",
      severity: "HIGH",
      type: "Misconfig",
      fileLocation: filename,
      lineStart: entry.keyLine,
      lineEnd: entry.valueLine,
      snippet: `${entry.keyPath}=true`,
      description: `Insecure App Transport Security exception enables cleartext HTTP loads for non-localhost domain \`${domain}\` at key path \`${entry.keyPath}\` in \`${filename}\` (CWE-319).`,
      remediation: `${atsGuidance} Scope \`${entry.keyPath}\` only when a domain exception is strictly required with justification, or restrict HTTP to localhost during local development.`,
    };
  }

  // 3. NSAppTransportSecurity.NSAllowsLocalNetworking = true in release configuration
  if (
    entry.keyPath === "NSAppTransportSecurity.NSAllowsLocalNetworking" &&
    !isDebugOrTestPlistPath(filename)
  ) {
    return {
      ruleId: MOBILE_CONFIG_RULE_IDS.IOS_ATS_LOCAL_NETWORKING,
      format: "ios-plist",
      cwe: "CWE-319",
      severity: "MEDIUM",
      type: "Misconfig",
      fileLocation: filename,
      lineStart: entry.keyLine,
      lineEnd: entry.valueLine,
      snippet: `${entry.keyPath}=true`,
      description: `Overly broad App Transport Security setting \`${entry.keyPath}\` is enabled in release configuration \`${filename}\`, allowing cleartext HTTP connections to arbitrary local network hosts (CWE-319).`,
      remediation: `${atsGuidance} Move \`NSAllowsLocalNetworking\` to a debug-only plist/configuration or replace it with scoped \`localhost\`/\`NSExceptionDomains\` entries with justification.`,
    };
  }

  return null;
}

function parseIosPlistFindings(source: string, filename: string): MobileConfigFinding[] {
  const entries = parseIosPlistEntries(source);
  if (entries.length === 0) {
    return [];
  }

  const findings: MobileConfigFinding[] = [];

  for (const entry of entries) {
    const atsFinding = inspectIosAtsEntry(entry, filename);
    if (atsFinding) {
      findings.push(atsFinding);
      continue;
    }

    if (entry.valueType !== "string" && entry.valueType !== "data") {
      continue;
    }

    const keyName = entry.key;
    const rawValue = entry.value;
    if (!keyName || isPlaceholderOrTemplateValue(rawValue)) continue;

    if (HIGH_SENSITIVITY_KEY_REGEX.test(keyName) || PRIVATE_VALUE_PATTERN.test(rawValue)) {
      findings.push({
        ruleId: MOBILE_CONFIG_RULE_IDS.SIGNING_OR_PRIVATE_KEY,
        format: "ios-plist",
        cwe: "CWE-798",
        severity: "HIGH",
        type: "Secret",
        fileLocation: filename,
        lineStart: entry.keyLine,
        lineEnd: entry.valueLine,
        snippet: maskXmlElementSnippet(keyName, rawValue, true),
        description: `Private key, signing password, or server secret (${keyName}) stored in iOS property list.`,
        remediation:
          "Move private secrets and signing credentials out of checked-in .plist files into Keychain Services or CI/CD encrypted build secrets.",
      });
      continue;
    }

    if (PUBLIC_CLIENT_ID_KEY_REGEX.test(keyName) || PUBLIC_CLIENT_SUFFIX_REGEX.test(keyName)) {
      findings.push({
        ruleId: MOBILE_CONFIG_RULE_IDS.PUBLIC_CLIENT_IDENTIFIER,
        format: "ios-plist",
        cwe: "CWE-200",
        severity: "INFO",
        type: "Configuration",
        fileLocation: filename,
        lineStart: entry.keyLine,
        lineEnd: entry.valueLine,
        snippet: `${keyName}=${rawValue}`,
        description: `Public iOS client identifier (${keyName}) in property list. Informational only.`,
        remediation:
          "Ensure corresponding API keys restrict allowed iOS bundle IDs in your provider console.",
      });
    }
  }

  return findings;
}

function parseAndroidStringsXmlFindings(source: string, filename: string): MobileConfigFinding[] {
  const trimmed = source.trim();
  if (!trimmed) return [];

  if (!/<resources[\s>]/i.test(trimmed) || !/<\/resources>/i.test(trimmed)) {
    return [];
  }
  const openStringTags = (trimmed.match(/<string\b/gi) ?? []).length;
  const closeStringTags = (trimmed.match(/<\/string>/gi) ?? []).length;
  if (openStringTags !== closeStringTags) {
    return [];
  }

  const findings: MobileConfigFinding[] = [];
  const stringEntryRegex =
    /<string\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/string>/gi;
  let match: RegExpExecArray | null;

  while ((match = stringEntryRegex.exec(trimmed)) !== null) {
    const entryName = unescapeXmlEntities(match[1].trim());
    const rawValue = unescapeXmlEntities(match[2].trim());
    if (!entryName || isPlaceholderOrTemplateValue(rawValue)) continue;

    const lineStart = source.slice(0, source.indexOf(match[0])).split("\n").length;

    if (HIGH_SENSITIVITY_KEY_REGEX.test(entryName) || PRIVATE_VALUE_PATTERN.test(rawValue)) {
      findings.push({
        ruleId: MOBILE_CONFIG_RULE_IDS.SIGNING_OR_PRIVATE_KEY,
        format: "android-strings-xml",
        cwe: "CWE-798",
        severity: "HIGH",
        type: "Secret",
        fileLocation: filename,
        lineStart,
        lineEnd: lineStart,
        snippet: maskXmlElementSnippet(entryName, rawValue, true),
        description: `High-sensitivity credential or private key (${entryName}) embedded in Android XML resources.`,
        remediation:
          "Remove backend secrets and private credentials from res/values/strings.xml (which is packaged cleanly into every APK). Inject non-secret build config or store user tokens in Android Keystore.",
      });
      continue;
    }

    if (PUBLIC_CLIENT_ID_KEY_REGEX.test(entryName) || PUBLIC_CLIENT_SUFFIX_REGEX.test(entryName)) {
      findings.push({
        ruleId: MOBILE_CONFIG_RULE_IDS.PUBLIC_CLIENT_IDENTIFIER,
        format: "android-strings-xml",
        cwe: "CWE-200",
        severity: "INFO",
        type: "Configuration",
        fileLocation: filename,
        lineStart,
        lineEnd: lineStart,
        snippet: `${entryName}=${rawValue}`,
        description: `Public Android client identifier (${entryName}) found in strings.xml. Informational only.`,
        remediation:
          "Client identifiers in strings.xml are bundled in APK resources; restrict public API keys by Android package name and signing certificate SHA-1.",
      });
    }
  }

  return findings;
}

function parseGradlePropertiesFindings(source: string, filename: string): MobileConfigFinding[] {
  if (!source || source.includes("\u0000")) return [];

  const rawLines = source.replace(/\r\n/g, "\n").split("\n");
  const findings: MobileConfigFinding[] = [];

  for (let i = 0; i < rawLines.length; i++) {
    let logicalLine = rawLines[i];
    const startLineNum = i + 1;

    while (logicalLine.endsWith("\\") && i + 1 < rawLines.length) {
      i += 1;
      logicalLine = logicalLine.slice(0, -1) + rawLines[i].trimStart();
    }

    const trimmed = logicalLine.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!")) {
      continue;
    }

    const eqIdx = trimmed.indexOf("=");
    const colonIdx = trimmed.indexOf(":");
    const sepIdx =
      eqIdx >= 0 && colonIdx >= 0 ? Math.min(eqIdx, colonIdx) : Math.max(eqIdx, colonIdx);
    if (sepIdx <= 0) continue;

    const key = trimmed.slice(0, sepIdx).trim();
    const rawValue = trimmed.slice(sepIdx + 1).trim();
    if (!key || isPlaceholderOrTemplateValue(rawValue)) continue;

    if (
      (HIGH_SENSITIVITY_KEY_REGEX.test(key) && !/(?:^|\.)signing\.keyId$/i.test(key)) ||
      PRIVATE_VALUE_PATTERN.test(rawValue)
    ) {
      findings.push({
        ruleId: MOBILE_CONFIG_RULE_IDS.SIGNING_OR_PRIVATE_KEY,
        format: "gradle-properties",
        cwe: "CWE-798",
        severity: "HIGH",
        type: "Secret",
        fileLocation: filename,
        lineStart: startLineNum,
        lineEnd: startLineNum,
        snippet: maskMobileSecretSnippet(`${key}=${rawValue}`),
        description: `Signing password, keystore secret, or private credential (${key}) committed in ${filename}.`,
        remediation:
          "Keep signing passwords and publishing credentials out of versioned gradle.properties files; pass them via CI secrets, environment variables, or ~/.gradle/gradle.properties.",
      });
      continue;
    }

    if (PUBLIC_CLIENT_ID_KEY_REGEX.test(key)) {
      findings.push({
        ruleId: MOBILE_CONFIG_RULE_IDS.PUBLIC_CLIENT_IDENTIFIER,
        format: "gradle-properties",
        cwe: "CWE-200",
        severity: "INFO",
        type: "Configuration",
        fileLocation: filename,
        lineStart: startLineNum,
        lineEnd: startLineNum,
        snippet: `${key}=${rawValue}`,
        description: `Public mobile client identifier (${key}) configured in ${filename}. Informational only.`,
        remediation:
          "Client identifiers compiled into app BuildConfig are public; ensure corresponding provider API keys enforce app signature restrictions.",
      });
    }
  }

  return findings;
}

/**
 * Parses and scans raw mobile configuration file text, returning `[]` safely
 * when the file format is unrecognized or malformed.
 */
export function scanSourceForMobileConfig(source: string, filename: string): MobileConfigFinding[] {
  if (!source || typeof source !== "string") return [];
  const format = classifyMobileConfigFormat(filename);
  if (!format) return [];

  try {
    switch (format) {
      case "firebase-json":
        return parseFirebaseJsonFindings(source, filename);
      case "ios-plist":
        return parseIosPlistFindings(source, filename);
      case "android-strings-xml":
        return parseAndroidStringsXmlFindings(source, filename);
      case "gradle-properties":
        return parseGradlePropertiesFindings(source, filename);
    }
  } catch {
    // Malformed content must never abort scanning.
    return [];
  }
}

export function reconstructNewSideSource(file: FileChange): {
  source: string;
  addedLineNumbers: Set<number> | null;
} {
  if (file.content && file.content.trim()) {
    return { source: file.content.replace(/\r\n/g, "\n"), addedLineNumbers: null };
  }
  const patch = file.patch ?? "";
  if (!patch.trim()) return { source: "", addedLineNumbers: null };

  if (patch.includes("@@")) {
    const parsed = parseUnifiedPatch(patch);
    const addedNums = new Set<number>();
    const byLine = new Map<number, string>();
    let maxLine = 0;

    for (const line of parsed.lines) {
      byLine.set(line.number, line.content);
      if (line.number > maxLine) maxLine = line.number;
      if (line.kind === "added") {
        addedNums.add(line.number);
      }
    }

    // Reconstruct aligned line positions so multi-line XML/JSON parses cleanly with accurate 1-based line numbers
    const lines: string[] = [];
    for (let n = 1; n <= maxLine; n++) {
      lines.push(byLine.get(n) ?? "");
    }
    return {
      source: lines.join("\n"),
      addedLineNumbers: addedNums.size > 0 ? addedNums : null,
    };
  }

  const rawLines = patch.replace(/\r\n/g, "\n").split("\n");
  const hasDiffMarkers = rawLines.some(
    (l) =>
      (l.startsWith("+") && !l.startsWith("+++")) || (l.startsWith("-") && !l.startsWith("---")),
  );
  if (hasDiffMarkers) {
    const kept: string[] = [];
    const addedNums = new Set<number>();
    let num = 1;
    for (const line of rawLines) {
      if (line.startsWith("+++") || line.startsWith("---")) continue;
      if (line.startsWith("+")) {
        kept.push(line.slice(1));
        addedNums.add(num);
        num++;
      } else if (!line.startsWith("-")) {
        kept.push(line.startsWith(" ") ? line.slice(1) : line);
        num++;
      }
    }
    return { source: kept.join("\n"), addedLineNumbers: addedNums };
  }

  return { source: patch.replace(/\r\n/g, "\n"), addedLineNumbers: null };
}

/**
 * Scans a single changed mobile configuration file into `ScanFinding[]`.
 */
export function scanFileWithMobileConfigRules(
  file: FileChange,
  options: MobileConfigRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];
  const format = classifyMobileConfigFormat(file.filename);
  if (!format) return [];

  const { source, addedLineNumbers } = reconstructNewSideSource(file);
  if (!source.trim()) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  const repositoryId = options.repositoryId ?? "default-repo";

  return scanSourceForMobileConfig(source, file.filename)
    .filter((f) => !disabledSet.has(f.ruleId))
    .filter((f) => {
      if (!addedLineNumbers) return true;
      for (let ln = f.lineStart; ln <= f.lineEnd; ln++) {
        if (addedLineNumbers.has(ln)) return true;
      }
      return false;
    })
    .map((finding) => {
      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        finding.type,
        finding.snippet,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        finding.type,
        finding.snippet,
      );

      return {
        type: finding.type,
        severity: finding.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic mobile config rule (${finding.format}): ${finding.ruleId}`,
        description: `[${finding.ruleId}] (${finding.cwe}) ${finding.description}`,
        fileLocation: file.filename,
        lineStart: finding.lineStart,
        lineEnd: finding.lineEnd,
        codeSnippet: finding.snippet,
        remediation: finding.remediation,
        matchedSignatures: [finding.ruleId],
        cwe: finding.cwe,
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      };
    });
}

/**
 * Runs deterministic mobile config security rules across all changed files (#2849).
 */
export function runMobileConfigRules(
  files: readonly FileChange[],
  options: MobileConfigRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("mobile-config") ||
    disabledSet.has("mobileConfig") ||
    disabledSet.has("mobile")
  ) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithMobileConfigRules(file, options));
  }
  return findings;
}
