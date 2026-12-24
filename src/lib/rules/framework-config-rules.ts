/**
 * Deterministic Framework Configuration Credential Rules (#3065)
 *
 * Parses structured application framework configuration files for hardcoded
 * database passwords, machine keys, signing secrets, and connection strings:
 *  1. ASP.NET / IIS `web.config` (`SEC_FW_CONFIG_WEB_CONFIG`: `<connectionStrings>`, `<machineKey>`, `<appSettings>`)
 *  2. .NET `appsettings.json` / `appsettings.*.json` (`SEC_FW_CONFIG_APPSETTINGS`: `ConnectionStrings` & secret JSON paths)
 *  3. Spring Boot / Java `application.properties` & `application*.yml`/`yaml` (`SEC_FW_CONFIG_SPRING_PROPERTIES`)
 *
 * Safeguards:
 *  - Ignores `${DB_PASSWORD}`, `${ENV_VAR:fallback}`, `%VAR%`, `$(VAR)`, `@{...}`,
 *    `<...>`, `AutoGenerate` machineKeys, `Integrated Security=true`, empty strings,
 *    and documented placeholders.
 *  - Reports the exact property path in every finding, masks secrets everywhere,
 *    and provides remediation for user-secrets and externalised config.
 */

import path from "node:path";
import { stripJsonComments } from "secureflow-cli/contracts";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText, REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const FRAMEWORK_CONFIG_RULE_IDS = {
  WEB_CONFIG: "SEC_FW_CONFIG_WEB_CONFIG",
  APPSETTINGS: "SEC_FW_CONFIG_APPSETTINGS",
  SPRING_PROPERTIES: "SEC_FW_CONFIG_SPRING_PROPERTIES",
} as const;

export type FrameworkConfigRuleId =
  (typeof FRAMEWORK_CONFIG_RULE_IDS)[keyof typeof FRAMEWORK_CONFIG_RULE_IDS];

export interface FrameworkConfigRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface DetectedPropertyCredential {
  ruleId: FrameworkConfigRuleId;
  severity: Severity;
  fileKind: string;
  propertyPath: string;
  rawSecret: string;
  lineNumber: number;
  lineContent: string;
}

const MAX_CONFIG_FILE_BYTES = 512 * 1024;

const DOTNET_REMEDIATION = [
  "1. Remove literal passwords, connection strings, and machine keys from `web.config` / `appsettings.json`.",
  '2. Use `dotnet user-secrets` (`dotnet user-secrets set "ConnectionStrings:DefaultConnection" "..."`) in local development and externalised configuration (Azure Key Vault, AWS Secrets Manager, or environment variables) in production.',
  "3. For ASP.NET `<machineKey>`, rely on automatic runtime key isolation (`AutoGenerate,IsolateApps`) or an external key ring backed by Key Vault.",
].join("\n");

const SPRING_REMEDIATION = [
  "1. Replace literal credentials in `application.properties` / `application.yml` with externalised Spring configuration placeholders such as `${DB_PASSWORD}` or `${JWT_SECRET}`.",
  "2. Supply secrets via environment variables (`SPRING_DATASOURCE_PASSWORD`), Kubernetes mounted `configtree:` volumes, or a vault backend (`spring.config.import=vault://`), and rotate exposed passwords immediately.",
].join("\n");

const ENV_OR_PLACEHOLDER_RE =
  /^(?:\$\{[^}]+\}|\$\([^)]+\)|%[A-Za-z0-9_.-]+%|@\{[^}]+\}|<[^>\r\n]+>|\{\{[^}]+\}\}|ENC\([^)]+\)|AutoGenerate(?:,IsolateApps)?|your[_-][A-Za-z0-9_-]*|placeholder[A-Za-z0-9_-]*|dummy[A-Za-z0-9_-]*|example[A-Za-z0-9_-]*|sample[A-Za-z0-9_-]*|changeme[A-Za-z0-9_-]*|replace[_-]me[A-Za-z0-9_-]*|test[_-](?:pass|pwd|secret|key|token)[A-Za-z0-9_-]*|redacted|masked|none|null|undefined)$/i;

const ADO_PASSWORD_RE = /(?:^|;)[ \t]*(?:Password|Pwd)[ \t]*=[ \t]*([^;\r\n"']+)/i;
const URI_PASSWORD_RE =
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|sqlserver|jdbc:[a-z]+):\/\/[^:/\s]+:([^@\s"'`]+)@/i;
const QUERY_PASSWORD_RE = /[?&]password=([^&\s"'`]+)/i;

const SENSITIVE_PROP_SUFFIX_RE =
  /(?:^|[._-])(password|passwd|pwd|client[-_]?secret|signing[-_]?key|encryption[-_]?key|secret[-_]?key|api[-_]?key|api[-_]?secret|private[-_]?key|jwt[-_]?secret|secret|webhook[-_]?secret|access[-_]?key|access[-_]?token|auth[-_]?token)$/i;

const SAFE_PROP_ALLOW_RE =
  /(?:^|[._-])(enabled|username|user|host|port|url|driver|dialect|database|schema|providerName|publicKey|header|algorithm|issuer|audience|timeout|sslmode|ddl[-_]?auto|hibernate|show[-_]?sql)$/i;

function extractFileText(file: FileChange): string | null {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content.replace(/\r\n/g, "\n");
  }
  const patch = file.patch ?? "";
  if (!patch.trim()) return null;

  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines.map((l) => l.content).join("\n");
      }
    } catch {
      // Fallback below
    }
  }
  return patch.replace(/\r\n/g, "\n");
}

function stripOuterQuotes(val: string): string {
  const trimmed = val.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isSkippableCredential(
  raw: string,
  customPlaceholders: readonly string[],
  minLen = 4,
): boolean {
  const unquoted = stripOuterQuotes(raw).trim();
  if (!unquoted || unquoted.length < minLen) return true;
  if (ENV_OR_PLACEHOLDER_RE.test(unquoted)) return true;
  if (/^(?:[xX*.-]{4,}|0{6,}|true|false)$/i.test(unquoted)) return true;
  if (isPlaceholder(unquoted, [...customPlaceholders])) return true;
  return false;
}

function isExampleTemplatePath(filename: string): boolean {
  const lower = filename.trim().toLowerCase();
  return (
    lower.includes(".example") ||
    lower.includes(".sample") ||
    lower.includes(".template") ||
    lower.endsWith(".dist")
  );
}

function extractConnectionStringPassword(connStr: string): string | null {
  const ado = ADO_PASSWORD_RE.exec(connStr);
  if (ado?.[1]) return ado[1].trim();
  const uri = URI_PASSWORD_RE.exec(connStr);
  if (uri?.[1]) return uri[1].trim();
  const query = QUERY_PASSWORD_RE.exec(connStr);
  if (query?.[1]) return query[1].trim();
  return null;
}

function findLineForSubstring(lines: readonly string[], needle: string, fallback = 1): number {
  const idx = lines.findIndex((l) => l.includes(needle));
  return idx >= 0 ? idx + 1 : fallback;
}

function inspectWebConfigXml(
  lines: readonly string[],
  rawText: string,
  customPlaceholders: readonly string[],
): DetectedPropertyCredential[] {
  const results: DetectedPropertyCredential[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("<!--")) continue;

    // 1. <add name="..." connectionString="...Password=..." />
    const connMatch = /\bconnectionString[ \t]*=[ \t]*(["'])([^"'\r\n]+)\1/i.exec(line);
    if (connMatch) {
      const connStr = connMatch[2]!;
      const pwd = extractConnectionStringPassword(connStr);
      if (pwd && !isSkippableCredential(pwd, customPlaceholders, 4)) {
        const nameMatch = /\bname[ \t]*=[ \t]*(["'])([^"'\r\n]+)\1/i.exec(line);
        const entryName = nameMatch?.[2] ?? "DefaultConnection";
        results.push({
          ruleId: FRAMEWORK_CONFIG_RULE_IDS.WEB_CONFIG,
          severity: "HIGH",
          fileKind: "web.config",
          propertyPath: `connectionStrings.${entryName}.connectionString (Password)`,
          rawSecret: pwd,
          lineNumber: i + 1,
          lineContent: trimmed,
        });
      }
    }

    // 2. <machineKey validationKey="..." decryptionKey="..." />
    if (/<machineKey\b/i.test(line) || /\b(?:validationKey|decryptionKey)=/i.test(line)) {
      for (const attr of ["validationKey", "decryptionKey"] as const) {
        const attrRe = new RegExp(`\\b${attr}[ \\t]*=[ \\t]*(["'])([^"'\\r\\n]+)\\1`, "i");
        const m = attrRe.exec(line);
        if (m) {
          const val = m[2]!.trim();
          if (!isSkippableCredential(val, customPlaceholders, 16)) {
            results.push({
              ruleId: FRAMEWORK_CONFIG_RULE_IDS.WEB_CONFIG,
              severity: "CRITICAL",
              fileKind: "web.config",
              propertyPath: `machineKey.${attr}`,
              rawSecret: val,
              lineNumber: i + 1,
              lineContent: trimmed,
            });
          }
        }
      }
    }

    // 3. <appSettings><add key="JwtSigningKey" value="..." /></appSettings>
    if (/<add\b/i.test(line) && !connMatch) {
      const keyMatch = /\bkey[ \t]*=[ \t]*(["'])([^"'\r\n]+)\1/i.exec(line);
      const valMatch = /\bvalue[ \t]*=[ \t]*(["'])([^"'\r\n]+)\1/i.exec(line);
      if (keyMatch && valMatch) {
        const keyName = keyMatch[2]!.trim();
        const val = valMatch[2]!.trim();
        if (
          SENSITIVE_PROP_SUFFIX_RE.test(keyName) &&
          !SAFE_PROP_ALLOW_RE.test(keyName) &&
          !isSkippableCredential(val, customPlaceholders, 6)
        ) {
          results.push({
            ruleId: FRAMEWORK_CONFIG_RULE_IDS.WEB_CONFIG,
            severity: "HIGH",
            fileKind: "web.config",
            propertyPath: `appSettings.${keyName}`,
            rawSecret: val,
            lineNumber: i + 1,
            lineContent: trimmed,
          });
        }
      }
    }
  }

  // Handle multi-line <machineKey ... validationKey="..." ... /> if needed cleanly:
  // Covered line-by-line by checking `/\b(?:validationKey|decryptionKey)=/` above.
  void rawText;
  return results;
}

function inspectAppsettingsJson(
  lines: readonly string[],
  rawText: string,
  customPlaceholders: readonly string[],
): DetectedPropertyCredential[] {
  const results: DetectedPropertyCredential[] = [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripJsonComments(rawText).trim());
  } catch {
    return results;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return results;
  }

  const visit = (node: unknown, pathParts: string[]) => {
    if (Array.isArray(node)) {
      node.forEach((item, idx) => visit(item, [...pathParts, `[${idx}]`]));
      return;
    }
    if (!node || typeof node !== "object") {
      if (typeof node !== "string" || pathParts.length === 0) return;
      const fullPath = pathParts.join(".");
      const leafKey = pathParts[pathParts.length - 1]!;
      const inConnStrings = pathParts[0]?.toLowerCase() === "connectionstrings";

      if (inConnStrings || /connectionstring/i.test(leafKey)) {
        const pwd = extractConnectionStringPassword(node);
        if (pwd && !isSkippableCredential(pwd, customPlaceholders, 4)) {
          const lineNumber = findLineForSubstring(lines, `"${leafKey}"`);
          results.push({
            ruleId: FRAMEWORK_CONFIG_RULE_IDS.APPSETTINGS,
            severity: "HIGH",
            fileKind: "appsettings.json",
            propertyPath: `${fullPath} (Password)`,
            rawSecret: pwd,
            lineNumber,
            lineContent: lines[lineNumber - 1]?.trim() ?? `"${leafKey}": "${node}"`,
          });
        }
        return;
      }

      if (
        SENSITIVE_PROP_SUFFIX_RE.test(leafKey) &&
        !SAFE_PROP_ALLOW_RE.test(leafKey) &&
        !isSkippableCredential(node, customPlaceholders, 6)
      ) {
        const lineNumber = findLineForSubstring(lines, `"${leafKey}"`);
        results.push({
          ruleId: FRAMEWORK_CONFIG_RULE_IDS.APPSETTINGS,
          severity: /signing|encryption|jwt|secret/i.test(leafKey) ? "CRITICAL" : "HIGH",
          fileKind: "appsettings.json",
          propertyPath: fullPath,
          rawSecret: node,
          lineNumber,
          lineContent: lines[lineNumber - 1]?.trim() ?? `"${leafKey}": "${node}"`,
        });
      }
      return;
    }

    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      visit(v, [...pathParts, k]);
    }
  };

  visit(parsed, []);
  return results;
}

function shouldFlagSpringPropertyPath(propPath: string): boolean {
  if (!propPath || SAFE_PROP_ALLOW_RE.test(propPath)) return false;
  if (
    /^spring\.(?:datasource|mail|redis|rabbitmq|kafka|security|ldap|flyway|liquibase|artifactory|cloud)\./i.test(
      propPath,
    )
  ) {
    return SENSITIVE_PROP_SUFFIX_RE.test(propPath);
  }
  return SENSITIVE_PROP_SUFFIX_RE.test(propPath);
}

function stripInlineYamlComment(val: string): string {
  const trimmed = val.trim();
  if (!trimmed) return "";
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  const commentIdx = trimmed.indexOf(" #");
  return (commentIdx >= 0 ? trimmed.slice(0, commentIdx) : trimmed).trim();
}

function inspectSpringProperties(
  lines: readonly string[],
  customPlaceholders: readonly string[],
): DetectedPropertyCredential[] {
  const results: DetectedPropertyCredential[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!")) continue;

    const eqIdx = trimmed.indexOf("=");
    const colonIdx = trimmed.indexOf(":");
    const sepIdx =
      eqIdx >= 0 && colonIdx >= 0 ? Math.min(eqIdx, colonIdx) : Math.max(eqIdx, colonIdx);
    if (sepIdx <= 0) continue;

    const propPath = trimmed.slice(0, sepIdx).trim();
    const rawVal = stripOuterQuotes(trimmed.slice(sepIdx + 1).trim());
    if (!propPath || !rawVal) continue;

    if (/\b(?:datasource\.url|url|uri)\b/i.test(propPath)) {
      const pwd = extractConnectionStringPassword(rawVal);
      if (pwd && !isSkippableCredential(pwd, customPlaceholders, 4)) {
        results.push({
          ruleId: FRAMEWORK_CONFIG_RULE_IDS.SPRING_PROPERTIES,
          severity: "HIGH",
          fileKind: "application.properties",
          propertyPath: `${propPath} (password)`,
          rawSecret: pwd,
          lineNumber: i + 1,
          lineContent: trimmed,
        });
      }
      continue;
    }

    if (
      shouldFlagSpringPropertyPath(propPath) &&
      !isSkippableCredential(rawVal, customPlaceholders, 6)
    ) {
      results.push({
        ruleId: FRAMEWORK_CONFIG_RULE_IDS.SPRING_PROPERTIES,
        severity: /jwt|signing|master|client[-_]?secret/i.test(propPath) ? "CRITICAL" : "HIGH",
        fileKind: "application.properties",
        propertyPath: propPath,
        rawSecret: rawVal,
        lineNumber: i + 1,
        lineContent: trimmed,
      });
    }
  }

  return results;
}

function inspectSpringYaml(
  lines: readonly string[],
  customPlaceholders: readonly string[],
): DetectedPropertyCredential[] {
  const results: DetectedPropertyCredential[] = [];
  const stack: Array<{ indent: number; key: string }> = [];

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed === "---" || trimmed === "...") {
      if (trimmed === "---") stack.length = 0;
      continue;
    }

    const indent = raw.length - raw.trimStart().length;
    const withoutDash = trimmed.startsWith("- ") ? trimmed.slice(2).trim() : trimmed;
    const kvMatch = /^([A-Za-z0-9_.-]+)[ \t]*:[ \t]*(.*)$/.exec(withoutDash);
    if (!kvMatch) continue;

    const key = kvMatch[1]!;
    const rawValText = stripInlineYamlComment(kvMatch[2]!);

    while (stack.length > 0 && stack[stack.length - 1]!.indent >= indent) {
      stack.pop();
    }
    stack.push({ indent, key });

    if (!rawValText || rawValText === "|" || rawValText === ">") continue;

    const propPath = stack.map((s) => s.key).join(".");
    if (/\b(?:url|uri)\b$/i.test(key)) {
      const pwd = extractConnectionStringPassword(rawValText);
      if (pwd && !isSkippableCredential(pwd, customPlaceholders, 4)) {
        results.push({
          ruleId: FRAMEWORK_CONFIG_RULE_IDS.SPRING_PROPERTIES,
          severity: "HIGH",
          fileKind: "application.yml",
          propertyPath: `${propPath} (password)`,
          rawSecret: pwd,
          lineNumber: i + 1,
          lineContent: trimmed,
        });
      }
      continue;
    }

    if (
      shouldFlagSpringPropertyPath(propPath) &&
      !isSkippableCredential(rawValText, customPlaceholders, 6)
    ) {
      results.push({
        ruleId: FRAMEWORK_CONFIG_RULE_IDS.SPRING_PROPERTIES,
        severity: /jwt|signing|master|client[-_]?secret/i.test(propPath) ? "CRITICAL" : "HIGH",
        fileKind: "application.yml",
        propertyPath: propPath,
        rawSecret: rawValText,
        lineNumber: i + 1,
        lineContent: trimmed,
      });
    }
  }

  return results;
}

/**
 * Runs structural credential detectors across `web.config`, `appsettings.json`,
 * `application.properties`, and `application*.yml`/`yaml` (#3065).
 */
export function runFrameworkConfigRules(
  fileChanges: readonly FileChange[],
  options: FrameworkConfigRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "frameworkConfig",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    if (isExampleTemplatePath(file.filename)) continue;
    const rawText = extractFileText(file);
    if (!rawText || Buffer.byteLength(rawText, "utf8") > MAX_CONFIG_FILE_BYTES) continue;

    const base = path.posix.basename(file.filename.trim().replace(/\\/g, "/")).toLowerCase();
    const lines = rawText.split("\n");
    let detected: DetectedPropertyCredential[] = [];

    if (
      base === "web.config" ||
      base.endsWith(".web.config") ||
      base.includes("config-web.") ||
      /^web\..+\.config$/i.test(base)
    ) {
      if (!filter.isRuleDisabled(FRAMEWORK_CONFIG_RULE_IDS.WEB_CONFIG)) {
        detected = inspectWebConfigXml(lines, rawText, customPlaceholders);
      }
    } else if (/^appsettings(?:\.[^.]+)?\.jsonc?$/i.test(base) || base.includes("appsettings.")) {
      if (!filter.isRuleDisabled(FRAMEWORK_CONFIG_RULE_IDS.APPSETTINGS)) {
        detected = inspectAppsettingsJson(lines, rawText, customPlaceholders);
      }
    } else if (
      /^application(?:-[^.]+)?\.properties$/i.test(base) ||
      base.includes("application-props")
    ) {
      if (!filter.isRuleDisabled(FRAMEWORK_CONFIG_RULE_IDS.SPRING_PROPERTIES)) {
        detected = inspectSpringProperties(lines, customPlaceholders);
      }
    } else if (/^application(?:-[^.]+)?\.ya?ml$/i.test(base) || base.includes("application-yaml")) {
      if (!filter.isRuleDisabled(FRAMEWORK_CONFIG_RULE_IDS.SPRING_PROPERTIES)) {
        detected = inspectSpringYaml(lines, customPlaceholders);
      }
    }

    for (const item of detected) {
      if (filter.isRuleDisabled(item.ruleId)) continue;
      const dedupKey = `${file.filename}:${item.lineNumber}:${item.ruleId}:${item.propertyPath}:${item.rawSecret}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      const maskedVal = maskSecretValue(item.rawSecret);
      const maskedSnippet = maskFindingText(
        item.lineContent.includes(item.rawSecret)
          ? item.lineContent.split(item.rawSecret).join(REDACTION_PLACEHOLDER)
          : item.lineContent,
      );
      const remediation =
        item.ruleId === FRAMEWORK_CONFIG_RULE_IDS.SPRING_PROPERTIES
          ? SPRING_REMEDIATION
          : DOTNET_REMEDIATION;
      const description = `[${item.ruleId}] (${item.fileKind} / CWE-798) Hardcoded credential at \`${item.propertyPath}\` (\`${maskedVal}\`) in \`${file.filename}\` (line ${item.lineNumber}).\n\n${remediation}`;

      const fpKey = `${item.ruleId}:${item.propertyPath}:${maskedVal}`;
      const standardFp = computeFingerprint(repositoryId, file.filename, "Secret", fpKey);
      const dynFp = computeDynamicFingerprint(repositoryId, file.filename, "Secret", fpKey);

      findings.push({
        type: "Secret",
        category: "secret",
        severity: item.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic ${item.fileKind} config structure rule: ${item.ruleId}`,
        fileLocation: file.filename,
        lineStart: item.lineNumber,
        lineEnd: item.lineNumber,
        codeSnippet: maskedSnippet,
        description,
        remediation,
        guidance: remediation,
        cwe: "CWE-798",
        matchedSignatures: [item.ruleId],
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      });
    }
  }

  return findings;
}
