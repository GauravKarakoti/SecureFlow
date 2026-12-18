import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";

/**
 * Deterministic Azure Bicep & ARM JSON IaC Security Rules (#2847)
 *
 * Inspects `.bicep` files and Azure Resource Manager (ARM) JSON templates for:
 * 1. Storage accounts/containers allowing public blob access
 * 2. Insecure HTTP endpoints (`supportsHttpsTrafficOnly: false`, `httpsOnly: false`, `enableNonSslPort: true`)
 * 3. Missing or weak TLS minimum version (`minimumTlsVersion` / `minTlsVersion` < TLS 1.2)
 * 4. Secrets/passwords passed as plaintext `string` parameters instead of `@secure()` / `securestring`
 *
 * All findings include `resourceType`, `propertyPath`, and concrete `remediation` guidance.
 * Malformed templates (invalid JSON or unbalanced Bicep braces) are skipped safely without failing scans.
 */

export const AZURE_IAC_RULE_IDS = {
  STORAGE_PUBLIC_BLOB: "SEC_AZURE_STORAGE_PUBLIC_BLOB",
  INSECURE_HTTP_ENDPOINT: "SEC_AZURE_INSECURE_HTTP",
  TLS_MINIMUM_VERSION: "SEC_AZURE_TLS_MIN_VERSION",
  PLAINTEXT_SECRET_PARAM: "SEC_AZURE_PLAINTEXT_SECRET_PARAM",
} as const;

export type AzureIacRuleId = (typeof AZURE_IAC_RULE_IDS)[keyof typeof AZURE_IAC_RULE_IDS];

export type AzureTemplateFormat = "bicep" | "arm-json";

export interface AzureIacFinding {
  ruleId: AzureIacRuleId;
  format: AzureTemplateFormat;
  cwe: string;
  severity: Severity;
  type: "Misconfig" | "Secret";
  resourceType: string;
  propertyPath: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  remediation: string;
}

export interface AzureIacRuleOptions {
  repositoryId?: string;
  enabled?: boolean;
  disabledRules?: readonly string[];
}

const REMEDIATIONS: Readonly<Record<AzureIacRuleId, string>> = {
  [AZURE_IAC_RULE_IDS.STORAGE_PUBLIC_BLOB]: [
    "Disable anonymous public blob access on Azure Storage accounts by setting `allowBlobPublicAccess: false` (and `publicAccess: 'None'` on containers).",
    "Bicep example: `properties: { allowBlobPublicAccess: false }`",
  ].join("\n"),
  [AZURE_IAC_RULE_IDS.INSECURE_HTTP_ENDPOINT]: [
    "Enforce HTTPS-only traffic (`supportsHttpsTrafficOnly: true` on storage accounts, `httpsOnly: true` on App Services, `enableNonSslPort: false` on Redis caches).",
  ].join("\n"),
  [AZURE_IAC_RULE_IDS.TLS_MINIMUM_VERSION]: [
    "Explicitly set minimum TLS version to `TLS1_2` (or `TLS1_3` / `'1.2'` on App Services) in `properties.minimumTlsVersion` so legacy TLS 1.0/1.1 connections are rejected.",
  ].join("\n"),
  [AZURE_IAC_RULE_IDS.PLAINTEXT_SECRET_PARAM]: [
    'Mark secret parameters with `@secure()` in Bicep or `"type": "securestring"` in ARM JSON templates so Azure does not log or persist secret values in deployment history.',
    'Example: `@secure() param adminPassword string` (Bicep) or `"type": "securestring"` (ARM JSON).',
  ].join("\n"),
};

const SECRET_PARAM_NAME_REGEX =
  /(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|signing[_-]?key|client[_-]?secret|access[_-]?key|sas[_-]?token|connection[_-]?string|conn[_-]?str|admin[_-]?password|sql[_-]?password|storage[_-]?key|master[_-]?key|auth[_-]?key|jwt[_-]?secret|webhook[_-]?secret)/i;

const NON_SECRET_PARAM_EXCLUSION_REGEX =
  /^(?:secret[_-]?name|key[_-]?vault[_-]?secret[_-]?(?:id|uri|name)|secret[_-]?uri|token[_-]?(?:ttl|expiry|lifetime)|password[_-]?length|require[_-]?password|enable[_-]?secret)/i;

const WEAK_TLS_VERSION_REGEX = /^(?:tls1_0|tls1_1|1\.0|1\.1|sslv3)$/i;
const STRONG_TLS_VERSION_REGEX = /^(?:tls1_2|tls1_3|1\.2|1\.3)$/i;

function isSecretParamName(name: string): boolean {
  return SECRET_PARAM_NAME_REGEX.test(name) && !NON_SECRET_PARAM_EXCLUSION_REGEX.test(name);
}

export function classifyAzureTemplateFormat(
  filename: string,
  source: string,
): AzureTemplateFormat | null {
  const lower = filename.toLowerCase();
  if (lower.endsWith(".bicep") || lower.endsWith(".bicepparam")) {
    return "bicep";
  }
  if (!lower.endsWith(".json")) {
    return null;
  }

  // Fast signature check before attempting JSON.parse
  if (
    /deploymentTemplate\.json|subscriptionDeploymentTemplate\.json|managementGroupDeploymentTemplate\.json|tenantDeploymentTemplate\.json/i.test(
      source,
    )
  ) {
    return "arm-json";
  }
  if (/"contentVersion"\s*:/.test(source) && /"resources"\s*:/.test(source)) {
    return "arm-json";
  }
  return null;
}

function findLineForPattern(
  lines: readonly string[],
  pattern: string,
  fallback: number = 1,
): number {
  const idx = lines.findIndex((line) => line.includes(pattern));
  return idx >= 0 ? idx + 1 : fallback;
}

function maskDefaultAssignmentSnippet(rawLine: string): string {
  const masked = maskFindingText(rawLine);
  if (masked !== rawLine) return masked;
  return rawLine.replace(/=\s*(['"])([^'"]{3,})\1/g, "= $1***[MASKED]$1");
}

function evaluateAzureResourceProperties(
  resourceType: string,
  props: Record<string, unknown>,
  findLine: (key: string) => number,
  format: AzureTemplateFormat,
  filename: string,
  lines: readonly string[],
): AzureIacFinding[] {
  const findings: AzureIacFinding[] = [];
  const lowerType = resourceType.toLowerCase();

  if (lowerType === "microsoft.storage/storageaccounts") {
    if (props.allowBlobPublicAccess === true) {
      const line = findLine("allowBlobPublicAccess");
      findings.push({
        ruleId: AZURE_IAC_RULE_IDS.STORAGE_PUBLIC_BLOB,
        format,
        cwe: "CWE-284",
        severity: "HIGH",
        type: "Misconfig",
        resourceType,
        propertyPath: "properties.allowBlobPublicAccess",
        fileLocation: filename,
        lineStart: line,
        lineEnd: line,
        snippet: (lines[line - 1] ?? "allowBlobPublicAccess: true").trim(),
        description: `Resource "${resourceType}" sets "properties.allowBlobPublicAccess" to true, allowing anonymous public blob reads.`,
        remediation: REMEDIATIONS[AZURE_IAC_RULE_IDS.STORAGE_PUBLIC_BLOB],
      });
    }

    if (props.supportsHttpsTrafficOnly === false) {
      const line = findLine("supportsHttpsTrafficOnly");
      findings.push({
        ruleId: AZURE_IAC_RULE_IDS.INSECURE_HTTP_ENDPOINT,
        format,
        cwe: "CWE-319",
        severity: "HIGH",
        type: "Misconfig",
        resourceType,
        propertyPath: "properties.supportsHttpsTrafficOnly",
        fileLocation: filename,
        lineStart: line,
        lineEnd: line,
        snippet: (lines[line - 1] ?? "supportsHttpsTrafficOnly: false").trim(),
        description: `Resource "${resourceType}" sets "properties.supportsHttpsTrafficOnly" to false, permitting unencrypted HTTP requests.`,
        remediation: REMEDIATIONS[AZURE_IAC_RULE_IDS.INSECURE_HTTP_ENDPOINT],
      });
    }

    const minTls = props.minimumTlsVersion;
    if (minTls === undefined || minTls === null) {
      const line = findLine(resourceType) || findLine("properties");
      findings.push({
        ruleId: AZURE_IAC_RULE_IDS.TLS_MINIMUM_VERSION,
        format,
        cwe: "CWE-326",
        severity: "HIGH",
        type: "Misconfig",
        resourceType,
        propertyPath: "properties.minimumTlsVersion",
        fileLocation: filename,
        lineStart: line,
        lineEnd: line,
        snippet: (lines[line - 1] ?? resourceType).trim(),
        description: `Resource "${resourceType}" omits "properties.minimumTlsVersion", falling back to legacy TLS versions.`,
        remediation: REMEDIATIONS[AZURE_IAC_RULE_IDS.TLS_MINIMUM_VERSION],
      });
    } else if (typeof minTls === "string" && WEAK_TLS_VERSION_REGEX.test(minTls.trim())) {
      const line = findLine("minimumTlsVersion");
      findings.push({
        ruleId: AZURE_IAC_RULE_IDS.TLS_MINIMUM_VERSION,
        format,
        cwe: "CWE-326",
        severity: "HIGH",
        type: "Misconfig",
        resourceType,
        propertyPath: "properties.minimumTlsVersion",
        fileLocation: filename,
        lineStart: line,
        lineEnd: line,
        snippet: (lines[line - 1] ?? `minimumTlsVersion: ${minTls}`).trim(),
        description: `Resource "${resourceType}" configures weak TLS version "${minTls}" at "properties.minimumTlsVersion".`,
        remediation: REMEDIATIONS[AZURE_IAC_RULE_IDS.TLS_MINIMUM_VERSION],
      });
    }
  }

  if (lowerType === "microsoft.storage/storageaccounts/blobservices/containers") {
    const publicAccess = props.publicAccess;
    if (
      typeof publicAccess === "string" &&
      (publicAccess.toLowerCase() === "blob" || publicAccess.toLowerCase() === "container")
    ) {
      const line = findLine("publicAccess");
      findings.push({
        ruleId: AZURE_IAC_RULE_IDS.STORAGE_PUBLIC_BLOB,
        format,
        cwe: "CWE-284",
        severity: "HIGH",
        type: "Misconfig",
        resourceType,
        propertyPath: "properties.publicAccess",
        fileLocation: filename,
        lineStart: line,
        lineEnd: line,
        snippet: (lines[line - 1] ?? `publicAccess: ${publicAccess}`).trim(),
        description: `Resource "${resourceType}" enables public container access ("${publicAccess}") at "properties.publicAccess".`,
        remediation: REMEDIATIONS[AZURE_IAC_RULE_IDS.STORAGE_PUBLIC_BLOB],
      });
    }
  }

  if (lowerType === "microsoft.web/sites" || lowerType === "microsoft.web/sites/slots") {
    if (props.httpsOnly === false) {
      const line = findLine("httpsOnly");
      findings.push({
        ruleId: AZURE_IAC_RULE_IDS.INSECURE_HTTP_ENDPOINT,
        format,
        cwe: "CWE-319",
        severity: "HIGH",
        type: "Misconfig",
        resourceType,
        propertyPath: "properties.httpsOnly",
        fileLocation: filename,
        lineStart: line,
        lineEnd: line,
        snippet: (lines[line - 1] ?? "httpsOnly: false").trim(),
        description: `Resource "${resourceType}" disables HTTPS enforcement at "properties.httpsOnly".`,
        remediation: REMEDIATIONS[AZURE_IAC_RULE_IDS.INSECURE_HTTP_ENDPOINT],
      });
    }

    const siteConfig = props.siteConfig;
    if (siteConfig && typeof siteConfig === "object" && !Array.isArray(siteConfig)) {
      const minTls = (siteConfig as Record<string, unknown>).minTlsVersion;
      if (
        typeof minTls === "string" &&
        WEAK_TLS_VERSION_REGEX.test(minTls.trim()) &&
        !STRONG_TLS_VERSION_REGEX.test(minTls.trim())
      ) {
        const line = findLine("minTlsVersion");
        findings.push({
          ruleId: AZURE_IAC_RULE_IDS.TLS_MINIMUM_VERSION,
          format,
          cwe: "CWE-326",
          severity: "HIGH",
          type: "Misconfig",
          resourceType,
          propertyPath: "properties.siteConfig.minTlsVersion",
          fileLocation: filename,
          lineStart: line,
          lineEnd: line,
          snippet: (lines[line - 1] ?? `minTlsVersion: ${minTls}`).trim(),
          description: `Resource "${resourceType}" uses weak TLS "${minTls}" at "properties.siteConfig.minTlsVersion".`,
          remediation: REMEDIATIONS[AZURE_IAC_RULE_IDS.TLS_MINIMUM_VERSION],
        });
      }
    }
  }

  if (lowerType === "microsoft.cache/redis" && props.enableNonSslPort === true) {
    const line = findLine("enableNonSslPort");
    findings.push({
      ruleId: AZURE_IAC_RULE_IDS.INSECURE_HTTP_ENDPOINT,
      format,
      cwe: "CWE-319",
      severity: "HIGH",
      type: "Misconfig",
      resourceType,
      propertyPath: "properties.enableNonSslPort",
      fileLocation: filename,
      lineStart: line,
      lineEnd: line,
      snippet: (lines[line - 1] ?? "enableNonSslPort: true").trim(),
      description: `Resource "${resourceType}" enables unencrypted non-TLS port at "properties.enableNonSslPort".`,
      remediation: REMEDIATIONS[AZURE_IAC_RULE_IDS.INSECURE_HTTP_ENDPOINT],
    });
  }

  return findings;
}

function scanArmJsonTemplate(source: string, filename: string): AzureIacFinding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(source);
  } catch {
    // Malformed ARM JSON must be skipped safely.
    return [];
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return [];
  }

  const root = parsed as Record<string, unknown>;
  const lines = source.replace(/\r\n/g, "\n").split("\n");
  const findings: AzureIacFinding[] = [];

  // 1. Inspect parameters block for plaintext secret types
  if (root.parameters && typeof root.parameters === "object" && !Array.isArray(root.parameters)) {
    for (const [paramName, paramDef] of Object.entries(
      root.parameters as Record<string, unknown>,
    )) {
      if (!paramDef || typeof paramDef !== "object" || Array.isArray(paramDef)) continue;
      const paramObj = paramDef as Record<string, unknown>;
      const paramType = typeof paramObj.type === "string" ? paramObj.type.trim().toLowerCase() : "";

      if (
        isSecretParamName(paramName) &&
        paramType !== "securestring" &&
        paramType !== "secureobject"
      ) {
        const line = findLineForPattern(lines, `"${paramName}"`, 1);
        findings.push({
          ruleId: AZURE_IAC_RULE_IDS.PLAINTEXT_SECRET_PARAM,
          format: "arm-json",
          cwe: "CWE-798",
          severity: "HIGH",
          type: "Secret",
          resourceType: "ARM Parameter",
          propertyPath: `parameters.${paramName}.type`,
          fileLocation: filename,
          lineStart: line,
          lineEnd: line,
          snippet: maskDefaultAssignmentSnippet((lines[line - 1] ?? `"${paramName}"`).trim()),
          description: `Resource "ARM Parameter" property "parameters.${paramName}.type" uses "${paramType || "string"}" instead of "securestring" for a sensitive parameter.`,
          remediation: REMEDIATIONS[AZURE_IAC_RULE_IDS.PLAINTEXT_SECRET_PARAM],
        });
      }
    }
  }

  // 2. Inspect resources array recursively (including nested child `resources`)
  const visitResources = (resourcesList: unknown) => {
    if (!Array.isArray(resourcesList)) return;

    for (const entry of resourcesList) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const resObj = entry as Record<string, unknown>;
      const rawType = typeof resObj.type === "string" ? resObj.type : "";
      const props =
        resObj.properties &&
        typeof resObj.properties === "object" &&
        !Array.isArray(resObj.properties)
          ? (resObj.properties as Record<string, unknown>)
          : null;

      if (rawType && props) {
        const resourceLine = findLineForPattern(lines, rawType, 1);
        const findPropLine = (key: string): number => {
          for (let i = resourceLine - 1; i < lines.length; i++) {
            if (lines[i].includes(`"${key}"`) || lines[i].includes(key)) {
              return i + 1;
            }
          }
          return resourceLine;
        };

        findings.push(
          ...evaluateAzureResourceProperties(
            rawType,
            props,
            findPropLine,
            "arm-json",
            filename,
            lines,
          ),
        );
      }

      if (resObj.resources) {
        visitResources(resObj.resources);
      }
    }
  };

  visitResources(root.resources);
  return findings;
}

function isBicepBalanced(source: string): boolean {
  let depth = 0;
  let quote: string | null = null;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    const next = source[i + 1] ?? "";

    if (inLineComment) {
      if (ch === "\n") inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i++;
      }
      continue;
    }
    if (quote) {
      if (ch === quote && source[i - 1] !== "\\") quote = null;
      continue;
    }
    if (ch === "/" && next === "/") {
      inLineComment = true;
      i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth < 0) return false;
    }
  }

  return depth === 0 && quote === null && !inBlockComment;
}

function stripBicepComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote && line[i - 1] !== "\\") quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "/" && line[i + 1] === "/") {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseBicepScalarValue(rawVal: string): unknown {
  const clean = stripBicepComment(rawVal).trim();
  if (clean === "true") return true;
  if (clean === "false") return false;
  if (clean === "null") return null;
  if (
    clean.length >= 2 &&
    ((clean.startsWith("'") && clean.endsWith("'")) ||
      (clean.startsWith('"') && clean.endsWith('"')))
  ) {
    return clean.slice(1, -1);
  }
  return clean;
}

function scanBicepTemplate(source: string, filename: string): AzureIacFinding[] {
  // Reject malformed / unbalanced Bicep templates safely.
  if (!isBicepBalanced(source)) {
    return [];
  }

  const lines = source.replace(/\r\n/g, "\n").split("\n");
  const findings: AzureIacFinding[] = [];

  // 1. Inspect `param` declarations with optional `@secure()` / `@sys.secure()` decorators
  let pendingSecureDecorator = false;
  let braceDepth = 0;
  let inDecoratorList = false;

  for (let i = 0; i < lines.length; i++) {
    const clean = stripBicepComment(lines[i]).trim();
    if (!clean) continue;

    if (braceDepth === 0) {
      if (clean.startsWith("@")) {
        if (/^@(?:sys\.)?secure\s*\(/i.test(clean)) {
          pendingSecureDecorator = true;
        }
        if (clean.includes("(") && !clean.includes(")")) {
          inDecoratorList = true;
        }
        continue;
      }

      if (inDecoratorList) {
        if (clean.includes(")")) inDecoratorList = false;
        continue;
      }

      const paramMatch = /^param\s+([a-zA-Z_][\w]*)\s+([a-zA-Z_][\w]*)(.*)$/.exec(clean);
      if (paramMatch) {
        const paramName = paramMatch[1];
        const paramType = paramMatch[2].toLowerCase();
        if (
          isSecretParamName(paramName) &&
          !pendingSecureDecorator &&
          (paramType === "string" || paramType === "object")
        ) {
          findings.push({
            ruleId: AZURE_IAC_RULE_IDS.PLAINTEXT_SECRET_PARAM,
            format: "bicep",
            cwe: "CWE-798",
            severity: "HIGH",
            type: "Secret",
            resourceType: "Bicep Parameter",
            propertyPath: `parameters.${paramName}`,
            fileLocation: filename,
            lineStart: i + 1,
            lineEnd: i + 1,
            snippet: maskDefaultAssignmentSnippet(clean),
            description: `Resource "Bicep Parameter" property "parameters.${paramName}" declares "${paramType}" without "@secure()".`,
            remediation: REMEDIATIONS[AZURE_IAC_RULE_IDS.PLAINTEXT_SECRET_PARAM],
          });
        }
        pendingSecureDecorator = false;
      } else if (!clean.startsWith("type ") && !clean.startsWith("metadata ")) {
        pendingSecureDecorator = false;
      }
    }

    for (const ch of clean) {
      if (ch === "{") braceDepth++;
      else if (ch === "}" && braceDepth > 0) braceDepth--;
    }
  }

  // 2. Parse `resource <symbolicName> '<type>@<apiVersion>' = { ... }` blocks
  interface BicepBlockState {
    resourceType: string;
    startLine: number;
    resourceDepth: number;
    stack: string[];
    props: Record<string, unknown>;
    propLines: Map<string, number>;
    siteConfig: Record<string, unknown>;
  }

  let activeResource: BicepBlockState | null = null;
  let currentDepth = 0;

  const flushResource = () => {
    if (!activeResource) return;
    if (activeResource.siteConfig && Object.keys(activeResource.siteConfig).length > 0) {
      activeResource.props.siteConfig = activeResource.siteConfig;
    }

    const res = activeResource;
    findings.push(
      ...evaluateAzureResourceProperties(
        res.resourceType,
        res.props,
        (key) => res.propLines.get(key) ?? res.startLine,
        "bicep",
        filename,
        lines,
      ),
    );
    activeResource = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const clean = stripBicepComment(lines[i]).trim();
    if (!clean) continue;

    if (!activeResource) {
      const resMatch =
        /^resource\s+[a-zA-Z_][\w]*\s+['"]([^'"@]+)(?:@[^'"]+)?['"]\s*=\s*(?:if\s*\([^)]+\)\s*)?\{$/.exec(
          clean,
        );
      if (resMatch) {
        currentDepth++;
        activeResource = {
          resourceType: resMatch[1],
          startLine: i + 1,
          resourceDepth: currentDepth,
          stack: [],
          props: {},
          propLines: new Map(),
          siteConfig: {},
        };
        continue;
      }
      for (const ch of clean) {
        if (ch === "{") currentDepth++;
        else if (ch === "}" && currentDepth > 0) currentDepth--;
      }
      continue;
    }

    // Track closing braces or opening sub-objects inside active resource block
    if (clean === "}") {
      currentDepth--;
      if (currentDepth < activeResource.resourceDepth) {
        flushResource();
      } else {
        activeResource.stack.pop();
      }
      continue;
    }

    const openObjMatch = /^([a-zA-Z0-9_.-]+)\s*:\s*\{$/.exec(clean);
    if (openObjMatch) {
      currentDepth++;
      activeResource.stack.push(openObjMatch[1]);
      if (openObjMatch[1] === "properties" && !activeResource.propLines.has("properties")) {
        activeResource.propLines.set("properties", i + 1);
      }
      continue;
    }

    const kvMatch = /^([a-zA-Z0-9_.-]+)\s*:\s*(.+)$/.exec(clean);
    if (kvMatch) {
      const key = kvMatch[1];
      const val = parseBicepScalarValue(kvMatch[2]);
      const currentContainer = activeResource.stack[activeResource.stack.length - 1];

      if (currentContainer === "properties") {
        activeResource.props[key] = val;
        activeResource.propLines.set(key, i + 1);
      } else if (
        currentContainer === "siteConfig" &&
        activeResource.stack[activeResource.stack.length - 2] === "properties"
      ) {
        activeResource.siteConfig[key] = val;
        activeResource.propLines.set(key, i + 1);
      }
    }

    // Account for any inline `{` / `}` on non-object single lines
    for (const ch of clean) {
      if (ch === "{") currentDepth++;
      else if (ch === "}") {
        currentDepth--;
        if (activeResource && currentDepth < activeResource.resourceDepth) {
          flushResource();
          break;
        }
      }
    }
  }

  flushResource();
  return findings;
}

/**
 * Scans raw Azure Bicep or ARM JSON template text (#2847).
 */
export function scanSourceForAzureIac(source: string, filename: string): AzureIacFinding[] {
  if (!source || typeof source !== "string") return [];
  const format = classifyAzureTemplateFormat(filename, source);
  if (!format) return [];

  try {
    return format === "arm-json"
      ? scanArmJsonTemplate(source, filename)
      : scanBicepTemplate(source, filename);
  } catch {
    return [];
  }
}

function reconstructNewSideSource(file: FileChange): {
  source: string;
  addedLinesSet: Set<number> | null;
} {
  if (file.content && file.content.trim()) {
    return { source: file.content.replace(/\r\n/g, "\n"), addedLinesSet: null };
  }
  const patch = file.patch ?? "";
  if (!patch.trim()) return { source: "", addedLinesSet: null };

  if (patch.includes("@@")) {
    const parsed = parseUnifiedPatch(patch);
    const addedSet = new Set<number>();
    const byLine = new Map<number, string>();
    let maxNum = 0;

    for (const line of parsed.lines) {
      byLine.set(line.number, line.content);
      if (line.number > maxNum) maxNum = line.number;
      if (line.kind === "added") addedSet.add(line.number);
    }
    const rebuilt: string[] = [];
    for (let n = 1; n <= maxNum; n++) {
      rebuilt.push(byLine.get(n) ?? "");
    }
    return {
      source: rebuilt.join("\n"),
      addedLinesSet: addedSet.size > 0 ? addedSet : null,
    };
  }

  const lines = patch.replace(/\r\n/g, "\n").split("\n");
  const hasMarkers =
    /^diff --git /m.test(patch) || lines.some((l) => l.startsWith("+") && !l.startsWith("+++"));
  if (hasMarkers) {
    const kept: string[] = [];
    const addedSet = new Set<number>();
    let num = 1;
    for (const l of lines) {
      if (l.startsWith("+++") || l.startsWith("---")) continue;
      if (l.startsWith("+")) {
        kept.push(l.slice(1));
        addedSet.add(num);
        num++;
      } else if (!l.startsWith("-")) {
        kept.push(l.startsWith(" ") ? l.slice(1) : l);
        num++;
      }
    }
    return { source: kept.join("\n"), addedLinesSet: addedSet };
  }

  return { source: patch.replace(/\r\n/g, "\n"), addedLinesSet: null };
}

/**
 * Scans a single changed `.bicep` or ARM `.json` file into `ScanFinding[]`.
 */
export function scanFileWithAzureIacRules(
  file: FileChange,
  options: AzureIacRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];
  const { source, addedLinesSet } = reconstructNewSideSource(file);
  if (!source.trim()) return [];

  const disabledSet = new Set((options.disabledRules ?? []).map((r) => r.trim().toUpperCase()));
  const repositoryId = options.repositoryId ?? "default-repo";

  return scanSourceForAzureIac(source, file.filename)
    .filter((f) => !disabledSet.has(f.ruleId.toUpperCase()))
    .filter((f) => !addedLinesSet || addedLinesSet.has(f.lineStart))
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
        confidenceReason: `Deterministic Azure ${finding.format} IaC rule: ${finding.ruleId}`,
        description: `[${finding.ruleId}] (${finding.cwe}) ${finding.description}`,
        fileLocation: file.filename,
        lineStart: finding.lineStart,
        lineEnd: finding.lineEnd,
        codeSnippet: finding.snippet,
        remediation: finding.remediation,
        matchedSignatures: [finding.ruleId, "iac-rules-deterministic"],
        cwe: finding.cwe,
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      };
    });
}

/**
 * Runs deterministic Azure Bicep & ARM JSON rules across changed files (#2847).
 */
export function runAzureIacRules(
  files: readonly FileChange[],
  options: AzureIacRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set((options.disabledRules ?? []).map((r) => r.trim().toUpperCase()));
  if (disabledSet.has("AZURE-IAC") || disabledSet.has("AZURE_IAC")) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithAzureIacRules(file, options));
  }
  return findings;
}
