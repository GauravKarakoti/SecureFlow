/**
 * Deterministic DNS & CDN Provider Token Rules (#3069)
 *
 * Detects leaked API tokens, global keys, and EdgeGrid credentials for DNS
 * registrars and CDN providers while skipping non-secret identifiers (such as
 * Zone IDs, Account IDs, Service IDs, Shopper IDs, API usernames, and hosts):
 *  1. Cloudflare API Tokens & Global API Keys (`SEC_DNS_CLOUDFLARE_TOKEN`)
 *  2. GoDaddy API Keys & Secrets (`SEC_DNS_GODADDY_KEY`)
 *  3. Namecheap API Keys (`SEC_DNS_NAMECHEAP_KEY`)
 *  4. Fastly API Tokens (`SEC_CDN_FASTLY_TOKEN`)
 *  5. Akamai EdgeGrid Credentials (`SEC_CDN_AKAMAI_EDGEGRID`)
 *
 * Safeguards:
 *  - Uses key-name / header / file context proximity where raw formats are ambiguous
 *    (e.g. hex digests, base64 strings, or alphanumeric tokens).
 *  - Skips Zone IDs, Account IDs, Service IDs, Shopper IDs, usernames, Client IPs,
 *    EdgeGrid `host` endpoints, placeholders, and environment lookups.
 *  - Masks all secret values across `codeSnippet`, `description`, and fingerprints.
 *  - Includes provider-specific rotation links and remediation steps.
 */

import path from "node:path";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const DNS_CDN_RULE_IDS = {
  CLOUDFLARE_TOKEN: "SEC_DNS_CLOUDFLARE_TOKEN",
  GODADDY_KEY: "SEC_DNS_GODADDY_KEY",
  NAMECHEAP_KEY: "SEC_DNS_NAMECHEAP_KEY",
  FASTLY_TOKEN: "SEC_CDN_FASTLY_TOKEN",
  AKAMAI_EDGEGRID: "SEC_CDN_AKAMAI_EDGEGRID",
} as const;

export type DnsCdnRuleId = (typeof DNS_CDN_RULE_IDS)[keyof typeof DNS_CDN_RULE_IDS];

export interface DnsCdnRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

export const DNS_CDN_ROTATION_URLS: Record<DnsCdnRuleId, string> = {
  [DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN]: "https://dash.cloudflare.com/profile/api-tokens",
  [DNS_CDN_RULE_IDS.GODADDY_KEY]: "https://developer.godaddy.com/keys",
  [DNS_CDN_RULE_IDS.NAMECHEAP_KEY]: "https://ap.www.namecheap.com/settings/tools/apiaccess/",
  [DNS_CDN_RULE_IDS.FASTLY_TOKEN]: "https://manage.fastly.com/account/personal/tokens",
  [DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID]: "https://control.akamai.com/apps/identity-management/",
};

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

interface ProviderMeta {
  ruleId: DnsCdnRuleId;
  provider: string;
  rotationUrl: string;
  severity: Severity;
  remediation: string;
}

const PROVIDER_META: Record<DnsCdnRuleId, ProviderMeta> = {
  [DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN]: {
    ruleId: DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN,
    provider: "Cloudflare",
    rotationUrl: DNS_CDN_ROTATION_URLS[DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN],
    severity: "CRITICAL",
    remediation: [
      `1. Roll or revoke the leaked Cloudflare API Token / Global API Key immediately at: ${DNS_CDN_ROTATION_URLS[DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN]}`,
      "2. Replace Global API Keys with least-privilege scoped API Tokens restricted by zone, permissions, and client IP filtering.",
      "3. Review Cloudflare Audit Logs for unauthorized DNS record changes, Workers deployments, or SSL/origin edits.",
    ].join("\n"),
  },
  [DNS_CDN_RULE_IDS.GODADDY_KEY]: {
    ruleId: DNS_CDN_RULE_IDS.GODADDY_KEY,
    provider: "GoDaddy",
    rotationUrl: DNS_CDN_ROTATION_URLS[DNS_CDN_RULE_IDS.GODADDY_KEY],
    severity: "HIGH",
    remediation: [
      `1. Revoke and regenerate the leaked GoDaddy API Key/Secret immediately at: ${DNS_CDN_ROTATION_URLS[DNS_CDN_RULE_IDS.GODADDY_KEY]}`,
      "2. Store `GODADDY_API_KEY` and `GODADDY_API_SECRET` solely in encrypted CI/server secrets.",
      "3. Audit recent domain DNS records, nameserver changes, and domain transfer lock settings.",
    ].join("\n"),
  },
  [DNS_CDN_RULE_IDS.NAMECHEAP_KEY]: {
    ruleId: DNS_CDN_RULE_IDS.NAMECHEAP_KEY,
    provider: "Namecheap",
    rotationUrl: DNS_CDN_ROTATION_URLS[DNS_CDN_RULE_IDS.NAMECHEAP_KEY],
    severity: "HIGH",
    remediation: [
      `1. Disable API access or regenerate your Namecheap API Key immediately at: ${DNS_CDN_ROTATION_URLS[DNS_CDN_RULE_IDS.NAMECHEAP_KEY]}`,
      "2. Restrict Whitelisted IPs in Namecheap API Access settings to trusted build/server egress addresses.",
      "3. Inspect recent DNS host record edits and domain lock status.",
    ].join("\n"),
  },
  [DNS_CDN_RULE_IDS.FASTLY_TOKEN]: {
    ruleId: DNS_CDN_RULE_IDS.FASTLY_TOKEN,
    provider: "Fastly",
    rotationUrl: DNS_CDN_ROTATION_URLS[DNS_CDN_RULE_IDS.FASTLY_TOKEN],
    severity: "HIGH",
    remediation: [
      `1. Revoke and replace the leaked Fastly API token immediately at: ${DNS_CDN_ROTATION_URLS[DNS_CDN_RULE_IDS.FASTLY_TOKEN]}`,
      "2. Issue short-lived, service-scoped tokens restricted to required services (`purge_select`, `global:read`, etc.) instead of superuser tokens.",
      "3. Audit Fastly service version activations, VCL/Compute changes, and cache purge history.",
    ].join("\n"),
  },
  [DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID]: {
    ruleId: DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID,
    provider: "Akamai EdgeGrid",
    rotationUrl: DNS_CDN_ROTATION_URLS[DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID],
    severity: "HIGH",
    remediation: [
      `1. Deactivate and rotate the compromised Akamai EdgeGrid API client credentials immediately at: ${DNS_CDN_ROTATION_URLS[DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID]}`,
      "2. Remove `.edgerc` files from source control (`git rm --cached .edgerc`), add `.edgerc` to `.gitignore`, and inject EdgeGrid credentials from a secret manager.",
      "3. Review Akamai Property Manager, Edge DNS, and Fast Purge audit logs for unauthorized changes.",
    ].join("\n"),
  },
};

const GENERIC_PLACEHOLDER_RE =
  /^(?:your[_-][A-Za-z0-9_-]*|placeholder[A-Za-z0-9_-]*|dummy[A-Za-z0-9_-]*|example[A-Za-z0-9_-]*|sample[A-Za-z0-9_-]*|changeme[A-Za-z0-9_-]*|replace[_-]me[A-Za-z0-9_-]*|test[_-](?:api[_-]?)?(?:key|secret|token|pass)[A-Za-z0-9_-]*|fake[A-Za-z0-9_-]*|mock[A-Za-z0-9_-]*|redacted|masked|omitted|hidden|none|null|undefined|\$\{[^}]+\}|\$\([^)]+\)|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>|process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv)/i;

// Non-secret identifier guards
const NON_SECRET_IDENT_RE =
  /\b(?:ZONE_ID|ACCOUNT_ID|SERVICE_ID|SHOPPER_ID|CLIENT_ID|API_USER|USERNAME|CLIENT_IP|AUTH_EMAIL|EMAIL|zone_id|account_id|service_id|shopper_id|client_ip|api_user|apiUser|zoneId|accountId|serviceId|shopperId)\b/i;

// 1. Cloudflare API Tokens & Global API Keys
const CLOUDFLARE_CTX_RE =
  /\b(?:cloudflare|api\.cloudflare\.com|Cloudflare|cf_api|CLOUDFLARE_|CF_API_)\b/i;
const CLOUDFLARE_EXPLICIT_RE =
  /\b(CLOUDFLARE_(?:API_TOKEN|API_KEY|GLOBAL_API_KEY|AUTH_KEY|DNS_API_TOKEN|WORKERS_API_TOKEN)|CF_(?:API_TOKEN|API_KEY|GLOBAL_API_KEY|AUTH_KEY)|cloudflare(?:ApiToken|ApiKey|GlobalKey)|cfApiToken)\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9_-]{24,80}|[a-f0-9]{37})["']?/gi;
const CLOUDFLARE_X_AUTH_KEY_RE =
  /["']X-Auth-Key["'][ \t]*:[ \t]*["']([a-f0-9]{37}|[A-Za-z0-9_-]{32,64})["']/gi;
const CLOUDFLARE_BEARER_CTX_RE = /\bBearer[ \t]+([A-Za-z0-9_-]{36,64})\b/g;
const CLOUDFLARE_PROP_CTX_RE =
  /\b(apiToken|apiKey|api_token|api_key|globalKey)\b["']?[ \t]*:[ \t]*["']([A-Za-z0-9_-]{32,64}|[a-f0-9]{37})["']/gi;

// 2. GoDaddy API Keys & Secrets
const GODADDY_CTX_RE = /\b(?:godaddy|api\.godaddy\.com|api\.ote-godaddy\.com|GODADDY_)\b/i;
const GODADDY_EXPLICIT_RE =
  /\b(GODADDY_(?:API_KEY|API_SECRET|KEY|SECRET)|godaddy_?api_?(?:key|secret)|godaddy(?:ApiKey|ApiSecret))\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/=_-]{16,128})["']?/gi;
const GODADDY_SSO_KEY_RE = /\bsso-key[ \t]+([A-Za-z0-9_-]{16,64}):([A-Za-z0-9_-]{16,64})\b/g;
const GODADDY_CTX_PROP_RE =
  /\b(apiKey|apiSecret|api_key|api_secret|key|secret)\b["']?[ \t]*:[ \t]*["']([A-Za-z0-9_-]{18,96})["']/gi;

// 3. Namecheap API Keys
const NAMECHEAP_CTX_RE =
  /\b(?:namecheap|api\.namecheap\.com|api\.sandbox\.namecheap\.com|NAMECHEAP_)\b/i;
const NAMECHEAP_EXPLICIT_RE =
  /\b(NAMECHEAP_(?:API_KEY|KEY|SANDBOX_API_KEY)|NC_API_KEY|namecheap_?api_?key|namecheapApiKey)\b["']?[ \t]*[:=][ \t]*["']?([a-f0-9]{32}|[A-Za-z0-9_-]{24,64})["']?/gi;
const NAMECHEAP_QUERY_KEY_RE = /[?&](?:ApiKey|api_key)=([a-f0-9]{32}|[A-Za-z0-9_-]{24,64})/gi;
const NAMECHEAP_CTX_PROP_RE =
  /\b(?:ApiKey|apiKey|api_key)\b["']?[ \t]*[:=][ \t]*["']([a-f0-9]{32}|[A-Za-z0-9_-]{24,64})["']/gi;

// 4. Fastly API Tokens
const FASTLY_CTX_RE = /\b(?:fastly|api\.fastly\.com|Fastly-Key|FASTLY_)\b/i;
const FASTLY_EXPLICIT_RE =
  /\b(FASTLY_(?:API_TOKEN|API_KEY|KEY|TOKEN)|Fastly-Key|fastly_?api_?(?:token|key)|fastly(?:ApiToken|Token|ApiKey))\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9_-]{24,80})["']?/gi;
const FASTLY_HEADER_RE = /["']Fastly-Key["'][ \t]*:[ \t]*["']([A-Za-z0-9_-]{24,80})["']/gi;
const FASTLY_CTX_PROP_RE =
  /\b(?:fastlyKey|apiKey|apiToken|token)\b["']?[ \t]*:[ \t]*["']([A-Za-z0-9_-]{28,80})["']/gi;

// 5. Akamai EdgeGrid Credentials
const AKAMAI_CTX_RE = /\b(?:akamai|edgegrid|akamaiapis\.net|AKAMAI_|\.edgerc)\b/i;
const AKAMAI_EXPLICIT_ENV_RE =
  /\b(AKAMAI_(?:CLIENT_SECRET|ACCESS_TOKEN|CLIENT_TOKEN|EDGEGRID_SECRET)|EDGEGRID_(?:CLIENT_SECRET|ACCESS_TOKEN|CLIENT_TOKEN))\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/=_-]{20,128})["']?/gi;
const AKAMAI_AKAB_CRED_RE =
  /\b(client_secret|access_token|client_token|clientSecret|accessToken|clientToken)\b["']?[ \t]*[:=][ \t]*["']?(akab-[A-Za-z0-9+/=_-]{12,120}|[A-Za-z0-9+/]{32,128}={0,2})["']?/gi;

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
  if (/^(.)\1{9,}$/.test(val)) return true;
  const unique = new Set(val).size;
  return val.length >= 16 && unique <= 3;
}

function isSkippableSecret(raw: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 16) return true;
  if (GENERIC_PLACEHOLDER_RE.test(trimmed)) return true;
  if (isLowEntropyRepeats(trimmed)) return true;
  if (/^(?:[xX*.-]{6,}|0{8,}|12345678\d*)$/.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

function isEdgeRcFile(filename: string): boolean {
  const base = path.posix.basename(filename.trim().replace(/\\/g, "/")).toLowerCase();
  return base === ".edgerc" || base.endsWith(".edgerc");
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

function maskValuesInLine(line: string, values: readonly string[]): string {
  let out = line;
  const sorted = [...new Set(values.filter(Boolean))].sort((a, b) => b.length - a.length);
  for (const val of sorted) {
    out = out.split(val).join(maskSecretValue(val));
  }
  return maskFindingText(out);
}

/**
 * Runs deterministic detectors for Cloudflare, GoDaddy, Namecheap, Fastly, and
 * Akamai EdgeGrid tokens while ignoring non-secret IDs and masking values (#3069).
 */
export function runDnsCdnRules(
  fileChanges: readonly FileChange[],
  options: DnsCdnRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "dnsCdn",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  const emitFinding = (
    file: FileChange,
    line: AnalyzedLine,
    ruleId: DnsCdnRuleId,
    label: string,
    rawValues: readonly string[],
  ): void => {
    if (filter.isRuleDisabled(ruleId)) return;
    const cleanedValues = rawValues
      .map(stripOuterQuotes)
      .filter((v) => !isSkippableSecret(v, customPlaceholders));
    if (cleanedValues.length === 0) return;

    const primarySecret = cleanedValues[0]!;
    const dedupKey = `${file.filename}:${line.number}:${ruleId}:${primarySecret}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const meta = PROVIDER_META[ruleId];
    const maskedVals = cleanedValues.map((v) => maskSecretValue(v));
    const maskedSnippet = maskValuesInLine(line.content.trim(), cleanedValues);
    const description = `[${meta.ruleId}] (${meta.provider} / CWE-798) Exposed ${label} (${maskedVals.map((v) => `\`${v}\``).join(", ")}) in \`${file.filename}\` (line ${line.number}). Rotate immediately at ${meta.rotationUrl}.\n\n${meta.remediation}`;

    const fpKey = `${meta.ruleId}:${maskedVals.join(",")}`;
    const standardFp = computeFingerprint(repositoryId, file.filename, "Secret", fpKey);
    const dynFp = computeDynamicFingerprint(repositoryId, file.filename, "Secret", fpKey);

    findings.push({
      type: "Secret",
      category: "secret",
      severity: meta.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic ${meta.provider} DNS/CDN token rule: ${meta.ruleId}`,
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
    const hasCloudflareCtx = CLOUDFLARE_CTX_RE.test(fileText);
    const hasGodaddyCtx = GODADDY_CTX_RE.test(fileText);
    const hasNamecheapCtx = NAMECHEAP_CTX_RE.test(fileText);
    const hasFastlyCtx = FASTLY_CTX_RE.test(fileText);
    const hasAkamaiCtx = AKAMAI_CTX_RE.test(fileText) || isEdgeRcFile(file.filename);

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;
      const text = line.content;
      const trimmed = text.trim();
      if (
        trimmed.startsWith("#") ||
        trimmed.startsWith("//") ||
        trimmed.startsWith("*") ||
        trimmed.startsWith("[")
      ) {
        continue;
      }

      // 1. Cloudflare API Tokens & Global Keys
      if (!filter.isRuleDisabled(DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN)) {
        execAll(CLOUDFLARE_EXPLICIT_RE, text, (m) => {
          emitFinding(
            file,
            line,
            DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN,
            `Cloudflare credential (\`${m[1]}\`)`,
            [m[2]!],
          );
        });
        if (hasCloudflareCtx) {
          execAll(CLOUDFLARE_X_AUTH_KEY_RE, text, (m) => {
            emitFinding(
              file,
              line,
              DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN,
              "Cloudflare Global API Key (`X-Auth-Key`)",
              [m[1]!],
            );
          });
          execAll(CLOUDFLARE_BEARER_CTX_RE, text, (m) => {
            emitFinding(
              file,
              line,
              DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN,
              "Cloudflare API Bearer Token",
              [m[1]!],
            );
          });
          execAll(CLOUDFLARE_PROP_CTX_RE, text, (m) => {
            if (NON_SECRET_IDENT_RE.test(m[1]!)) return;
            emitFinding(
              file,
              line,
              DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN,
              `Cloudflare credential (\`${m[1]}\`)`,
              [m[2]!],
            );
          });
        }
      }

      // 2. GoDaddy API Keys & Secrets
      if (!filter.isRuleDisabled(DNS_CDN_RULE_IDS.GODADDY_KEY)) {
        execAll(GODADDY_EXPLICIT_RE, text, (m) => {
          emitFinding(
            file,
            line,
            DNS_CDN_RULE_IDS.GODADDY_KEY,
            `GoDaddy credential (\`${m[1]}\`)`,
            [m[2]!],
          );
        });
        execAll(GODADDY_SSO_KEY_RE, text, (m) => {
          emitFinding(
            file,
            line,
            DNS_CDN_RULE_IDS.GODADDY_KEY,
            "GoDaddy `sso-key` API key/secret pair",
            [m[1]!, m[2]!],
          );
        });
        if (hasGodaddyCtx) {
          execAll(GODADDY_CTX_PROP_RE, text, (m) => {
            if (NON_SECRET_IDENT_RE.test(m[1]!)) return;
            emitFinding(
              file,
              line,
              DNS_CDN_RULE_IDS.GODADDY_KEY,
              `GoDaddy API credential (\`${m[1]}\`)`,
              [m[2]!],
            );
          });
        }
      }

      // 3. Namecheap API Keys
      if (!filter.isRuleDisabled(DNS_CDN_RULE_IDS.NAMECHEAP_KEY)) {
        execAll(NAMECHEAP_EXPLICIT_RE, text, (m) => {
          emitFinding(
            file,
            line,
            DNS_CDN_RULE_IDS.NAMECHEAP_KEY,
            `Namecheap API Key (\`${m[1]}\`)`,
            [m[2]!],
          );
        });
        if (hasNamecheapCtx) {
          execAll(NAMECHEAP_QUERY_KEY_RE, text, (m) => {
            emitFinding(
              file,
              line,
              DNS_CDN_RULE_IDS.NAMECHEAP_KEY,
              "Namecheap `ApiKey` parameter",
              [m[1]!],
            );
          });
          execAll(NAMECHEAP_CTX_PROP_RE, text, (m) => {
            emitFinding(file, line, DNS_CDN_RULE_IDS.NAMECHEAP_KEY, "Namecheap API Key", [m[1]!]);
          });
        }
      }

      // 4. Fastly API Tokens
      if (!filter.isRuleDisabled(DNS_CDN_RULE_IDS.FASTLY_TOKEN)) {
        execAll(FASTLY_EXPLICIT_RE, text, (m) => {
          emitFinding(file, line, DNS_CDN_RULE_IDS.FASTLY_TOKEN, `Fastly API Token (\`${m[1]}\`)`, [
            m[2]!,
          ]);
        });
        execAll(FASTLY_HEADER_RE, text, (m) => {
          emitFinding(
            file,
            line,
            DNS_CDN_RULE_IDS.FASTLY_TOKEN,
            "Fastly API Token (`Fastly-Key`)",
            [m[1]!],
          );
        });
        if (hasFastlyCtx) {
          execAll(FASTLY_CTX_PROP_RE, text, (m) => {
            emitFinding(file, line, DNS_CDN_RULE_IDS.FASTLY_TOKEN, "Fastly API Token", [m[1]!]);
          });
        }
      }

      // 5. Akamai EdgeGrid Credentials
      if (!filter.isRuleDisabled(DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID)) {
        execAll(AKAMAI_EXPLICIT_ENV_RE, text, (m) => {
          emitFinding(
            file,
            line,
            DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID,
            `Akamai EdgeGrid credential (\`${m[1]}\`)`,
            [m[2]!],
          );
        });
        if (hasAkamaiCtx && !/^\s*host\s*[:=]/i.test(trimmed)) {
          execAll(AKAMAI_AKAB_CRED_RE, text, (m) => {
            emitFinding(
              file,
              line,
              DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID,
              `Akamai EdgeGrid \`${m[1]}\``,
              [m[2]!],
            );
          });
        }
      }
    }
  }

  return findings;
}
