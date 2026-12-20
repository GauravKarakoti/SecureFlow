/**
 * Deterministic Business SaaS API Token Rules (#2989)
 *
 * Detects leaked API tokens, session tokens, and client secrets for common
 * business SaaS platforms using prefix rules, minimum length constraints, and
 * key-name context to avoid false positives:
 *  1. Atlassian API tokens (`SEC_SAAS_ATLASSIAN_TOKEN`)
 *  2. Airtable personal access tokens (`SEC_SAAS_AIRTABLE_PAT`)
 *  3. HubSpot private app tokens (`SEC_SAAS_HUBSPOT_TOKEN`)
 *  4. Salesforce session IDs & client secrets (`SEC_SAAS_SALESFORCE_SECRET`)
 *  5. Auth0 client secrets (`SEC_SAAS_AUTH0_SECRET`)
 *  6. Okta API tokens (`SEC_SAAS_OKTA_TOKEN`)
 *  7. Zendesk API / OAuth tokens (`SEC_SAAS_ZENDESK_TOKEN`)
 *  8. Shopify access & shared secret tokens (`SEC_SAAS_SHOPIFY_TOKEN`)
 *  9. Notion integration tokens (`SEC_SAAS_NOTION_TOKEN`)
 *
 * Every finding names the provider, masks the credential value, skips
 * placeholders (such as `YOUR_TOKEN`), and includes a direct revocation URL.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const SAAS_TOKEN_RULE_IDS = {
  ATLASSIAN_TOKEN: "SEC_SAAS_ATLASSIAN_TOKEN",
  AIRTABLE_PAT: "SEC_SAAS_AIRTABLE_PAT",
  HUBSPOT_TOKEN: "SEC_SAAS_HUBSPOT_TOKEN",
  SALESFORCE_SECRET: "SEC_SAAS_SALESFORCE_SECRET",
  AUTH0_SECRET: "SEC_SAAS_AUTH0_SECRET",
  OKTA_TOKEN: "SEC_SAAS_OKTA_TOKEN",
  ZENDESK_TOKEN: "SEC_SAAS_ZENDESK_TOKEN",
  SHOPIFY_TOKEN: "SEC_SAAS_SHOPIFY_TOKEN",
  NOTION_TOKEN: "SEC_SAAS_NOTION_TOKEN",
} as const;

export type SaasTokenRuleId = (typeof SAAS_TOKEN_RULE_IDS)[keyof typeof SAAS_TOKEN_RULE_IDS];

export interface SaasTokenRuleOptions {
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

interface SaasProviderMeta {
  ruleId: SaasTokenRuleId;
  providerName: string;
  tokenLabel: string;
  severity: Severity;
  revocationUrl: string;
  remediation: string;
}

export const SAAS_PROVIDER_REVOCATION_URLS: Record<SaasTokenRuleId, string> = {
  [SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN]:
    "https://id.atlassian.com/manage-profile/security/api-tokens",
  [SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT]: "https://airtable.com/create/tokens",
  [SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN]: "https://app.hubspot.com/private-apps",
  [SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET]:
    "https://help.salesforce.com/s/articleView?id=sf.remoteaccess_revoke_token.htm",
  [SAAS_TOKEN_RULE_IDS.AUTH0_SECRET]: "https://manage.auth0.com/#/applications",
  [SAAS_TOKEN_RULE_IDS.OKTA_TOKEN]:
    "https://developer.okta.com/docs/guides/create-an-api-token/main/#revoke-an-api-token",
  [SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN]:
    "https://support.zendesk.com/hc/en-us/articles/4408889192858",
  [SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN]: "https://partners.shopify.com/organizations",
  [SAAS_TOKEN_RULE_IDS.NOTION_TOKEN]: "https://www.notion.so/profile/integrations",
};

const SAAS_META: Record<SaasTokenRuleId, SaasProviderMeta> = {
  [SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN]: {
    ruleId: SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN,
    providerName: "Atlassian",
    tokenLabel: "Atlassian API Token",
    severity: "HIGH",
    revocationUrl: SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN],
    remediation: [
      `1. Revoke the leaked Atlassian API token immediately at: ${SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN]}`,
      "2. Issue a minimal-scope replacement token or OAuth 2.0 app integration and inject it via CI/CD secrets.",
    ].join("\n"),
  },
  [SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT]: {
    ruleId: SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT,
    providerName: "Airtable",
    tokenLabel: "Airtable Personal Access Token",
    severity: "HIGH",
    revocationUrl: SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT],
    remediation: [
      `1. Revoke the compromised Airtable Personal Access Token immediately at: ${SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT]}`,
      "2. Create a scoped PAT limited to only required bases/workspaces and store it in a secret manager.",
    ].join("\n"),
  },
  [SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN]: {
    ruleId: SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN,
    providerName: "HubSpot",
    tokenLabel: "HubSpot Private App Token",
    severity: "HIGH",
    revocationUrl: SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN],
    remediation: [
      `1. Rotate or revoke the HubSpot private app token immediately in HubSpot Private Apps: ${SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN]}`,
      "2. Audit CRM export logs and restrict CRM scopes on replacement private app tokens.",
    ].join("\n"),
  },
  [SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET]: {
    ruleId: SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET,
    providerName: "Salesforce",
    tokenLabel: "Salesforce Session Token / Client Secret",
    severity: "HIGH",
    revocationUrl: SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET],
    remediation: [
      `1. Revoke the active Salesforce OAuth session/token or rotate the Connected App Consumer Secret immediately: ${SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET]}`,
      "2. Keep Salesforce Connected App secrets and session IDs solely in encrypted server secrets.",
    ].join("\n"),
  },
  [SAAS_TOKEN_RULE_IDS.AUTH0_SECRET]: {
    ruleId: SAAS_TOKEN_RULE_IDS.AUTH0_SECRET,
    providerName: "Auth0",
    tokenLabel: "Auth0 Client Secret",
    severity: "HIGH",
    revocationUrl: SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.AUTH0_SECRET],
    remediation: [
      `1. Rotate the exposed Auth0 Application Client Secret immediately in the Auth0 Dashboard: ${SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.AUTH0_SECRET]}`,
      "2. Use PKCE without client secrets for browser/mobile clients and inject M2M secrets via server environment vaults.",
    ].join("\n"),
  },
  [SAAS_TOKEN_RULE_IDS.OKTA_TOKEN]: {
    ruleId: SAAS_TOKEN_RULE_IDS.OKTA_TOKEN,
    providerName: "Okta",
    tokenLabel: "Okta API Token",
    severity: "HIGH",
    revocationUrl: SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.OKTA_TOKEN],
    remediation: [
      `1. Revoke the Okta API (` +
        "`SSWS`" +
        `) token immediately in Okta Admin Console -> Security -> API -> Tokens: ${SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.OKTA_TOKEN]}`,
      "2. Migrate automation to OAuth 2.0 service apps (`private_key_jwt`) with narrow admin scopes.",
    ].join("\n"),
  },
  [SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN]: {
    ruleId: SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN,
    providerName: "Zendesk",
    tokenLabel: "Zendesk API / OAuth Token",
    severity: "HIGH",
    revocationUrl: SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN],
    remediation: [
      `1. Deactivate and delete the leaked Zendesk API or OAuth token immediately in Zendesk Admin Center: ${SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN]}`,
      "2. Store Zendesk credentials in server-side secret management and rotate affected integrations.",
    ].join("\n"),
  },
  [SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN]: {
    ruleId: SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN,
    providerName: "Shopify",
    tokenLabel: "Shopify Access Token / Shared Secret",
    severity: "HIGH",
    revocationUrl: SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN],
    remediation: [
      `1. Revoke the Shopify Admin/Custom App access token or rotate the Client Secret immediately: ${SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN]}`,
      "2. Limit app API scopes strictly to required resources and inject tokens at runtime.",
    ].join("\n"),
  },
  [SAAS_TOKEN_RULE_IDS.NOTION_TOKEN]: {
    ruleId: SAAS_TOKEN_RULE_IDS.NOTION_TOKEN,
    providerName: "Notion",
    tokenLabel: "Notion Integration Token",
    severity: "HIGH",
    revocationUrl: SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.NOTION_TOKEN],
    remediation: [
      `1. Regenerate or disconnect the Notion Internal Integration secret immediately: ${SAAS_PROVIDER_REVOCATION_URLS[SAAS_TOKEN_RULE_IDS.NOTION_TOKEN]}`,
      "2. Restrict shared Notion workspace pages to dedicated least-privilege integrations.",
    ].join("\n"),
  },
};

const SAAS_PLACEHOLDER_RE =
  /^(?:your[_-]?(?:token|api[_-]?key|secret|client[_-]?secret).*|placeholder.*|dummy.*|example.*|sample.*|changeme.*|replace[_-]me.*|test[_-](?:token|key|secret).*|fake[_-].*|mock[_-].*|redacted|masked|none|null|undefined|(?:ATATT|pat|shpat_|shpss_|ntn_|secret_)[_-]?(?:placeholder|example|your|dummy|test|0{10,}|x{10,})[a-z0-9._-]*|\$\{[^}]+\}|\$\([^)]+\)|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>|process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv)/i;

function extractLines(file: FileChange): AnalyzedLine[] {
  if (typeof file.content === "string" && file.content.trim()) {
    return file.content
      .replace(/\r\n/g, "\n")
      .split("\n")
      .map((content, idx) => ({ number: idx + 1, content, kind: "added" as const }));
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return [];
  const isDiff = patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"));
  if (isDiff) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines.map((l) => ({
          number: l.number,
          content: l.content,
          kind: l.kind,
        }));
      }
    } catch {
      // Fall through
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((content, idx) => ({ number: idx + 1, content, kind: "added" as const }));
}

function isSkippableValue(raw: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 12) return true;
  if (SAAS_PLACEHOLDER_RE.test(trimmed)) return true;
  if (/^(?:[xX*.-]{6,}|0{8,}|12345678\d*)$/.test(trimmed)) return true;
  if (/^[a-z_]+$/i.test(trimmed) && trimmed.includes("_") && trimmed.toUpperCase() === trimmed) {
    return true;
  }
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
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

function execAll(pattern: RegExp, text: string, onMatch: (match: RegExpExecArray) => void): void {
  pattern.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = pattern.exec(text)) !== null) {
    if (m.index === pattern.lastIndex) pattern.lastIndex += 1;
    onMatch(m);
    if (!pattern.global) break;
  }
}

/**
 * Runs deterministic detectors for business SaaS API tokens (Atlassian, Airtable,
 * HubSpot, Salesforce, Auth0, Okta, Zendesk, Shopify, and Notion) with length
 * checks, key-name context, secret masking, and revocation URLs (#2989).
 */
export function runSaasTokenRules(
  fileChanges: readonly FileChange[],
  options: SaasTokenRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "saasTokens",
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
    ruleId: SaasTokenRuleId,
    rawSecret: string,
  ): void => {
    if (filter.isRuleDisabled(ruleId)) return;
    if (isSkippableValue(rawSecret, customPlaceholders)) return;

    const dedupKey = `${file.filename}:${line.number}:${ruleId}:${rawSecret}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const meta = SAAS_META[ruleId];
    const maskedVal = maskSecretValue(rawSecret);
    const trimmedLine = line.content.trim();
    const maskedSnippet = maskFindingText(trimmedLine.split(rawSecret).join(maskedVal));
    const description = `[${meta.ruleId}] (${meta.providerName} / CWE-798) Exposed ${meta.tokenLabel} (\`${maskedVal}\`) in \`${file.filename}\` (line ${line.number}).\n\n${meta.remediation}`;

    const standardFp = computeFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${meta.ruleId}:${maskedVal}`,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${meta.ruleId}:${maskedVal}`,
    );

    findings.push({
      type: "Secret",
      category: "secret",
      severity: meta.severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic ${meta.providerName} SaaS token rule: ${meta.ruleId}`,
      fileLocation: file.filename,
      lineStart: line.number,
      lineEnd: line.number,
      codeSnippet: maskedSnippet,
      description,
      remediation: meta.remediation,
      guidance: meta.remediation,
      helpUrl: meta.revocationUrl,
      cwe: "CWE-798",
      matchedSignatures: [meta.ruleId],
      fingerprint: standardFp,
      dynamicFingerprint: dynFp.fingerprint,
    });
  };

  for (const file of fileChanges) {
    const lines = extractLines(file);
    if (lines.length === 0) continue;

    const fileText = lines.map((l) => l.content).join("\n");

    const hasAuth0Ctx = /\bauth0\b|\.auth0\.(?:com|net|org)/i.test(fileText);
    const hasOktaCtx = /\bokta\b|\.okta(?:preview|-emea)?\.(?:com|org)/i.test(fileText);
    const hasShopifyCtx = /\bshopify\b|\.myshopify\.com|X-Shopify-Access-Token/i.test(fileText);

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;
      const text = line.content;
      const trimmed = text.trim();
      if (trimmed.startsWith("#") || trimmed.startsWith("//")) continue;

      // 1. Atlassian API tokens
      if (!filter.isRuleDisabled(SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN)) {
        execAll(/\b(ATATT[A-Za-z0-9_-]{24,})\b/g, text, (m) => {
          emitFinding(file, line, SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN, m[1]!);
        });
        execAll(
          /\b(?:ATLASSIAN_API_TOKEN|ATLASSIAN_TOKEN|JIRA_API_TOKEN|CONFLUENCE_API_TOKEN|BITBUCKET_APP_PASSWORD)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{16,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN, stripOuterQuotes(m[1]!));
          },
        );
      }

      // 2. Airtable personal access tokens
      if (!filter.isRuleDisabled(SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT)) {
        execAll(/\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{32,64})\b/gi, text, (m) => {
          emitFinding(file, line, SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT, m[1]!);
        });
        execAll(
          /\b(?:AIRTABLE_PAT|AIRTABLE_PERSONAL_ACCESS_TOKEN|AIRTABLE_API_KEY|AIRTABLE_TOKEN)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{14,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT, stripOuterQuotes(m[1]!));
          },
        );
      }

      // 3. HubSpot private app tokens
      if (!filter.isRuleDisabled(SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN)) {
        execAll(
          /\b(pat-(?:na\d|eu\d|ap\d)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/gi,
          text,
          (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN, m[1]!);
          },
        );
        execAll(
          /\b(?:HUBSPOT_PRIVATE_APP_TOKEN|HUBSPOT_ACCESS_TOKEN|HUBSPOT_API_KEY|HUBSPOT_TOKEN)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{16,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN, stripOuterQuotes(m[1]!));
          },
        );
      }

      // 4. Salesforce session tokens & client secrets
      if (!filter.isRuleDisabled(SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET)) {
        execAll(/\b(00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]{24,})\b/g, text, (m) => {
          emitFinding(file, line, SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET, m[1]!);
        });
        execAll(
          /\b(?:SALESFORCE_CLIENT_SECRET|SALESFORCE_CONSUMER_SECRET|SF_CLIENT_SECRET|SALESFORCE_SESSION_ID|SALESFORCE_ACCESS_TOKEN|SF_ACCESS_TOKEN|SALESFORCE_SECURITY_TOKEN)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{14,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET, stripOuterQuotes(m[1]!));
          },
        );
      }

      // 5. Auth0 client secrets
      if (!filter.isRuleDisabled(SAAS_TOKEN_RULE_IDS.AUTH0_SECRET)) {
        execAll(
          /\b(?:AUTH0_CLIENT_SECRET|AUTH0_M2M_CLIENT_SECRET|AUTH0_MANAGEMENT_SECRET|AUTH0_SIGNING_SECRET|AUTH0_API_SECRET)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{20,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.AUTH0_SECRET, stripOuterQuotes(m[1]!));
          },
        );
        if (hasAuth0Ctx) {
          execAll(
            /\b(?:clientSecret|client_secret)\b["']?\s*[:=]\s*["']([A-Za-z0-9_.-]{20,})["']/gi,
            text,
            (m) => {
              emitFinding(file, line, SAAS_TOKEN_RULE_IDS.AUTH0_SECRET, m[1]!);
            },
          );
        }
      }

      // 6. Okta API tokens
      if (!filter.isRuleDisabled(SAAS_TOKEN_RULE_IDS.OKTA_TOKEN)) {
        execAll(/\bSSWS\s+([A-Za-z0-9_-]{24,})/g, text, (m) => {
          emitFinding(file, line, SAAS_TOKEN_RULE_IDS.OKTA_TOKEN, m[1]!);
        });
        if (hasOktaCtx) {
          execAll(/\b(00[A-Za-z0-9_-]{38,})\b/g, text, (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.OKTA_TOKEN, m[1]!);
          });
        }
        execAll(
          /\b(?:OKTA_API_TOKEN|OKTA_TOKEN|OKTA_SSWS_TOKEN|OKTA_CLIENT_SECRET)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{20,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.OKTA_TOKEN, stripOuterQuotes(m[1]!));
          },
        );
      }

      // 7. Zendesk API & OAuth tokens
      if (!filter.isRuleDisabled(SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN)) {
        if (text.includes("/token:")) {
          execAll(
            /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\/token:([A-Za-z0-9]{20,})/g,
            text,
            (m) => {
              emitFinding(file, line, SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN, m[1]!);
            },
          );
        }
        execAll(
          /\b(?:ZENDESK_API_TOKEN|ZENDESK_TOKEN|ZENDESK_OAUTH_TOKEN|ZENDESK_ACCESS_TOKEN|ZENDESK_API_KEY)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{20,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN, stripOuterQuotes(m[1]!));
          },
        );
      }

      // 8. Shopify access & shared secret tokens
      if (!filter.isRuleDisabled(SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN)) {
        execAll(/\b(shp(?:at|ca|pa|ss)_[a-f0-9]{32,})\b/gi, text, (m) => {
          emitFinding(file, line, SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN, m[1]!);
        });
        if (hasShopifyCtx) {
          execAll(
            /["']?X-Shopify-Access-Token["']?\s*[:=]\s*["']([^\s"'\r\n]{16,})["']/gi,
            text,
            (m) => {
              emitFinding(file, line, SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN, m[1]!);
            },
          );
        }
        execAll(
          /\b(?:SHOPIFY_ACCESS_TOKEN|SHOPIFY_ADMIN_TOKEN|SHOPIFY_API_SECRET|SHOPIFY_SECRET_KEY)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{16,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN, stripOuterQuotes(m[1]!));
          },
        );
      }

      // 9. Notion integration tokens
      if (!filter.isRuleDisabled(SAAS_TOKEN_RULE_IDS.NOTION_TOKEN)) {
        execAll(/\b(ntn_[A-Za-z0-9]{32,}|secret_[A-Za-z0-9]{36,})\b/g, text, (m) => {
          emitFinding(file, line, SAAS_TOKEN_RULE_IDS.NOTION_TOKEN, m[1]!);
        });
        execAll(
          /\b(?:NOTION_TOKEN|NOTION_API_KEY|NOTION_INTEGRATION_TOKEN|NOTION_SECRET)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{16,})["']?/gi,
          text,
          (m) => {
            emitFinding(file, line, SAAS_TOKEN_RULE_IDS.NOTION_TOKEN, stripOuterQuotes(m[1]!));
          },
        );
      }
    }
  }

  return findings;
}
