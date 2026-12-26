/**
 * Deterministic Auth Provider & Headless CMS Secret Rules (#3071)
 *
 * Detects leaked management / secret-scoped tokens for identity providers and
 * headless CMS platforms while ignoring publishable, public, and delivery-only keys:
 *  1. Clerk secret keys (`SEC_AUTH_CLERK_SECRET_KEY`; ignores `pk_live_*` / `pk_test_*`)
 *  2. AWS Cognito client secrets (`SEC_AUTH_COGNITO_CLIENT_SECRET`; ignores UserPoolId & public ClientId)
 *  3. Keycloak client secrets (`SEC_AUTH_KEYCLOAK_CLIENT_SECRET`; ignores public clients, realm, ClientId)
 *  4. Contentful management tokens (`SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN`; `CFPAT-*`; ignores CDA delivery & preview keys)
 *  5. Sanity write/admin tokens (`SEC_CMS_SANITY_TOKEN`; ignores public projectId/dataset & read-only tokens)
 *  6. Strapi API tokens (`SEC_CMS_STRAPI_API_TOKEN`; ignores public URLs & read-only/delivery tokens)
 *
 * Findings explain the privilege scope of each leaked credential, mask values across
 * snippets, descriptions, and fingerprints, and provide provider-specific remediation.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const AUTH_CMS_SECRET_RULE_IDS = {
  CLERK_SECRET_KEY: "SEC_AUTH_CLERK_SECRET_KEY",
  COGNITO_CLIENT_SECRET: "SEC_AUTH_COGNITO_CLIENT_SECRET",
  KEYCLOAK_CLIENT_SECRET: "SEC_AUTH_KEYCLOAK_CLIENT_SECRET",
  CONTENTFUL_MANAGEMENT_TOKEN: "SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN",
  SANITY_TOKEN: "SEC_CMS_SANITY_TOKEN",
  STRAPI_API_TOKEN: "SEC_CMS_STRAPI_API_TOKEN",
} as const;

export type AuthCmsSecretRuleId =
  (typeof AUTH_CMS_SECRET_RULE_IDS)[keyof typeof AUTH_CMS_SECRET_RULE_IDS];

export interface AuthCmsSecretRuleOptions {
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

interface ProviderMeta {
  ruleId: AuthCmsSecretRuleId;
  provider: string;
  secretLabel: string;
  severity: Severity;
  scopeExplanation: string;
  remediation: string;
}

const PROVIDER_META: Record<AuthCmsSecretRuleId, ProviderMeta> = {
  [AUTH_CMS_SECRET_RULE_IDS.CLERK_SECRET_KEY]: {
    ruleId: AUTH_CMS_SECRET_RULE_IDS.CLERK_SECRET_KEY,
    provider: "Clerk",
    secretLabel: "Clerk Secret Key",
    severity: "CRITICAL",
    scopeExplanation:
      "Clerk Secret Keys (`sk_live_*` / `sk_test_*` / `CLERK_SECRET_KEY`) grant full Backend API control to read/modify users, issue session or impersonation tokens, and alter organization roles — unlike publishable `pk_live_*` / `pk_test_*` browser keys.",
    remediation: [
      "1. Revoke and roll the exposed Clerk Secret Key immediately in Clerk Dashboard -> Developers -> API Keys.",
      "2. Keep only `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` (`pk_*`) in frontend bundles; load `CLERK_SECRET_KEY` strictly via server-side environment secrets.",
      "3. Review Clerk audit logs for unauthorized user mutations, impersonation events, or session minting.",
    ].join("\n"),
  },
  [AUTH_CMS_SECRET_RULE_IDS.COGNITO_CLIENT_SECRET]: {
    ruleId: AUTH_CMS_SECRET_RULE_IDS.COGNITO_CLIENT_SECRET,
    provider: "AWS Cognito",
    secretLabel: "AWS Cognito App Client Secret",
    severity: "HIGH",
    scopeExplanation:
      "AWS Cognito App Client Secrets authorize confidential OAuth2/OIDC token exchanges and `SECRET_HASH` authentication flows for the Cognito User Pool — unlike public `UserPoolId` and SPA `ClientId` identifiers.",
    remediation: [
      "1. Rotate or delete the compromised App Client in AWS Console -> Amazon Cognito -> User Pools -> App integration (create a replacement app client if needed).",
      "2. Inject `COGNITO_CLIENT_SECRET` at runtime from AWS Secrets Manager or SSM Parameter Store rather than committing literals.",
      "3. Use a public App Client without a client secret for browser/mobile PKCE flows.",
    ].join("\n"),
  },
  [AUTH_CMS_SECRET_RULE_IDS.KEYCLOAK_CLIENT_SECRET]: {
    ruleId: AUTH_CMS_SECRET_RULE_IDS.KEYCLOAK_CLIENT_SECRET,
    provider: "Keycloak",
    secretLabel: "Keycloak Confidential Client Secret",
    severity: "HIGH",
    scopeExplanation:
      "Keycloak client secrets authenticate confidential OIDC clients and service accounts within a realm, permitting token minting and delegated admin-cli/UMA operations — unlike public realm URLs, client IDs, or `public-client` configs.",
    remediation: [
      "1. Regenerate the client secret immediately in Keycloak Admin Console -> Clients -> <client> -> Credentials -> Regenerate Secret.",
      "2. Restrict service-account roles assigned to the client and move `KEYCLOAK_CLIENT_SECRET` into runtime secret injection.",
      "3. Enable login/admin event auditing on the Keycloak realm and review recent client token grants.",
    ].join("\n"),
  },
  [AUTH_CMS_SECRET_RULE_IDS.CONTENTFUL_MANAGEMENT_TOKEN]: {
    ruleId: AUTH_CMS_SECRET_RULE_IDS.CONTENTFUL_MANAGEMENT_TOKEN,
    provider: "Contentful",
    secretLabel: "Contentful Management API (CMA) Token",
    severity: "CRITICAL",
    scopeExplanation:
      "Contentful Content Management API tokens (`CFPAT-*` / `CONTENTFUL_MANAGEMENT_TOKEN`) grant write/publish/delete authority over spaces, content models, webhooks, and entries — unlike read-only Content Delivery (`CDA`) or Preview (`CPA`) tokens.",
    remediation: [
      "1. Revoke the leaked Personal Access / CMA token immediately in Contentful -> Account Settings -> CMA tokens.",
      "2. Separate read-only frontend delivery (`CONTENTFUL_DELIVERY_TOKEN`) from CI/backend write operations, and inject CMA tokens solely through secret managers.",
      "3. Audit recent Contentful space changes, webhook modifications, and published entries.",
    ].join("\n"),
  },
  [AUTH_CMS_SECRET_RULE_IDS.SANITY_TOKEN]: {
    ruleId: AUTH_CMS_SECRET_RULE_IDS.SANITY_TOKEN,
    provider: "Sanity",
    secretLabel: "Sanity Write / Management API Token",
    severity: "HIGH",
    scopeExplanation:
      "Sanity API tokens (`sk*` / write / editor / robot tokens) grant privileged mutations over documents, datasets, uploaded assets, and webhooks — unlike public `projectId`/`dataset` metadata or read-only CDN queries.",
    remediation: [
      "1. Delete and recreate the leaked Sanity API token in Sanity Manage -> Project -> API -> Tokens.",
      "2. Scope replacement tokens to the minimum required role (Viewer vs Editor) and store `SANITY_API_TOKEN` exclusively in server-side/CI secrets.",
      "3. Review Sanity project datasets and webhook history for unauthorized edits.",
    ].join("\n"),
  },
  [AUTH_CMS_SECRET_RULE_IDS.STRAPI_API_TOKEN]: {
    ruleId: AUTH_CMS_SECRET_RULE_IDS.STRAPI_API_TOKEN,
    provider: "Strapi",
    secretLabel: "Strapi API / Admin Token",
    severity: "HIGH",
    scopeExplanation:
      "Strapi Full-Access / Custom API tokens authenticate privileged REST and GraphQL CRUD operations over CMS content types, media assets, and admin entities — unlike public endpoints or read-only delivery tokens.",
    remediation: [
      "1. Revoke and regenerate the leaked token immediately in Strapi Admin Panel -> Settings -> API Tokens.",
      "2. Prefer custom scoped tokens restricted strictly to needed endpoints instead of `Full access` tokens.",
      "3. Supply `STRAPI_API_TOKEN` from environment secrets rather than committing tokens in source or config files.",
    ].join("\n"),
  },
};

const GENERIC_PLACEHOLDER_RE =
  /^(?:your[_-][A-Za-z0-9_-]*|placeholder[A-Za-z0-9_-]*|dummy[A-Za-z0-9_-]*|example[A-Za-z0-9_-]*|sample[A-Za-z0-9_-]*|changeme[A-Za-z0-9_-]*|replace[_-]me[A-Za-z0-9_-]*|test[_-](?:api[_-]?)?(?:key|secret|token|pass)[A-Za-z0-9_-]*|fake[A-Za-z0-9_-]*|mock[A-Za-z0-9_-]*|redacted|masked|omitted|hidden|none|null|undefined|\$\{[^}]+\}|\$\([^)]+\)|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>|process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv)/i;

// Context regexes per provider
const CLERK_FILE_CTX_RE = /\b(?:@clerk\/|clerkClient|clerk\.com|CLERK_)\b/i;
const COGNITO_FILE_CTX_RE =
  /\b(?:@aws-sdk\/client-cognito-identity-provider|CognitoIdentityProviderClient|cognito-idp|CognitoUserPool|UserPoolId|AMAZON_COGNITO|cognito)\b/i;
const KEYCLOAK_FILE_CTX_RE =
  /\b(?:keycloak|keycloak-js|KeycloakAdminClient|auth-server-url|\/auth\/realms\/|\/realms\/)\b/i;
const CONTENTFUL_CMA_CTX_RE = /\b(?:contentful-management|CONTENTFUL_MANAGEMENT)\b/i;
const CONTENTFUL_PUBLIC_CTX_RE = /\b(?:DELIVERY|CDA|PREVIEW|SPACE_ID|CONTENTFUL_ENVIRONMENT)\b/i;
const SANITY_FILE_CTX_RE = /\b(?:@sanity\/client|@sanity\/|SANITY_|sanityClient|sanity)\b/i;
const STRAPI_FILE_CTX_RE = /\b(?:@strapi\/|STRAPI_|strapi)\b/i;

// Literal & explicit variable patterns
const CLERK_EXPLICIT_SECRET_RE =
  /\b(CLERK_(?:BACKEND_)?(?:SECRET|API)_KEY|clerkSecretKey|clerk_secret_key)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{16,256})["']?/gi;
const CLERK_PREFIXED_SECRET_RE = /\b(sk_(?:live|test)_[A-Za-z0-9_=-]{20,})\b/g;
const CLERK_PUBLISHABLE_LINE_RE = /\b(?:pk_(?:live|test)_[A-Za-z0-9_=-]+|CLERK_PUBLISHABLE_KEY)\b/i;

const COGNITO_EXPLICIT_SECRET_RE =
  /\b((?:AWS_)?COGNITO_(?:APP_)?CLIENT_SECRET|cognito_?client_?secret|cognitoClientSecret)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{16,256})["']?/gi;
const COGNITO_CTX_SECRET_RE =
  /\b(?:ClientSecret|clientSecret|client_secret)\b["']?[ \t]*[:=][ \t]*["']([A-Za-z0-9+/=_-]{20,256})["']/g;

const KEYCLOAK_EXPLICIT_SECRET_RE =
  /\b((?:KEYCLOAK|KC)_CLIENT_SECRET|KEYCLOAK_SECRET|keycloak_?client_?secret|keycloakClientSecret)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{16,256})["']?/gi;
const KEYCLOAK_CTX_SECRET_RE =
  /["']?(?:clientSecret|client_secret|secret)["']?[ \t]*:[ \t]*["']([A-Za-z0-9_-]{16,256})["']/gi;

const CONTENTFUL_CFPAT_RE = /\b(CFPAT-[A-Za-z0-9_-]{32,})\b/g;
const CONTENTFUL_EXPLICIT_CMA_RE =
  /\b(CONTENTFUL_(?:MANAGEMENT|CMA|PERSONAL_ACCESS)_TOKEN|contentfulManagementToken|contentful_management_token)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{20,256})["']?/gi;
const CONTENTFUL_CMA_ACCESSTOKEN_RE =
  /\b(?:accessToken|access_token)\b["']?[ \t]*[:=][ \t]*["']([A-Za-z0-9_-]{32,})["']/g;

const SANITY_LONG_TOKEN_RE = /\b(sk[A-Za-z0-9]{100,240})\b/g;
const SANITY_EXPLICIT_TOKEN_RE =
  /\b(SANITY_(?:API_|WRITE_|AUTH_)?TOKEN|sanityApiToken|sanity_api_token)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{20,256})["']?/gi;
const SANITY_CTX_TOKEN_RE = /\btoken\b["']?[ \t]*[:=][ \t]*["']([A-Za-z0-9_-]{32,240})["']/g;
const SANITY_READONLY_LINE_RE =
  /\b(?:SANITY_READ(?:_ONLY)?_TOKEN|SANITY_VIEWER_TOKEN|SANITY_PROJECT_ID|SANITY_DATASET|NEXT_PUBLIC_SANITY_)\b/i;

const STRAPI_EXPLICIT_TOKEN_RE =
  /\b(STRAPI_(?:API_|ADMIN_)?TOKEN|STRAPI_ADMIN_JWT_SECRET|STRAPI_JWT_SECRET|strapiApiToken|strapi_api_token)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{20,256})["']?/gi;
const STRAPI_CTX_TOKEN_RE =
  /\b(?:Authorization|apiToken|api_token)\b["']?[ \t]*[:=][ \t]*["'](?:Bearer[ \t]+)?([a-f0-9]{64,256}|[A-Za-z0-9_-]{32,256})["']/gi;
const STRAPI_READONLY_LINE_RE =
  /\b(?:STRAPI_READ(?:_ONLY)?_TOKEN|STRAPI_DELIVERY_TOKEN|STRAPI_PUBLIC_TOKEN|NEXT_PUBLIC_STRAPI_|STRAPI_URL)\b/i;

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

function isSkippableValue(raw: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 16) return true;
  if (GENERIC_PLACEHOLDER_RE.test(trimmed)) return true;
  if (isLowEntropyRepeats(trimmed)) return true;
  if (/^(?:[xX*.-]{6,}|0{8,}|12345678\d*)$/.test(trimmed)) return true;
  if (/^pk_(?:live|test)_/i.test(trimmed)) return true;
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

/**
 * Runs deterministic detectors for Clerk, AWS Cognito, Keycloak, Contentful CMA,
 * Sanity, and Strapi secrets while skipping publishable and delivery-only keys (#3071).
 */
export function runAuthCmsSecretRules(
  fileChanges: readonly FileChange[],
  options: AuthCmsSecretRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "authCmsSecrets",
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
    ruleId: AuthCmsSecretRuleId,
    rawSecret: string,
  ): void => {
    if (filter.isRuleDisabled(ruleId)) return;
    const cleaned = stripOuterQuotes(rawSecret);
    if (isSkippableValue(cleaned, customPlaceholders)) return;

    const dedupKey = `${file.filename}:${line.number}:${ruleId}:${cleaned}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const meta = PROVIDER_META[ruleId];
    const maskedVal = maskSecretValue(cleaned);
    const trimmedLine = line.content.trim();
    const maskedSnippet = maskFindingText(trimmedLine.split(cleaned).join(maskedVal));
    const description = `[${meta.ruleId}] (${meta.provider} / CWE-798) Exposed ${meta.secretLabel} (\`${maskedVal}\`) in \`${file.filename}\` (line ${line.number}). ${meta.scopeExplanation}\n\n${meta.remediation}`;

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
      confidenceReason: `Deterministic ${meta.provider} secret detector: ${meta.ruleId}`,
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
    const hasClerkCtx = CLERK_FILE_CTX_RE.test(fileText);
    const hasCognitoCtx = COGNITO_FILE_CTX_RE.test(fileText);
    const hasKeycloakCtx = KEYCLOAK_FILE_CTX_RE.test(fileText);
    const hasContentfulCmaCtx = CONTENTFUL_CMA_CTX_RE.test(fileText);
    const hasSanityCtx = SANITY_FILE_CTX_RE.test(fileText);
    const hasStrapiCtx = STRAPI_FILE_CTX_RE.test(fileText);

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;
      const text = line.content;
      const trimmed = text.trim();
      if (trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith("*")) continue;

      // 1. Clerk Secret Keys (ignores pk_live_ / pk_test_ publishable keys)
      if (
        !filter.isRuleDisabled(AUTH_CMS_SECRET_RULE_IDS.CLERK_SECRET_KEY) &&
        !CLERK_PUBLISHABLE_LINE_RE.test(text)
      ) {
        execAll(CLERK_EXPLICIT_SECRET_RE, text, (m) => {
          emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.CLERK_SECRET_KEY, m[2]!);
        });
        if (hasClerkCtx && !/\bstripe\b/i.test(text)) {
          execAll(CLERK_PREFIXED_SECRET_RE, text, (m) => {
            emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.CLERK_SECRET_KEY, m[1]!);
          });
        }
      }

      // 2. AWS Cognito Client Secrets (ignores public ClientId & UserPoolId)
      if (
        !filter.isRuleDisabled(AUTH_CMS_SECRET_RULE_IDS.COGNITO_CLIENT_SECRET) &&
        !/\b(?:UserPoolId|ClientId|COGNITO_USER_POOL_ID|COGNITO_CLIENT_ID)\b/i.test(trimmed)
      ) {
        execAll(COGNITO_EXPLICIT_SECRET_RE, text, (m) => {
          emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.COGNITO_CLIENT_SECRET, m[2]!);
        });
        if (hasCognitoCtx) {
          execAll(COGNITO_CTX_SECRET_RE, text, (m) => {
            emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.COGNITO_CLIENT_SECRET, m[1]!);
          });
        }
      }

      // 3. Keycloak Client Secrets (ignores public-client / realm / resource client IDs)
      if (!filter.isRuleDisabled(AUTH_CMS_SECRET_RULE_IDS.KEYCLOAK_CLIENT_SECRET)) {
        execAll(KEYCLOAK_EXPLICIT_SECRET_RE, text, (m) => {
          emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.KEYCLOAK_CLIENT_SECRET, m[2]!);
        });
        if (hasKeycloakCtx) {
          execAll(KEYCLOAK_CTX_SECRET_RE, text, (m) => {
            emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.KEYCLOAK_CLIENT_SECRET, m[1]!);
          });
        }
      }

      // 4. Contentful Management Tokens (ignores Content Delivery CDA & Preview CPA tokens)
      if (
        !filter.isRuleDisabled(AUTH_CMS_SECRET_RULE_IDS.CONTENTFUL_MANAGEMENT_TOKEN) &&
        !CONTENTFUL_PUBLIC_CTX_RE.test(text)
      ) {
        execAll(CONTENTFUL_CFPAT_RE, text, (m) => {
          emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.CONTENTFUL_MANAGEMENT_TOKEN, m[1]!);
        });
        execAll(CONTENTFUL_EXPLICIT_CMA_RE, text, (m) => {
          emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.CONTENTFUL_MANAGEMENT_TOKEN, m[2]!);
        });
        if (hasContentfulCmaCtx) {
          execAll(CONTENTFUL_CMA_ACCESSTOKEN_RE, text, (m) => {
            emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.CONTENTFUL_MANAGEMENT_TOKEN, m[1]!);
          });
        }
      }

      // 5. Sanity Write/Management Tokens (ignores public projectId/dataset & read-only tokens)
      if (
        !filter.isRuleDisabled(AUTH_CMS_SECRET_RULE_IDS.SANITY_TOKEN) &&
        !SANITY_READONLY_LINE_RE.test(text)
      ) {
        execAll(SANITY_LONG_TOKEN_RE, text, (m) => {
          emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.SANITY_TOKEN, m[1]!);
        });
        execAll(SANITY_EXPLICIT_TOKEN_RE, text, (m) => {
          emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.SANITY_TOKEN, m[2]!);
        });
        if (hasSanityCtx) {
          execAll(SANITY_CTX_TOKEN_RE, text, (m) => {
            emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.SANITY_TOKEN, m[1]!);
          });
        }
      }

      // 6. Strapi API Tokens (ignores public URLs & read-only/delivery tokens)
      if (
        !filter.isRuleDisabled(AUTH_CMS_SECRET_RULE_IDS.STRAPI_API_TOKEN) &&
        !STRAPI_READONLY_LINE_RE.test(text)
      ) {
        execAll(STRAPI_EXPLICIT_TOKEN_RE, text, (m) => {
          emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.STRAPI_API_TOKEN, m[2]!);
        });
        if (hasStrapiCtx) {
          execAll(STRAPI_CTX_TOKEN_RE, text, (m) => {
            emitFinding(file, line, AUTH_CMS_SECRET_RULE_IDS.STRAPI_API_TOKEN, m[1]!);
          });
        }
      }
    }
  }

  return findings;
}
