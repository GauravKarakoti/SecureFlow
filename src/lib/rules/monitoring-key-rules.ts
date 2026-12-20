/**
 * Deterministic Monitoring, Search & Analytics Admin Key Rules (#2994)
 *
 * Detects secret/admin-scoped keys across 8 observability, search, and analytics
 * providers while ignoring clearly public browser/client-only keys:
 *
 *  1. New Relic user keys (`NRAK-...`; ignores `NRJS-...` browser license keys)
 *  2. Sentry auth tokens (`sntrys_...`, `sntryu_...`, `SENTRY_AUTH_TOKEN=...`; ignores public `SENTRY_DSN` URLs)
 *  3. Honeycomb API keys (`hcaik_...`, `hcmik_...`, `HONEYCOMB_API_KEY` / `x-honeycomb-team`)
 *  4. Mapbox secret tokens (`sk.eyJ1...`; ignores public `pk.eyJ1...` browser tokens)
 *  5. Algolia admin keys (`ALGOLIA_ADMIN_KEY` / server admin setup; ignores `ALGOLIA_SEARCH_KEY` / search-only keys)
 *  6. Mixpanel service account secrets (`MIXPANEL_SERVICE_ACCOUNT_SECRET` / `MIXPANEL_API_SECRET`; ignores `MIXPANEL_TOKEN`)
 *  7. LaunchDarkly SDK server keys (`sdk-<uuid>`; ignores `mob-<uuid>` client keys)
 *  8. PostHog personal API keys (`phx_...`; ignores `phc_...` public project ingest keys)
 *
 * Findings explain the privilege scope of the leaked key and mask values in
 * every output field (`codeSnippet`, `description`, `remediation`, fingerprints).
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const MONITORING_KEY_RULE_IDS = {
  NEW_RELIC_USER_KEY: "SEC_MONITORING_NEW_RELIC_USER_KEY",
  SENTRY_AUTH_TOKEN: "SEC_MONITORING_SENTRY_AUTH_TOKEN",
  HONEYCOMB_API_KEY: "SEC_MONITORING_HONEYCOMB_API_KEY",
  MAPBOX_SECRET_TOKEN: "SEC_MONITORING_MAPBOX_SECRET_TOKEN",
  ALGOLIA_ADMIN_KEY: "SEC_MONITORING_ALGOLIA_ADMIN_KEY",
  MIXPANEL_SERVICE_SECRET: "SEC_MONITORING_MIXPANEL_SERVICE_SECRET",
  LAUNCHDARKLY_SDK_KEY: "SEC_MONITORING_LAUNCHDARKLY_SDK_KEY",
  POSTHOG_PERSONAL_KEY: "SEC_MONITORING_POSTHOG_PERSONAL_KEY",
} as const;

export type MonitoringKeyRuleId =
  (typeof MONITORING_KEY_RULE_IDS)[keyof typeof MONITORING_KEY_RULE_IDS];

export interface MonitoringKeyRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface ProviderKeySpec {
  ruleId: MonitoringKeyRuleId;
  providerName: string;
  keyLabel: string;
  severity: Severity;
  scopeExplanation: string;
  remediation: string;
  /** Regex capturing the secret value in group 1 (or whole match if no group). */
  patterns: readonly RegExp[];
  /** Lines matching these guard regexes indicate a public/client-only key and should be skipped. */
  publicContextExcludeRe?: RegExp;
}

const PROVIDER_KEY_SPECS: readonly ProviderKeySpec[] = [
  {
    ruleId: MONITORING_KEY_RULE_IDS.NEW_RELIC_USER_KEY,
    providerName: "New Relic",
    keyLabel: "New Relic User API Key",
    severity: "CRITICAL",
    scopeExplanation:
      "New Relic User Keys (`NRAK-*`) inherit full NerdGraph/REST permissions of the issuing user across APM metrics, logs, alerts, and entity configuration (unlike public browser license/ingest keys such as `NRJS-*`).",
    remediation:
      "Revoke this `NRAK-` user key in New Relic API Keys settings, replace it with an environment variable loaded at runtime (`process.env.NEW_RELIC_USER_KEY`), and keep only browser-scoped keys (`NRJS-*`) in client code.",
    patterns: [/\b(NRAK-[A-Z0-9]{20,})\b/g],
    publicContextExcludeRe: /\bNRJS-[a-f0-9]{12,}\b/i,
  },
  {
    ruleId: MONITORING_KEY_RULE_IDS.SENTRY_AUTH_TOKEN,
    providerName: "Sentry",
    keyLabel: "Sentry Auth Token",
    severity: "CRITICAL",
    scopeExplanation:
      "Sentry auth tokens (`sntrys_`, `sntryu_`, or `SENTRY_AUTH_TOKEN`) grant API access to organization releases, source maps, issue event data (potentially containing PII), and project settings — unlike public DSN URLs.",
    remediation:
      "Revoke the auth token in Sentry Organization Auth Tokens / User API Tokens, move it into CI/server secrets (`SENTRY_AUTH_TOKEN`), and leave only the public Sentry DSN in client configs.",
    patterns: [
      /\b(sntry[su]_[A-Za-z0-9=_-]{20,})/g,
      /\bSENTRY_AUTH_TOKEN\s*[:=]\s*["']?([a-f0-9]{48,})["']?/gi,
    ],
    publicContextExcludeRe: /(?:SENTRY_DSN|ingest\.sentry\.io)/i,
  },
  {
    ruleId: MONITORING_KEY_RULE_IDS.HONEYCOMB_API_KEY,
    providerName: "Honeycomb",
    keyLabel: "Honeycomb API Key",
    severity: "CRITICAL",
    scopeExplanation:
      "Honeycomb API/Management keys (`hcaik_`, `hcmik_`, or server `HONEYCOMB_API_KEY` / `x-honeycomb-team`) grant write access to telemetry datasets, SLO/trigger management, or environment/API-key administration.",
    remediation:
      "Rotate the key in Honeycomb Team Settings → API Keys and inject it from server-side secrets rather than committing literals in source or configuration files.",
    patterns: [
      /\b(hc[am]ik_[A-Za-z0-9]{16,})\b/g,
      /\b(?:HONEYCOMB_(?:API|ADMIN)_KEY|x-honeycomb-team)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{20,})["']?/gi,
    ],
    publicContextExcludeRe: /\bHONEYCOMB_(?:DATASET|SERVICE_NAME|ENDPOINT)\s*[:=]/i,
  },
  {
    ruleId: MONITORING_KEY_RULE_IDS.MAPBOX_SECRET_TOKEN,
    providerName: "Mapbox",
    keyLabel: "Mapbox Secret Access Token",
    severity: "CRITICAL",
    scopeExplanation:
      "Mapbox secret tokens (`sk.*`) authorize privileged account management, private tilesets/datasets, token creation, and billing APIs (unlike public `pk.*` tokens intended for browser maps).",
    remediation:
      "Revoke this `sk.` secret token in Mapbox Account → Access Tokens, keep server-side `sk.` tokens in vault/environment secrets, and use URL-restricted `pk.` public tokens for frontend clients.",
    patterns: [/\b(sk\.eyJ1[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/g],
    publicContextExcludeRe: /\bpk\.eyJ1[A-Za-z0-9_-]+\./,
  },
  {
    ruleId: MONITORING_KEY_RULE_IDS.ALGOLIA_ADMIN_KEY,
    providerName: "Algolia",
    keyLabel: "Algolia Admin API Key",
    severity: "CRITICAL",
    scopeExplanation:
      "Algolia Admin API Keys provide unrestricted authority to modify, overwrite, clear, or delete search indices and manage sub-keys — unlike search-only public API keys.",
    remediation:
      "Regenerate the Algolia Admin API key immediately in Algolia Dashboard → API Keys, store it only in backend secret managers, and expose only restricted Search-Only keys to clients.",
    patterns: [
      /\b(?:ALGOLIA_ADMIN(?:_API)?_KEY|algoliaAdmin(?:Api)?Key)["']?\s*[:=]\s*["']?([A-Za-z0-9]{20,})["']?/gi,
    ],
    publicContextExcludeRe: /(?:SEARCH_ONLY|SEARCH_KEY|algoliaSearchOnly|NEXT_PUBLIC_ALGOLIA)/i,
  },
  {
    ruleId: MONITORING_KEY_RULE_IDS.MIXPANEL_SERVICE_SECRET,
    providerName: "Mixpanel",
    keyLabel: "Mixpanel Service Account Secret",
    severity: "CRITICAL",
    scopeExplanation:
      "Mixpanel Service Account / API Secrets grant privileged access to export raw analytics events, execute JQL queries, read user profiles, and manage project data — unlike public project ingestion tokens.",
    remediation:
      "Rotate the service account secret in Mixpanel Project/Organization Settings, store it only in backend secrets, and keep only the public project token (`MIXPANEL_TOKEN`) in browser tracking code.",
    patterns: [
      /\b(?:MIXPANEL_SERVICE_ACCOUNT_SECRET|MIXPANEL_API_SECRET|mixpanelServiceAccountSecret|mixpanelApiSecret)["']?\s*[:=]\s*["']?([A-Za-z0-9._-]{16,})["']?/gi,
    ],
    publicContextExcludeRe: /(?:MIXPANEL_PROJECT_TOKEN|NEXT_PUBLIC_MIXPANEL|mixpanel\.init\s*\()/i,
  },
  {
    ruleId: MONITORING_KEY_RULE_IDS.LAUNCHDARKLY_SDK_KEY,
    providerName: "LaunchDarkly",
    keyLabel: "LaunchDarkly Server SDK Key",
    severity: "CRITICAL",
    scopeExplanation:
      "LaunchDarkly Server SDK keys (`sdk-*`) authorize streaming all feature flag targeting rules, private user segments, and environment configurations — unlike public mobile/client-side keys (`mob-*` or client-side IDs).",
    remediation:
      "Reset the `sdk-` key in LaunchDarkly Account Settings → Projects & Environments, load it via server-side environment secrets, and use client-side IDs or `mob-` keys for untrusted clients.",
    patterns: [/\b(sdk-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/gi],
    publicContextExcludeRe:
      /\b(?:mob-[0-9a-f]{8}-[0-9a-f]{4}|clientSideId|LAUNCHDARKLY_CLIENT_ID)/i,
  },
  {
    ruleId: MONITORING_KEY_RULE_IDS.POSTHOG_PERSONAL_KEY,
    providerName: "PostHog",
    keyLabel: "PostHog Personal API Key",
    severity: "CRITICAL",
    scopeExplanation:
      "PostHog Personal API Keys (`phx_*`) grant broad REST API access to query captured events, modify feature flags, and access cohort/user properties — unlike public project event ingestion keys (`phc_*`).",
    remediation:
      "Delete and regenerate the `phx_` key in PostHog Personal API Keys settings, store it securely in backend secrets, and keep only the `phc_` project key for frontend capture.",
    patterns: [/\b(phx_[A-Za-z0-9_-]{24,})\b/g],
    publicContextExcludeRe: /\bphc_[A-Za-z0-9_-]{16,}\b/,
  },
];

const MONITORING_SYNTHETIC_PLACEHOLDER_RE =
  /^(?:your[_-].*|placeholder.*|dummy.*|example.*|sample.*|redacted|masked|test[_-]?key|fake[_-]?key|0{8,}|x{8,}|\$\{[^}]+\}|<[^>]+>)$/i;

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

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

function isSkippableValue(val: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = val.trim();
  if (!trimmed || trimmed.length < 12) return true;
  if (MONITORING_SYNTHETIC_PLACEHOLDER_RE.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

/**
 * Evaluates changed files for admin/server-scoped monitoring, search, and
 * analytics credentials while ignoring public client keys (#2994).
 */
export function runMonitoringAdminKeyRules(
  fileChanges: readonly FileChange[],
  options: MonitoringKeyRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "monitoringKeys",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    const lines = extractLines(file);
    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;

      for (const spec of PROVIDER_KEY_SPECS) {
        if (filter.isRuleDisabled(spec.ruleId)) continue;
        if (spec.publicContextExcludeRe && spec.publicContextExcludeRe.test(line.content)) {
          continue;
        }

        for (const pattern of spec.patterns) {
          pattern.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = pattern.exec(line.content)) !== null) {
            const rawSecret = m[1] ?? m[0]!;
            if (isSkippableValue(rawSecret, customPlaceholders)) continue;

            const dedupKey = `${file.filename}:${line.number}:${spec.ruleId}:${rawSecret}`;
            if (seenKeys.has(dedupKey)) continue;
            seenKeys.add(dedupKey);

            const maskedVal = maskSecretValue(rawSecret);
            const maskedLine = maskFindingText(
              line.content.trim().split(rawSecret).join(maskedVal),
            );

            const description = `[${spec.ruleId}] (${spec.providerName} / CWE-798) Exposed ${spec.keyLabel} (\`${maskedVal}\`) in \`${file.filename}\` (line ${line.number}).\n\n**Key Scope & Risk:** ${spec.scopeExplanation}\n\n**Remediation:** ${spec.remediation}`;

            const standardFp = computeFingerprint(
              repositoryId,
              file.filename,
              "Secret",
              `${spec.ruleId}:${maskedVal}`,
            );
            const dynFp = computeDynamicFingerprint(
              repositoryId,
              file.filename,
              "Secret",
              `${spec.ruleId}:${maskedVal}`,
            );

            findings.push({
              type: "Secret",
              severity: spec.severity,
              confidence: "HIGH",
              confidenceReason: `Deterministic ${spec.providerName} admin/server key rule: ${spec.ruleId}`,
              fileLocation: file.filename,
              lineStart: line.number,
              lineEnd: line.number,
              codeSnippet: maskedLine,
              description,
              remediation: `${spec.scopeExplanation}\n\n${spec.remediation}`,
              guidance: spec.remediation,
              cwe: "CWE-798",
              matchedSignatures: [spec.ruleId],
              fingerprint: standardFp,
              dynamicFingerprint: dynFp.fingerprint,
            });
          }
        }
      }
    }
  }

  return findings;
}
