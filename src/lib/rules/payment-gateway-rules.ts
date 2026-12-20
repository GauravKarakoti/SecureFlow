/**
 * Deterministic Payment Gateway Live & Secret Key Rules (#2990)
 *
 * Detects leaked live and secret credentials for major payment gateways:
 *  1. Razorpay (`SEC_PAY_RAZORPAY_SECRET`)
 *  2. Paytm (`SEC_PAY_PAYTM_SECRET`)
 *  3. PayPal (`SEC_PAY_PAYPAL_SECRET`)
 *  4. Plaid (`SEC_PAY_PLAID_SECRET`)
 *  5. Square (`SEC_PAY_SQUARE_SECRET`)
 *  6. Adyen (`SEC_PAY_ADYEN_SECRET`)
 *  7. Cashfree (`SEC_PAY_CASHFREE_SECRET`)
 *
 * Severity policy:
 *  - Live / production secret keys -> `CRITICAL`
 *  - Sandbox / test secret keys    -> `LOW`
 *  - Public / publishable identifiers (`rzp_*` Key IDs alone, `PAYTM_MID`,
 *    `PAYPAL_CLIENT_ID`, `PLAID_CLIENT_ID` / `link-*`, `sq0idp-*` / `sandbox-sq0idb-*`,
 *    `ADYEN_CLIENT_KEY`, `CASHFREE_APP_ID`) -> ignored (never flagged).
 *
 * Credential values are masked in snippets, descriptions, and fingerprints.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const PAYMENT_GATEWAY_RULE_IDS = {
  RAZORPAY_SECRET: "SEC_PAY_RAZORPAY_SECRET",
  PAYTM_SECRET: "SEC_PAY_PAYTM_SECRET",
  PAYPAL_SECRET: "SEC_PAY_PAYPAL_SECRET",
  PLAID_SECRET: "SEC_PAY_PLAID_SECRET",
  SQUARE_SECRET: "SEC_PAY_SQUARE_SECRET",
  ADYEN_SECRET: "SEC_PAY_ADYEN_SECRET",
  CASHFREE_SECRET: "SEC_PAY_CASHFREE_SECRET",
} as const;

export type PaymentGatewayRuleId =
  (typeof PAYMENT_GATEWAY_RULE_IDS)[keyof typeof PAYMENT_GATEWAY_RULE_IDS];

export type PaymentKeyEnvironment = "live" | "sandbox";

export interface PaymentGatewayRuleOptions {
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

interface GatewayMeta {
  ruleId: PaymentGatewayRuleId;
  gateway: string;
  secretLabel: string;
  remediation: string;
}

const GATEWAY_META: Record<PaymentGatewayRuleId, GatewayMeta> = {
  [PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET]: {
    ruleId: PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET,
    gateway: "Razorpay",
    secretLabel: "Razorpay Key Secret / Webhook Secret",
    remediation: [
      "1. Regenerate the compromised Razorpay Key Secret immediately in Razorpay Dashboard -> Settings -> API Keys.",
      "2. Keep only the public Key ID (`rzp_live_...` / `rzp_test_...`) on client surfaces; store `RAZORPAY_KEY_SECRET` solely in server-side secret management.",
      "3. Review recent payouts, refunds, and webhook deliveries for unauthorized activity.",
    ].join("\n"),
  },
  [PAYMENT_GATEWAY_RULE_IDS.PAYTM_SECRET]: {
    ruleId: PAYMENT_GATEWAY_RULE_IDS.PAYTM_SECRET,
    gateway: "Paytm",
    secretLabel: "Paytm Merchant Secret Key",
    remediation: [
      "1. Rotate the compromised Paytm Merchant Key immediately via the Paytm Business Dashboard / Merchant Support.",
      "2. Never expose `PAYTM_MERCHANT_KEY` in repositories or mobile bundles; only `PAYTM_MID` is non-secret.",
      "3. Generate and verify checksums strictly on trusted backend servers using runtime secret injection.",
    ].join("\n"),
  },
  [PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET]: {
    ruleId: PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET,
    gateway: "PayPal",
    secretLabel: "PayPal Client Secret / Access Token",
    remediation: [
      "1. Revoke and rotate the PayPal App Client Secret immediately in PayPal Developer Dashboard -> Apps & Credentials.",
      "2. Only pass `PAYPAL_CLIENT_ID` to browser checkout scripts; keep `PAYPAL_CLIENT_SECRET` strictly server-side.",
      "3. Audit recent order captures, payouts, and REST OAuth tokens.",
    ].join("\n"),
  },
  [PAYMENT_GATEWAY_RULE_IDS.PLAID_SECRET]: {
    ruleId: PAYMENT_GATEWAY_RULE_IDS.PLAID_SECRET,
    gateway: "Plaid",
    secretLabel: "Plaid API Secret / Access Token",
    remediation: [
      "1. Rotate the leaked Plaid `secret` or revoke the `access_token` immediately via Plaid Dashboard -> Team Settings -> Keys (or `/item/access_token/invalidate`).",
      "2. Client apps should receive short-lived `link_token` values, never `PLAID_SECRET` or `access-production-*` tokens.",
      "3. Inject Plaid secrets through a managed vault in server environments.",
    ].join("\n"),
  },
  [PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET]: {
    ruleId: PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET,
    gateway: "Square",
    secretLabel: "Square Access Token / OAuth Secret",
    remediation: [
      "1. Revoke and replace the leaked Square Access Token or OAuth Application Secret immediately in Square Developer Console -> Credentials / OAuth.",
      "2. Only `SQUARE_APPLICATION_ID` (`sq0idp-*` / `sandbox-sq0idb-*`) and `SQUARE_LOCATION_ID` belong in frontend payment forms.",
      "3. Store production Square tokens in encrypted secret stores with least-privilege OAuth scopes.",
    ].join("\n"),
  },
  [PAYMENT_GATEWAY_RULE_IDS.ADYEN_SECRET]: {
    ruleId: PAYMENT_GATEWAY_RULE_IDS.ADYEN_SECRET,
    gateway: "Adyen",
    secretLabel: "Adyen API Key / HMAC Key",
    remediation: [
      "1. Revoke and generate a new API Key or HMAC key immediately in Adyen Customer Area -> Developers -> API credentials.",
      "2. Use Adyen's public `clientKey` for Drop-in / Components on the frontend; never expose `ADYEN_API_KEY` or `ADYEN_HMAC_KEY`.",
      "3. Configure IP allowlists and rotate credentials through a secret manager.",
    ].join("\n"),
  },
  [PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET]: {
    ruleId: PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET,
    gateway: "Cashfree",
    secretLabel: "Cashfree Client Secret",
    remediation: [
      "1. Regenerate the Cashfree Client Secret immediately in Cashfree Merchant Dashboard -> Developers -> API Keys.",
      "2. Keep `CASHFREE_APP_ID` / `payment_session_id` public-facing while storing `CASHFREE_SECRET_KEY` strictly server-side.",
      "3. Restrict server IP allowlists on production Cashfree API keys.",
    ].join("\n"),
  },
};

const GENERIC_PLACEHOLDER_RE =
  /^(?:your[_-].*|placeholder.*|dummy.*|example.*|sample.*|changeme.*|replace[_-]me.*|test[_-](?:token|key|pass|secret).*|fake[_-].*|mock[_-].*|redacted|masked|none|null|undefined|(?:sandbox-)?sq0cs[bp]-(?:placeholder|example|your|dummy|test|0{10,}|x{10,})[a-z0-9_-]*|EAAA(?:placeholder|example|0{12,}|x{12,})[a-z0-9_-]*|cfsk_ma_(?:prod|test)_(?:placeholder|example|your|dummy|test)[a-z0-9_-]*|AQE(?:placeholder|example|0{12,}|x{12,})[a-z0-9+/=_-]*|\$\{[^}]+\}|\$\([^)]+\)|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>|process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv)/i;

const LINE_LIVE_CUE_RE =
  /\b(?:live|prod|production|LiveEnvironment|Environment\.Production|CFEnvironment\.PRODUCTION|Environment\.LIVE|checkout-live\.adyen\.com|api-m\.paypal\.com|api\.cashfree\.com|connect\.squareup\.com|securegw\.paytm\.in|rzp_live_|access-production-|access_token\$production\$|cfsk_ma_prod_|sq0csp-)\b/i;

const LINE_SANDBOX_CUE_RE =
  /\b(?:sandbox|staging|webstaging|Environment\.Sandbox|Environment\.TEST|SandboxEnvironment|PlaidEnvironments\.sandbox|CFEnvironment\.SANDBOX|squareupsandbox\.com|sandbox\.paypal\.com|api-m\.sandbox\.paypal\.com|securegw-stage\.paytm\.in|checkout-test\.adyen\.com|pal-test\.adyen\.com|sandbox\.cashfree\.com|rzp_test_|sandbox-sq0csb-|access-sandbox-|access_token\$sandbox\$|cfsk_ma_test_)\b|(?:_TEST_|_SANDBOX_|_STAGING_|\b(?:test|sandbox|staging)_(?:secret|key|token)\b)/i;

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
  if (!trimmed || trimmed.length < 8) return true;
  if (GENERIC_PLACEHOLDER_RE.test(trimmed)) return true;
  if (/^(?:[xX*.-]{6,}|0{8,}|12345678\d*)$/.test(trimmed)) return true;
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
 * Classifies whether a matched payment gateway credential is a live (`CRITICAL`)
 * or sandbox/test (`LOW`) credential based on token prefix, variable/line context,
 * or file/environment cues.
 */
function classifyEnvironment(
  rawSecret: string,
  lineText: string,
  fileEnvHint: PaymentKeyEnvironment | null,
): PaymentKeyEnvironment {
  // 1. Definitive token format prefixes override everything else
  if (
    /^sandbox-sq0csb-/i.test(rawSecret) ||
    /^cfsk_ma_test_/i.test(rawSecret) ||
    /^access-sandbox-/i.test(rawSecret) ||
    /^access_token\$sandbox\$/i.test(rawSecret)
  ) {
    return "sandbox";
  }
  if (
    /^sq0csp-/i.test(rawSecret) ||
    /^cfsk_ma_prod_/i.test(rawSecret) ||
    /^access-production-/i.test(rawSecret) ||
    /^access_token\$production\$/i.test(rawSecret)
  ) {
    return "live";
  }

  // 2. Secret literal / line-level indicators take precedence over file defaults
  if (/sandbox|staging|_test_|^test_/i.test(rawSecret)) {
    return "sandbox";
  }
  if (LINE_LIVE_CUE_RE.test(lineText) && !LINE_SANDBOX_CUE_RE.test(lineText)) {
    return "live";
  }
  if (LINE_SANDBOX_CUE_RE.test(lineText)) {
    return "sandbox";
  }

  // 3. Fallback to file/filename hint when the line itself is environment-neutral
  if (fileEnvHint === "sandbox") {
    return "sandbox";
  }
  return "live";
}

function inferFileEnvironmentHint(
  normPath: string,
  fileText: string,
): PaymentKeyEnvironment | null {
  if (/(?:^|\/)\.env\.(?:sandbox|test|staging|dev|local)\b/i.test(normPath)) {
    return "sandbox";
  }
  if (/(?:^|\/)\.env\.(?:prod|production|live)\b/i.test(normPath)) {
    return "live";
  }
  const hasSandboxCue = LINE_SANDBOX_CUE_RE.test(fileText);
  const hasLiveCue = LINE_LIVE_CUE_RE.test(fileText);
  if (hasSandboxCue && !hasLiveCue) return "sandbox";
  if (hasLiveCue && !hasSandboxCue) return "live";
  return null;
}

/**
 * Runs deterministic detectors for live (`CRITICAL`) and sandbox/test (`LOW`)
 * secret keys across Razorpay, Paytm, PayPal, Plaid, Square, Adyen, and Cashfree,
 * ignoring public/publishable identifiers and masking credential values (#2990).
 */
export function runPaymentGatewayRules(
  fileChanges: readonly FileChange[],
  options: PaymentGatewayRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "paymentGateways",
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
    ruleId: PaymentGatewayRuleId,
    rawSecret: string,
    envOverride?: PaymentKeyEnvironment,
  ): void => {
    if (filter.isRuleDisabled(ruleId)) return;
    if (isSkippableValue(rawSecret, customPlaceholders)) return;

    const dedupKey = `${file.filename}:${line.number}:${ruleId}:${rawSecret}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);

    const fileHint =
      envOverride ?? inferFileEnvironmentHint(file.filename.replace(/\\/g, "/"), line.content);
    const keyEnv = envOverride ?? classifyEnvironment(rawSecret, line.content, fileHint);
    const severity: Severity = keyEnv === "sandbox" ? "LOW" : "CRITICAL";
    const envLabel = keyEnv === "sandbox" ? "sandbox/test" : "live/production";

    const meta = GATEWAY_META[ruleId];
    const maskedVal = maskSecretValue(rawSecret);
    const trimmedLine = line.content.trim();
    const maskedSnippet = maskFindingText(trimmedLine.split(rawSecret).join(maskedVal));
    const description = `[${meta.ruleId}] (${meta.gateway} ${envLabel} / CWE-798) Exposed ${meta.secretLabel} (\`${maskedVal}\`) in \`${file.filename}\` (line ${line.number}).\n\n${meta.remediation}`;

    const standardFp = computeFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${meta.ruleId}:${keyEnv}:${maskedVal}`,
    );
    const dynFp = computeDynamicFingerprint(
      repositoryId,
      file.filename,
      "Secret",
      `${meta.ruleId}:${keyEnv}:${maskedVal}`,
    );

    findings.push({
      type: "Secret",
      category: "secret",
      severity,
      confidence: "HIGH",
      confidenceReason: `Deterministic ${meta.gateway} ${envLabel} credential rule: ${meta.ruleId}`,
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
    const normPath = file.filename.replace(/\\/g, "/");
    const lines = extractLines(file);
    if (lines.length === 0) continue;

    const fileText = lines.map((l) => l.content).join("\n");
    const fileLower = fileText.toLowerCase();
    const fileEnvHint = inferFileEnvironmentHint(normPath, fileText);

    const hasRazorpayCtx = fileLower.includes("razorpay") || /\brzp_(?:live|test)_/i.test(fileText);
    const hasPaytmCtx = fileLower.includes("paytm");
    const hasPaypalCtx = fileLower.includes("paypal");
    const hasPlaidCtx = fileLower.includes("plaid");
    const hasSquareCtx = fileLower.includes("square");
    const hasAdyenCtx = fileLower.includes("adyen");
    const hasCashfreeCtx = fileLower.includes("cashfree");

    const emitWithFileHint = (
      line: AnalyzedLine,
      ruleId: PaymentGatewayRuleId,
      rawSecret: string,
    ): void => {
      const env = classifyEnvironment(rawSecret, line.content, fileEnvHint);
      emitFinding(file, line, ruleId, rawSecret, env);
    };

    for (const line of lines) {
      if (line.kind !== "added" || !line.content.trim()) continue;
      const text = line.content;
      const trimmed = text.trim();
      if (trimmed.startsWith("#") || trimmed.startsWith("//")) continue;

      // 1. Razorpay (rzp_live_/rzp_test_ are Key IDs and exempt unless paired with secret / key_secret)
      if (!filter.isRuleDisabled(PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET)) {
        execAll(
          /\b(?:RAZORPAY_KEY_SECRET|RAZORPAY_SECRET|RAZORPAY_WEBHOOK_SECRET|RAZORPAY_LIVE_SECRET|RAZORPAY_TEST_SECRET|RAZORPAY_SANDBOX_SECRET)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{10,})["']?/gi,
          text,
          (m) =>
            emitWithFileHint(
              line,
              PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET,
              stripOuterQuotes(m[1]!),
            ),
        );
        execAll(/\b(rzp_(?:live|test)_secret_[A-Za-z0-9_-]{12,})\b/gi, text, (m) => {
          emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET, m[1]!);
        });
        execAll(
          /https?:\/\/(rzp_(?:live|test)_[A-Za-z0-9]+):([^\s@/"']+)@api\.razorpay\.com/gi,
          text,
          (m) => emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET, m[2]!),
        );
        if (hasRazorpayCtx) {
          execAll(/\bkey_secret\b["']?\s*[:=]\s*["']([^"'\r\n]{10,})["']/gi, text, (m) =>
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET, m[1]!),
          );
        }
      }

      // 2. Paytm (PAYTM_MID / MERCHANT_ID / WEBSITE are public and exempt)
      if (!filter.isRuleDisabled(PAYMENT_GATEWAY_RULE_IDS.PAYTM_SECRET)) {
        execAll(
          /\b(?:PAYTM_MERCHANT_KEY|PAYTM_SECRET_KEY|PAYTM_KEY|PAYTM_LIVE_KEY|PAYTM_TEST_KEY|PAYTM_SANDBOX_KEY|PAYTM_STAGING_KEY)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{10,})["']?/gi,
          text,
          (m) =>
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.PAYTM_SECRET, stripOuterQuotes(m[1]!)),
        );
        if (hasPaytmCtx) {
          execAll(
            /\b(?:merchantKey|merchant_key|mkey)\b["']?\s*[:=]\s*["']([^"'\r\n]{10,})["']/gi,
            text,
            (m) => emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.PAYTM_SECRET, m[1]!),
          );
        }
      }

      // 3. PayPal (PAYPAL_CLIENT_ID / ?client-id= are public and exempt)
      if (!filter.isRuleDisabled(PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET)) {
        execAll(/\b(access_token\$(?:production|sandbox)\$[A-Za-z0-9_$-]{16,})\b/g, text, (m) => {
          emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET, m[1]!);
        });
        execAll(
          /\b(?:PAYPAL_CLIENT_SECRET|PAYPAL_SECRET|PAYPAL_APP_SECRET|PAYPAL_LIVE_SECRET|PAYPAL_SANDBOX_SECRET|PAYPAL_TEST_SECRET)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{10,})["']?/gi,
          text,
          (m) =>
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET, stripOuterQuotes(m[1]!)),
        );
        if (/api(?:-m)?(?:\.sandbox)?\.paypal\.com/i.test(text)) {
          execAll(/-u\s+["']?[^:\s"']+:([^"\s']+)["']?/gi, text, (m) => {
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET, m[1]!);
          });
        }
        if (hasPaypalCtx) {
          execAll(
            /\b(?:clientSecret|client_secret)\b["']?\s*[:=]\s*["']([^"'\r\n]{10,})["']/gi,
            text,
            (m) => emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET, m[1]!),
          );
        }
      }

      // 4. Plaid (PLAID_CLIENT_ID and link-* tokens are exempt)
      if (!filter.isRuleDisabled(PAYMENT_GATEWAY_RULE_IDS.PLAID_SECRET)) {
        execAll(
          /\b(access-(?:production|sandbox|development)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/gi,
          text,
          (m) => emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.PLAID_SECRET, m[1]!),
        );
        execAll(
          /\b(?:PLAID_SECRET|PLAID_PRODUCTION_SECRET|PLAID_SANDBOX_SECRET|PLAID_TEST_SECRET|PLAID_DEVELOPMENT_SECRET|PLAID_ACCESS_TOKEN)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{12,})["']?/gi,
          text,
          (m) =>
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.PLAID_SECRET, stripOuterQuotes(m[1]!)),
        );
        if (hasPlaidCtx) {
          execAll(/["']?PLAID-SECRET["']?\s*[:=]\s*["']([^"'\r\n]{12,})["']/gi, text, (m) =>
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.PLAID_SECRET, m[1]!),
          );
        }
      }

      // 5. Square (sq0idp-* / sandbox-sq0idb-* App IDs and SQUARE_LOCATION_ID are exempt)
      if (!filter.isRuleDisabled(PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET)) {
        execAll(/\b((?:sandbox-)?sq0cs[bp]-[A-Za-z0-9_-]{20,})\b/g, text, (m) => {
          emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET, m[1]!);
        });
        execAll(/\b(EAAA[A-Za-z0-9_-]{40,})\b/g, text, (m) => {
          emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET, m[1]!);
        });
        execAll(
          /\b(?:SQUARE_ACCESS_TOKEN|SQUARE_PRODUCTION_TOKEN|SQUARE_SANDBOX_ACCESS_TOKEN|SQUARE_SANDBOX_TOKEN|SQUARE_OAUTH_SECRET|SQUARE_APPLICATION_SECRET|SQUARE_WEBHOOK_SIGNATURE_KEY)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{12,})["']?/gi,
          text,
          (m) =>
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET, stripOuterQuotes(m[1]!)),
        );
        if (hasSquareCtx) {
          execAll(/\baccessToken\b["']?\s*[:=]\s*["']([^"'\r\n]{14,})["']/gi, text, (m) =>
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET, m[1]!),
          );
        }
      }

      // 6. Adyen (ADYEN_CLIENT_KEY / clientKey are public and exempt)
      if (!filter.isRuleDisabled(PAYMENT_GATEWAY_RULE_IDS.ADYEN_SECRET)) {
        execAll(/\b(AQE[A-Za-z0-9+/=_-]{40,})\b/g, text, (m) => {
          emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.ADYEN_SECRET, m[1]!);
        });
        execAll(
          /\b(?:ADYEN_API_KEY|ADYEN_LIVE_API_KEY|ADYEN_TEST_API_KEY|ADYEN_SANDBOX_API_KEY|ADYEN_HMAC_KEY|ADYEN_WEBHOOK_HMAC|ADYEN_WS_PASSWORD)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{12,})["']?/gi,
          text,
          (m) =>
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.ADYEN_SECRET, stripOuterQuotes(m[1]!)),
        );
        if (hasAdyenCtx) {
          execAll(/\b(?:apiKey|hmacKey)\b["']?\s*[:=]\s*["']([^"'\r\n]{16,})["']/gi, text, (m) =>
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.ADYEN_SECRET, m[1]!),
          );
        }
      }

      // 7. Cashfree (CASHFREE_APP_ID / CASHFREE_CLIENT_ID / payment_session_id are exempt)
      if (!filter.isRuleDisabled(PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET)) {
        execAll(/\b(cfsk_ma_(?:prod|test)_[A-Za-z0-9_-]{16,})\b/g, text, (m) => {
          emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET, m[1]!);
        });
        execAll(
          /\b(?:CASHFREE_SECRET_KEY|CASHFREE_CLIENT_SECRET|CASHFREE_WEBHOOK_SECRET|CASHFREE_LIVE_SECRET|CASHFREE_TEST_SECRET|CASHFREE_SANDBOX_SECRET)\b["']?\s*[:=]\s*["']?([^\s"'\r\n#;]{12,})["']?/gi,
          text,
          (m) =>
            emitWithFileHint(
              line,
              PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET,
              stripOuterQuotes(m[1]!),
            ),
        );
        if (hasCashfreeCtx) {
          execAll(/["']?x-client-secret["']?\s*[:=]\s*["']([^"'\r\n]{12,})["']/gi, text, (m) =>
            emitWithFileHint(line, PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET, m[1]!),
          );
        }
      }
    }
  }

  return findings;
}
