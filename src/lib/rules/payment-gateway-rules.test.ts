import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { PAYMENT_GATEWAY_RULE_IDS, runPaymentGatewayRules } from "./payment-gateway-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Payment Gateway Live & Sandbox Key Rules (#2990)", () => {
  it("flags live keys as CRITICAL and sandbox/test keys as LOW across all 7 gateways with masked outputs", () => {
    const rzpLiveSec = ["rzp", "live", "secret", "ProdRzpKey99887766"].join("_");
    const rzpTestSec = ["rzp", "test", "secret", "TestRzpKey99887766"].join("_");
    const paytmLive = ["PaytmLiveMerchantKey", "998877665544"].join("");
    const paytmSandbox = ["PaytmStageMerchantKey", "998877665544"].join("");
    const paypalLive = ["access_token", "production", "ppLiveSecret998877665544"].join("$");
    const paypalSandbox = ["access_token", "sandbox", "ppSandboxSecret99887766"].join("$");
    const plaidLive = ["access", "production", "11111111-2222-3333-4444-555555555555"].join("-");
    const plaidSandbox = ["access", "sandbox", "11111111-2222-3333-4444-666666666666"].join("-");
    const sqLive = ["sq0csp", "AbCdEfGhIjKlMnOpQrStUvWxYz1234"].join("-");
    const sqSandbox = ["sandbox", "sq0csb", "AbCdEfGhIjKlMnOpQrStUvWxYz1234"].join("-");
    const sqAccessLive = ["EAAA", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefghij"].join("");
    const adyenLive = ["AQE", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefghij"].join("");
    const adyenSandbox = ["adyen", "sandbox", "hmac", "TestKey998877665544"].join("_");
    const cfLive = ["cfsk", "ma", "prod", "AbCdEfGhIjKlMnOpQr9988"].join("_");
    const cfSandbox = ["cfsk", "ma", "test", "AbCdEfGhIjKlMnOpQr9988"].join("_");

    const cases = [
      {
        label: "Razorpay live secret",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET,
        severity: "CRITICAL",
        filename: "src/payments/razorpay.ts",
        code: `const client = new Razorpay({ key_id: "rzp_live_AbCdEf12345678", key_secret: "${rzpLiveSec}" });`,
        secret: rzpLiveSec,
      },
      {
        label: "Razorpay test secret",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET,
        severity: "LOW",
        filename: "src/payments/razorpay.test.ts",
        code: `const client = new Razorpay({ key_id: "rzp_test_AbCdEf12345678", key_secret: "${rzpTestSec}" });`,
        secret: rzpTestSec,
      },
      {
        label: "Paytm live key",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.PAYTM_SECRET,
        severity: "CRITICAL",
        filename: "src/payments/paytm.ts",
        code: `PAYTM_MERCHANT_KEY="${paytmLive}" // https://securegw.paytm.in`,
        secret: paytmLive,
      },
      {
        label: "Paytm staging key",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.PAYTM_SECRET,
        severity: "LOW",
        filename: "src/payments/paytm-stage.ts",
        code: `PAYTM_STAGING_KEY="${paytmSandbox}" // https://securegw-stage.paytm.in`,
        secret: paytmSandbox,
      },
      {
        label: "PayPal live token",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET,
        severity: "CRITICAL",
        filename: "src/payments/paypal.ts",
        code: `const token = "${paypalLive}";`,
        secret: paypalLive,
      },
      {
        label: "PayPal sandbox token",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET,
        severity: "LOW",
        filename: "src/payments/paypal.ts",
        code: `const token = "${paypalSandbox}";`,
        secret: paypalSandbox,
      },
      {
        label: "Plaid production token",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.PLAID_SECRET,
        severity: "CRITICAL",
        filename: "src/banking/plaid.ts",
        code: `const itemToken = "${plaidLive}";`,
        secret: plaidLive,
      },
      {
        label: "Plaid sandbox token",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.PLAID_SECRET,
        severity: "LOW",
        filename: "src/banking/plaid.ts",
        code: `const itemToken = "${plaidSandbox}";`,
        secret: plaidSandbox,
      },
      {
        label: "Square live OAuth secret",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET,
        severity: "CRITICAL",
        filename: "src/payments/square.ts",
        code: `const oauthSecret = "${sqLive}";`,
        secret: sqLive,
      },
      {
        label: "Square live access token",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET,
        severity: "CRITICAL",
        filename: "src/payments/square.ts",
        code: `const accessToken = "${sqAccessLive}";`,
        secret: sqAccessLive,
      },
      {
        label: "Square sandbox OAuth secret",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET,
        severity: "LOW",
        filename: "src/payments/square.ts",
        code: `const oauthSecret = "${sqSandbox}";`,
        secret: sqSandbox,
      },
      {
        label: "Adyen live API key",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.ADYEN_SECRET,
        severity: "CRITICAL",
        filename: "src/payments/adyen.ts",
        code: `headers: { "X-API-Key": "${adyenLive}" } // checkout-live.adyen.com`,
        secret: adyenLive,
      },
      {
        label: "Adyen test API key",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.ADYEN_SECRET,
        severity: "LOW",
        filename: "src/payments/adyen-test.ts",
        code: `ADYEN_TEST_API_KEY="${adyenSandbox}" // Environment.TEST`,
        secret: adyenSandbox,
      },
      {
        label: "Cashfree prod secret",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET,
        severity: "CRITICAL",
        filename: "src/payments/cashfree.ts",
        code: `CASHFREE_SECRET_KEY="${cfLive}"`,
        secret: cfLive,
      },
      {
        label: "Cashfree test secret",
        ruleId: PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET,
        severity: "LOW",
        filename: "src/payments/cashfree.ts",
        code: `CASHFREE_TEST_SECRET="${cfSandbox}"`,
        secret: cfSandbox,
      },
    ];

    for (const c of cases) {
      const findings = runPaymentGatewayRules([
        { filename: c.filename, patch: toAddedPatch(c.code) },
      ]);
      expect(findings, c.label).toHaveLength(1);
      const f = findings[0]!;
      expect(f.severity, c.label).toBe(c.severity);
      expect(f.matchedSignatures, c.label).toContain(c.ruleId);
      expect((f.remediation ?? "").length, c.label).toBeGreaterThan(20);
      expect(JSON.stringify(f), c.label).not.toContain(c.secret);

      const masked = maskFindingText(c.code);
      expect(masked, c.label).not.toContain(c.secret);
      expect(masked, c.label).toContain(REDACTION_PLACEHOLDER);
    }

    const scrubbed = scrubCredentials(`tokens: ${sqLive} ${cfLive} ${adyenLive}`);
    expect(scrubbed).not.toContain(sqLive);
    expect(scrubbed).not.toContain(cfLive);
    expect(scrubbed).not.toContain(adyenLive);
  });

  it("ignores public/publishable identifiers and placeholders for all 7 gateways", () => {
    const safeFixture = readFixture("payment-gateways.safe.env");
    expect(
      runPaymentGatewayRules([
        { filename: ".env.example", patch: toAddedPatch(safeFixture) },
        {
          filename: "src/components/Checkout.tsx",
          patch: toAddedPatch(
            [
              `const razorpayKeyId = "rzp_live_AbCdEf12345678";`,
              `const paypalClientId = "AV_PublicClientId_Example_123456";`,
              `const squareAppId = "sq0idp-PublicAppId1234567890";`,
              `const squareSandboxAppId = "sandbox-sq0idb-PublicSandboxAppId123";`,
              `const adyenClientKey = "pub_v2_8116000000000000000000000000";`,
              `const plaidLink = "link-production-11111111-2222-3333-4444-555555555555";`,
            ].join("\n"),
          ),
        },
      ]),
    ).toEqual([]);
  });

  it("flags all 7 gateways in vulnerable disk fixture with CRITICAL live and LOW sandbox severities", () => {
    const vuln = readFixture("payment-gateways.vulnerable.env");
    const findings = runPaymentGatewayRules([
      { filename: ".env.production", patch: toAddedPatch(vuln) },
    ]);

    expect(findings).toHaveLength(14);
    const ruleIds = new Set(findings.flatMap((f) => f.matchedSignatures ?? []));
    for (const id of Object.values(PAYMENT_GATEWAY_RULE_IDS)) {
      expect(ruleIds.has(id), `Expected ${id} in vulnerable fixture`).toBe(true);
    }

    const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
    const lowCount = findings.filter((f) => f.severity === "LOW").length;
    expect(criticalCount).toBe(7);
    expect(lowCount).toBe(7);
  });

  it("supports disable configuration and produces zero false positives across safe corpus", () => {
    const vuln = readFixture("payment-gateways.vulnerable.env");
    expect(
      runPaymentGatewayRules([{ filename: ".env", patch: toAddedPatch(vuln) }], { enabled: false }),
    ).toEqual([]);

    const disabledOne = runPaymentGatewayRules([{ filename: ".env", patch: toAddedPatch(vuln) }], {
      disabledRules: [PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET],
    });
    expect(
      disabledOne.some((f) =>
        f.matchedSignatures?.includes(PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET),
      ),
    ).toBe(false);

    expect(runPaymentGatewayRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
