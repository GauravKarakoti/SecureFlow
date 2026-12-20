import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig, resolvePresignedUrlRuleOptions } from "@/lib/scanner/gate-config";
import { buildSafeCorpusFileChanges } from "./safe-corpus";
import {
  PRESIGNED_URL_RULE_IDS,
  parseExpiryTimestampMs,
  runPresignedUrlSecurityRules,
} from "./presigned-url-rules";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Pre-Signed Storage URL & Azure SAS Token Rules (#2995)", () => {
  const fixedNow = new Date("2026-12-02T00:00:00Z");

  it("detects AWS, GCP, and Azure SAS URLs in fixtures and masks all signatures", () => {
    const content = readFixture("presigned-url-cloud.vulnerable.ts");
    const findings = runPresignedUrlSecurityRules(
      [{ filename: "config/storage-urls.ts", patch: toAddedPatch(content) }],
      { now: fixedNow },
    );

    const ruleIds = new Set(findings.flatMap((f) => f.matchedSignatures ?? []));
    expect(ruleIds.has(PRESIGNED_URL_RULE_IDS.AWS_PRESIGNED_URL)).toBe(true);
    expect(ruleIds.has(PRESIGNED_URL_RULE_IDS.GCP_SIGNED_URL)).toBe(true);
    expect(ruleIds.has(PRESIGNED_URL_RULE_IDS.AZURE_SAS_TOKEN)).toBe(true);
    expect(findings.every((f) => f.severity === "CRITICAL")).toBe(true);

    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain("9f8e7d6c5b4a39281726354433221100fedcba9876543210");
    expect(serialized).not.toContain("4a5b6c7d8e9f00112233445566778899aabbccddeeff00112233");
    expect(serialized).not.toContain("AzUrEsAsSiGnAtUrE987654321AbCdEfGhIjKlMnOpQr");
  });

  it("does not flag ordinary URLs with an unrelated sig parameter or placeholders", () => {
    const safeContent = readFixture("presigned-url-cloud.safe.ts");
    const findings = runPresignedUrlSecurityRules([
      { filename: "config/webhooks.ts", patch: toAddedPatch(safeContent) },
    ]);
    expect(findings).toEqual([]);
  });

  it("calibrates severity by expiry: expired -> LOW, short-lived -> HIGH, long-lived or non-expiring -> CRITICAL", () => {
    expect(parseExpiryTimestampMs("20261201T000000Z")).toBe(Date.UTC(2026, 11, 1, 0, 0, 0));

    const expiredAws =
      "const u1 = 'https://b.s3.amazonaws.com/f?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20200101T000000Z&X-Amz-Expires=3600&X-Amz-Signature=deadbeef1234567890abcdef';";
    const shortLivedAws =
      "const u2 = 'https://b.s3.amazonaws.com/f?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20261202T000000Z&X-Amz-Expires=900&X-Amz-Signature=11223344556677889900aabbcc';";
    const expiredAzure =
      "const u3 = 'https://acct.blob.core.windows.net/c/b?sv=2022-11-02&se=2020-01-01T00:00:00Z&sp=r&sig=AbCdEfGhIjKlMnOpQrStUvWx';";
    const nonExpiringAzure =
      "const u4 = 'SharedAccessSignature=sv=2022-11-02&ss=b&sp=r&sig=NonExpiringSasSigValue12345';";

    const res = runPresignedUrlSecurityRules(
      [
        { filename: "a.ts", patch: `+${expiredAws}` },
        { filename: "b.ts", patch: `+${shortLivedAws}` },
        { filename: "c.ts", patch: `+${expiredAzure}` },
        { filename: "d.ts", patch: `+${nonExpiringAzure}` },
      ],
      { now: fixedNow },
    );

    expect(res).toHaveLength(4);
    expect(res.find((f) => f.fileLocation === "a.ts")?.severity).toBe("LOW");
    expect(res.find((f) => f.fileLocation === "b.ts")?.severity).toBe("HIGH");
    expect(res.find((f) => f.fileLocation === "c.ts")?.severity).toBe("LOW");
    expect(res.find((f) => f.fileLocation === "d.ts")?.severity).toBe("CRITICAL");

    expect(JSON.stringify(res)).not.toContain("NonExpiringSasSigValue12345");
  });

  it("supports GCP V2 GoogleAccessId signed URLs cleanly", () => {
    const gcpV2 =
      "https://storage.googleapis.com/my-bucket/doc.pdf?GoogleAccessId=svc@proj.iam.gserviceaccount.com&Expires=1577836800&Signature=AbCdEfGhIjKlMnOp1234567890";
    const findings = runPresignedUrlSecurityRules(
      [{ filename: "docs/links.md", patch: `+${gcpV2}` }],
      { now: fixedNow },
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]!.matchedSignatures).toContain(PRESIGNED_URL_RULE_IDS.GCP_SIGNED_URL);
    expect(findings[0]!.severity).toBe("LOW"); // expired in 2020
    expect(JSON.stringify(findings)).not.toContain("AbCdEfGhIjKlMnOp1234567890");
  });

  it("respects disable configuration and produces zero false positives across safe corpus", () => {
    const content = readFixture("presigned-url-cloud.vulnerable.ts");
    const files = [{ filename: "config/urls.ts", patch: toAddedPatch(content) }];

    expect(runPresignedUrlSecurityRules(files, { enabled: false })).toEqual([]);

    const withoutAws = runPresignedUrlSecurityRules(files, {
      disabledRules: [PRESIGNED_URL_RULE_IDS.AWS_PRESIGNED_URL],
    });
    expect(withoutAws.some((f) => f.matchedSignatures?.includes("SEC_AWS_PRESIGNED_URL"))).toBe(
      false,
    );
    expect(withoutAws.some((f) => f.matchedSignatures?.includes("SEC_GCP_SIGNED_URL"))).toBe(true);

    const cfg = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          disabledRules: [PRESIGNED_URL_RULE_IDS.AZURE_SAS_TOKEN],
        },
      }),
    );
    expect(resolvePresignedUrlRuleOptions(cfg)).toEqual({
      enabled: true,
      disabledRules: [PRESIGNED_URL_RULE_IDS.AZURE_SAS_TOKEN],
    });

    expect(runPresignedUrlSecurityRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
