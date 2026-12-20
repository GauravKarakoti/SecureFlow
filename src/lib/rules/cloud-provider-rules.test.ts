import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import {
  CLOUD_PROVIDER_DETECTORS,
  CLOUD_PROVIDER_RULE_IDS,
  runCloudProviderRules,
} from "./cloud-provider-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Extended Cloud Provider Credential Rules (#2988)", () => {
  it("registers all 8 cloud providers with names and detects/masks prefixed and contextual tokens", () => {
    expect(CLOUD_PROVIDER_DETECTORS).toHaveLength(8);

    const aliKey = ["LTAI", "5tProdKeyValue12345678"].join("");
    const tencentKey = ["AKID", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"].join("");
    const huaweiKey = ["HPUA", "PRODHUAWEIKEY99887766"].join("");
    const ociKey = ["-----BEGIN ", "RSA PRIVATE KEY-----MIIEpAIBAAKCAQEA998877"].join("");
    const ibmKey = ["ibmCloudIamKey", "AbCdEfGhIjKlMnOpQrStUvWx9988"].join("");
    const linodeKey = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const vultrKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const scwKey = "f47ac10b-58cc-4372-a567-0e02b2c3d479";

    const cases = [
      {
        provider: "Alibaba Cloud",
        ruleId: CLOUD_PROVIDER_RULE_IDS.ALIBABA_ACCESS_KEY,
        filename: "infra/aliyun.ts",
        code: `const aliAccessKey = "${aliKey}";`,
        secret: aliKey,
      },
      {
        provider: "Tencent Cloud",
        ruleId: CLOUD_PROVIDER_RULE_IDS.TENCENT_SECRET,
        filename: "infra/tencent.ts",
        code: `const secretId = "${tencentKey}";`,
        secret: tencentKey,
      },
      {
        provider: "Huawei Cloud",
        ruleId: CLOUD_PROVIDER_RULE_IDS.HUAWEI_SECRET,
        filename: "infra/huawei.py",
        code: `creds = BasicCredentials(ak="${huaweiKey}", region="cn-north-4")`,
        secret: huaweiKey,
      },
      {
        provider: "Oracle Cloud",
        ruleId: CLOUD_PROVIDER_RULE_IDS.ORACLE_SIGNING_KEY,
        filename: "infra/oci.env",
        code: `OCI_PRIVATE_KEY="${ociKey}"`,
        secret: ociKey,
      },
      {
        provider: "IBM Cloud",
        ruleId: CLOUD_PROVIDER_RULE_IDS.IBM_CLOUD_KEY,
        filename: "src/ibm-auth.ts",
        code: `const auth = new IamAuthenticator({ apikey: "${ibmKey}" });`,
        secret: ibmKey,
      },
      {
        provider: "Linode",
        ruleId: CLOUD_PROVIDER_RULE_IDS.LINODE_TOKEN,
        filename: "scripts/linode.sh",
        code: `curl -H "Authorization: Bearer ${linodeKey}" https://api.linode.com/v4/linode/instances`,
        secret: linodeKey,
      },
      {
        provider: "Vultr",
        ruleId: CLOUD_PROVIDER_RULE_IDS.VULTR_TOKEN,
        filename: "scripts/vultr.sh",
        code: `curl -H "Authorization: Bearer ${vultrKey}" https://api.vultr.com/v2/instances`,
        secret: vultrKey,
      },
      {
        provider: "Scaleway",
        ruleId: CLOUD_PROVIDER_RULE_IDS.SCALEWAY_TOKEN,
        filename: "scripts/scaleway.ts",
        code: `headers: { "X-Auth-Token": "${scwKey}" } // api.scaleway.com`,
        secret: scwKey,
      },
    ];

    for (const c of cases) {
      const findings = runCloudProviderRules([
        { filename: c.filename, patch: toAddedPatch(c.code) },
      ]);
      expect(findings, c.provider).toHaveLength(1);
      const f = findings[0]!;
      expect(f.matchedSignatures, c.provider).toContain(c.ruleId);
      expect(f.description, c.provider).toContain(c.provider);
      expect(JSON.stringify(f), c.provider).not.toContain(c.secret);

      const masked = maskFindingText(c.code);
      expect(masked, c.provider).not.toContain(c.secret);
      expect(masked, c.provider).toContain(REDACTION_PLACEHOLDER);
    }

    const scrubbed = scrubCredentials(`leaked ${aliKey} ${tencentKey}`);
    expect(scrubbed).not.toContain(aliKey);
    expect(scrubbed).not.toContain(tencentKey);
  });

  it("ignores negative fixtures, non-cloud ambiguous hashes/UUIDs, and allows documented example keys", () => {
    const safeFixture = readFixture("cloud-providers.safe.env");
    const nonCloudAmbiguous = [
      // SHA-256 checksum without Linode context
      `sha256 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";`,
      // Random UUID without Scaleway context
      `const requestId = "f47ac10b-58cc-4372-a567-0e02b2c3d479";`,
      // Unrelated apikey without IBM Cloud context
      `const auth = { apikey: "abcdefghijklmnopqrstuvwxyz0123456789" };`,
    ].join("\n");

    expect(
      runCloudProviderRules([
        { filename: ".env.example", patch: toAddedPatch(safeFixture) },
        { filename: "src/app/checksums.ts", patch: toAddedPatch(nonCloudAmbiguous) },
      ]),
    ).toEqual([]);

    const docAliKey = ["LTAI", "5tDocsSample9876543210"].join("");
    expect(
      runCloudProviderRules([{ filename: "README.md", patch: `+const key = "${docAliKey}";` }], {
        allowlist: [docAliKey],
      }),
    ).toEqual([]);
  });

  it("detects all 8 cloud providers in the vulnerable disk fixture and stays clean on safe corpus", () => {
    const vuln = readFixture("cloud-providers.vulnerable.env");
    const findings = runCloudProviderRules([
      { filename: ".env.production", patch: toAddedPatch(vuln) },
    ]);
    expect(findings).toHaveLength(8);

    const ids = new Set(findings.flatMap((f) => f.matchedSignatures ?? []));
    for (const id of Object.values(CLOUD_PROVIDER_RULE_IDS)) {
      expect(ids.has(id), `Expected ${id} in vulnerable fixture`).toBe(true);
    }

    expect(runCloudProviderRules(buildSafeCorpusFileChanges())).toEqual([]);
  });

  it("completes scan benchmark across 300 files quickly without noticeable slowdown", () => {
    const sampleBody = Array.from(
      { length: 25 },
      (_, idx) => `const line_${idx} = "normal configuration value ${idx}";`,
    ).join("\n");
    const files = Array.from({ length: 300 }, (_, i) => ({
      filename: `src/module_${i}.ts`,
      patch: toAddedPatch(sampleBody),
    }));

    const t0 = performance.now();
    const res = runCloudProviderRules(files);
    const elapsedMs = performance.now() - t0;

    expect(res).toEqual([]);
    expect(elapsedMs).toBeLessThan(200);
  });
});
