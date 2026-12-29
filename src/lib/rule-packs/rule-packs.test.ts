import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { signRulePack, verifyRulePackManifest, type RulePack } from "./manifest";
import { runRulePacksInSandbox } from "./sandbox-worker";
import { formatRulePackHarnessReport, runRulePackTestHarness } from "./test-harness";

function makeBasePack(overrides?: {
  id?: string;
  version?: string;
  permissions?: Partial<RulePack["permissions"]>;
  evaluate?: string;
}): RulePack {
  return {
    schemaVersion: "1.0",
    metadata: {
      id: overrides?.id ?? "custom-sample-pack",
      name: "Custom Sample Pack",
      version: overrides?.version ?? "1.2.3",
      author: "Security Team",
      description: "Sample pack for unit tests",
    },
    permissions: {
      readFiles: true,
      readPatch: true,
      readContent: false,
      emitAnnotations: true,
      network: false,
      filesystem: false,
      env: false,
      timeoutMs: 400,
      maxMemoryMb: 32,
      ...overrides?.permissions,
    },
    rules: [
      {
        id: "CUSTOM_TEST_RULE",
        name: "Custom Test Rule",
        severity: "HIGH",
        cwe: "CWE-200",
        evaluate:
          overrides?.evaluate ??
          `function evaluate(context) {
            const out = [];
            for (const f of context.files) {
              if (f.patch && f.patch.includes("DANGEROUS_CALL")) {
                out.push({
                  ruleId: "CUSTOM_TEST_RULE",
                  fileLocation: f.filename,
                  lineStart: 2,
                  codeSnippet: "DANGEROUS_CALL()",
                  message: "Found disallowed DANGEROUS_CALL"
                });
              }
            }
            return out;
          }`,
      },
    ],
    tests: [
      {
        name: "detects DANGEROUS_CALL",
        files: [{ filename: "src/app.ts", patch: "@@ -1,1 +1,2 @@\n+DANGEROUS_CALL();" }],
        expectedCount: 1,
        expectedRuleIds: ["CUSTOM_TEST_RULE"],
      },
    ],
  };
}

describe("Sandboxed Custom Rule Packs (#3270)", () => {
  it("runs the bundled example pack cleanly through the author test harness", async () => {
    const examplePath = path.resolve(
      process.cwd(),
      "examples/rule-packs/http-hardening-pack/pack.json",
    );
    const examplePack = JSON.parse(fs.readFileSync(examplePath, "utf8")) as unknown;
    const report = await runRulePackTestHarness(examplePack);

    expect(report.passed).toBe(true);
    expect(report.totalTests).toBe(3);
    expect(report.passedTests).toBe(3);
    expect(formatRulePackHarnessReport(report)).toContain("Result: PASS (3/3 passed)");
  });

  it("enforces declared permissions and blocks forbidden capabilities (network/fs/env/eval)", async () => {
    for (const forbidden of [{ network: true }, { filesystem: true }, { env: true }]) {
      const badPack = makeBasePack({ permissions: forbidden });
      const check = verifyRulePackManifest(badPack);
      expect(check.ok).toBe(false);
      if (!check.ok) {
        expect(check.code).toBe("PERMISSION_DENIED");
      }
    }

    // Strips `file.content` when `readContent: false`
    const contentProbePack = makeBasePack({
      id: "content-probe",
      permissions: { readContent: false },
      evaluate: `function evaluate(context) {
        if (context.files[0] && typeof context.files[0].content === "string") {
          return [{ fileLocation: context.files[0].filename, lineStart: 1, message: "CONTENT_LEAKED" }];
        }
        return [];
      }`,
    });
    const probeRes = await runRulePacksInSandbox(
      [contentProbePack],
      [
        {
          filename: "src/secret.ts",
          patch: "@@ -1 +1 @@\n+const x = 1;",
          content: "FULL_FILE_SECRET",
        },
      ],
      { policy: { allowReadContent: true } },
    );
    expect(probeRes.findings).toEqual([]);
    expect(probeRes.reports[0]?.status).toBe("completed");

    // Blocks runtime access to fs, fetch, process.env, and dynamic Function/eval inside VM
    for (const escapeCode of [
      `function evaluate() { return require("node:fs").readFileSync("/etc/passwd", "utf8"); }`,
      `function evaluate() { return process.env.SECRET; }`,
      `function evaluate() { return fetch("https://evil.example.com"); }`,
      `function evaluate() { return ([].constructor.constructor("return 1"))(); }`,
    ]) {
      const breakoutPack = makeBasePack({ id: "escape-pack", evaluate: escapeCode });
      const res = await runRulePacksInSandbox(
        [breakoutPack],
        [{ filename: "a.ts", patch: "+const x = 1;" }],
      );
      expect(res.findings).toEqual([]);
      expect(res.disabledPacks).toHaveLength(1);
      expect(res.disabledPacks[0]?.reason).toBe("runtime_error");
    }
  });

  it("disables and reports packs exceeding time limits or memory limits without failing other packs", async () => {
    const infiniteLoopPack = makeBasePack({
      id: "timeout-pack",
      permissions: { timeoutMs: 80 },
      evaluate: `function evaluate() { while (true) {} }`,
    });

    const memoryBombPack = makeBasePack({
      id: "oom-pack",
      permissions: { maxMemoryMb: 16, timeoutMs: 2500 },
      evaluate: `function evaluate() {
        const leak = [];
        while (true) { leak.push(new Array(200000).fill("memory-pressure-item")); }
      }`,
    });

    const healthyPack = makeBasePack({ id: "healthy-pack" });

    const res = await runRulePacksInSandbox(
      [infiniteLoopPack, memoryBombPack, healthyPack],
      [{ filename: "src/app.ts", patch: "@@ -1,1 +1,2 @@\n+DANGEROUS_CALL();" }],
    );

    // Healthy pack still succeeded and produced finding
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0]?.matchedSignatures).toEqual(["CUSTOM_TEST_RULE"]);

    // Both failing packs were disabled for this scan and reported
    expect(res.disabledPacks).toHaveLength(2);
    expect(res.disabledPacks[0]).toMatchObject({
      packId: "timeout-pack",
      reason: "timeout",
    });
    expect(["memory_limit", "timeout"]).toContain(res.disabledPacks[1]?.reason);
    expect(res.disabledPacks[1]?.packId).toBe("oom-pack");
  }, 15_000);

  it("requires valid cryptographic signatures and pinned versions in locked mode", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    const unsignedPack = makeBasePack({ id: "signed-pack", version: "2.1.0" });

    // 1. Unsigned pack rejected in locked mode
    const noSig = verifyRulePackManifest(unsignedPack, {
      lockedMode: true,
      pinnedVersions: { "signed-pack": "2.1.0" },
      trustedPublicKeys: { "org-key-1": publicKey },
    });
    expect(noSig).toMatchObject({ ok: false, code: "SIGNATURE_REQUIRED" });

    const signedPack = signRulePack(unsignedPack, {
      algorithm: "ed25519",
      keyId: "org-key-1",
      secretOrPrivateKey: privateKey,
    });

    // 2. Signed pack without version pin rejected in locked mode
    const noPin = verifyRulePackManifest(signedPack, {
      lockedMode: true,
      trustedPublicKeys: { "org-key-1": publicKey },
    });
    expect(noPin).toMatchObject({ ok: false, code: "VERSION_PIN_REQUIRED" });

    // 3. Version mismatch rejected in locked mode
    const wrongPin = verifyRulePackManifest(signedPack, {
      lockedMode: true,
      pinnedVersions: { "signed-pack": "2.0.0" },
      trustedPublicKeys: { "org-key-1": publicKey },
    });
    expect(wrongPin).toMatchObject({ ok: false, code: "VERSION_MISMATCH" });

    // 4. Tampered pack fails signature verification
    const tamperedPack: RulePack = {
      ...signedPack,
      rules: [{ ...signedPack.rules[0]!, severity: "LOW" }],
    };
    const tampered = verifyRulePackManifest(tamperedPack, {
      lockedMode: true,
      pinnedVersions: { "signed-pack": "2.1.0" },
      trustedPublicKeys: { "org-key-1": publicKey },
    });
    expect(tampered).toMatchObject({ ok: false, code: "INVALID_SIGNATURE" });

    // 5. Properly signed and pinned pack succeeds and executes in sandbox
    const lockedRes = await runRulePacksInSandbox(
      [signedPack],
      [{ filename: "src/app.ts", patch: "@@ -1,1 +1,2 @@\n+DANGEROUS_CALL();" }],
      {
        policy: {
          lockedMode: true,
          pinnedVersions: { "signed-pack": "2.1.0" },
          trustedPublicKeys: { "org-key-1": publicKey },
        },
      },
    );
    expect(lockedRes.disabledPacks).toEqual([]);
    expect(lockedRes.findings).toHaveLength(1);
    expect(lockedRes.findings[0]?.policyName).toBe("signed-pack@2.1.0");
  });
});
