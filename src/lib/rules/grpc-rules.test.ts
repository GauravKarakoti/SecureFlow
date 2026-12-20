import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig, resolveGrpcRuleOptions } from "@/lib/scanner/gate-config";
import { buildSafeCorpusFileChanges } from "./safe-corpus";
import {
  GRPC_RULE_IDS,
  isLoopbackTarget,
  isTargetAllowlisted,
  runGrpcSecurityRules,
} from "./grpc-rules";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Deterministic gRPC Security Rules (#3000)", () => {
  it("flags insecure channels, missing TLS servers, and missing auth interceptors across all 4 language vulnerable fixtures with TLS examples", () => {
    const cases = [
      {
        fixture: "grpc-python.vulnerable.py",
        virtualPath: "services/payments_grpc.py",
        tlsHint: "grpc.secure_channel",
      },
      {
        fixture: "grpc-go.vulnerable.go",
        virtualPath: "internal/grpc/orders.go",
        tlsHint: "WithTransportCredentials",
      },
      {
        fixture: "grpc-java.vulnerable.java",
        virtualPath: "src/main/java/BillingGrpcConfig.java",
        tlsHint: "useTransportSecurity",
      },
      {
        fixture: "grpc-node.vulnerable.ts",
        virtualPath: "src/grpc/server.ts",
        tlsHint: "createSsl",
      },
    ];

    for (const testCase of cases) {
      const content = readFixture(testCase.fixture);
      const findings = runGrpcSecurityRules([
        { filename: testCase.virtualPath, patch: toAddedPatch(content) },
      ]);

      const ruleIds = new Set(findings.flatMap((f) => f.matchedSignatures ?? []));
      expect(ruleIds.has(GRPC_RULE_IDS.PLAINTEXT_CHANNEL), testCase.fixture).toBe(true);
      expect(ruleIds.has(GRPC_RULE_IDS.SERVER_NO_TLS), testCase.fixture).toBe(true);
      expect(ruleIds.has(GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR), testCase.fixture).toBe(true);

      for (const finding of findings) {
        expect(finding.remediation, testCase.fixture).toContain(testCase.tlsHint);
        expect(finding.description.length, testCase.fixture).toBeGreaterThan(20);
      }
    }
  });

  it("produces zero findings for all 4 language TLS-enabled safe fixtures", () => {
    const safeFixtures = [
      { fixture: "grpc-python.safe.py", virtualPath: "services/payments_grpc.py" },
      { fixture: "grpc-go.safe.go", virtualPath: "internal/grpc/orders.go" },
      { fixture: "grpc-java.safe.java", virtualPath: "src/main/java/BillingGrpcConfig.java" },
      { fixture: "grpc-node.safe.ts", virtualPath: "src/grpc/server.ts" },
    ];

    for (const testCase of safeFixtures) {
      const content = readFixture(testCase.fixture);
      const findings = runGrpcSecurityRules([
        { filename: testCase.virtualPath, patch: toAddedPatch(content) },
      ]);
      expect(findings, `Expected 0 findings for ${testCase.fixture}`).toEqual([]);
    }
  });

  it("detects additional gRPC variants: aio.insecure_channel, insecure.NewCredentials, grpc.Dial without TLS, NettyChannelBuilder, and Grpc.newChannelBuilder", () => {
    const findings = runGrpcSecurityRules([
      {
        filename: "async_client.py",
        patch: '+ch = grpc.aio.insecure_channel("backend.prod:50051")',
      },
      {
        filename: "client.go",
        patch: [
          '+conn, _ := grpc.NewClient("backend.prod:50051", grpc.WithTransportCredentials(insecure.NewCredentials()))',
          '+conn2, _ := grpc.Dial("other.prod:50051", grpc.WithBlock())',
        ].join("\n"),
      },
      {
        filename: "Client.java",
        patch: [
          '+var c1 = NettyChannelBuilder.forTarget("backend.prod:50051").usePlaintext().build();',
          '+var c2 = Grpc.newChannelBuilder("other.prod:50051", InsecureChannelCredentials.create()).build();',
        ].join("\n"),
      },
      {
        filename: "client.js",
        patch:
          'const c = new ServiceClient("backend.prod:50051", ChannelCredentials.createInsecure());',
      },
    ]);

    expect(findings.length).toBeGreaterThanOrEqual(5);
    expect(findings.every((f) => f.severity === "HIGH")).toBe(true);
  });

  it("reports loopback addresses at LOW severity by default and skips them when configured", () => {
    expect(isLoopbackTarget("localhost:50051")).toBe(true);
    expect(isLoopbackTarget("127.0.0.1:9090")).toBe(true);
    expect(isLoopbackTarget("[::1]:50051")).toBe(true);
    expect(isLoopbackTarget("payments.internal:50051")).toBe(false);

    const files = [
      {
        filename: "local_dev.py",
        patch: '+channel = grpc.insecure_channel("localhost:50051")',
      },
      {
        filename: "local_dev.go",
        patch: '+conn, _ := grpc.Dial("127.0.0.1:50051", grpc.WithInsecure())',
      },
      {
        filename: "LocalDev.java",
        patch:
          '+var ch = ManagedChannelBuilder.forAddress("localhost", 50051).usePlaintext().build();',
      },
      {
        filename: "local_dev.ts",
        patch:
          '+import * as grpc from "@grpc/grpc-js";\n+const c = new Client("[::1]:50051", grpc.credentials.createInsecure());',
      },
    ];

    const downgraded = runGrpcSecurityRules(files);
    expect(downgraded).toHaveLength(4);
    expect(downgraded.every((f) => f.severity === "LOW")).toBe(true);

    expect(runGrpcSecurityRules(files, { loopbackBehavior: "skip" })).toEqual([]);
    expect(runGrpcSecurityRules(files, { skipLoopback: true })).toEqual([]);
  });

  it("skips targets matching configured allowlist patterns", () => {
    expect(isTargetAllowlisted("mock-grpc:50051", ["mock-grpc:*"])).toBe(true);
    expect(isTargetAllowlisted("dev.grpc.test.local:443", ["*.test.local"])).toBe(true);
    expect(isTargetAllowlisted("prod.internal:50051", ["*.test.local"])).toBe(false);

    const files = [
      {
        filename: "client.py",
        patch: [
          '+allowed = grpc.insecure_channel("mock-grpc:50051")',
          '+blocked = grpc.insecure_channel("prod-api.internal:50051")',
        ].join("\n"),
      },
    ];

    const findings = runGrpcSecurityRules(files, {
      allowedTargets: ["mock-grpc:50051", "*.local.test"],
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]!.codeSnippet).toContain("prod-api.internal:50051");
  });

  it("skips test files when allowTestFiles is enabled", () => {
    const testFiles = [
      {
        filename: "src/grpc/client_test.go",
        patch: '+conn, _ := grpc.Dial("test-grpc:50051", grpc.WithInsecure())',
      },
      {
        filename: "tests/test_grpc_client.py",
        patch: '+ch = grpc.insecure_channel("test-grpc:50051")',
      },
    ];

    expect(runGrpcSecurityRules(testFiles, { allowTestFiles: false }).length).toBe(2);
    expect(runGrpcSecurityRules(testFiles, { allowTestFiles: true })).toEqual([]);
  });

  it("respects family and rule-level disable settings", () => {
    const content = readFixture("grpc-python.vulnerable.py");
    const files = [{ filename: "services/grpc.py", patch: toAddedPatch(content) }];

    expect(runGrpcSecurityRules(files, { enabled: false })).toEqual([]);

    const withoutChannelRule = runGrpcSecurityRules(files, {
      disabledRules: [GRPC_RULE_IDS.PLAINTEXT_CHANNEL],
    });
    const ids = new Set(withoutChannelRule.flatMap((f) => f.matchedSignatures ?? []));
    expect(ids.has(GRPC_RULE_IDS.PLAINTEXT_CHANNEL)).toBe(false);
    expect(ids.has(GRPC_RULE_IDS.SERVER_NO_TLS)).toBe(true);
  });

  it("produces zero false positives across the full safe code corpus", () => {
    const corpusFiles = buildSafeCorpusFileChanges();
    expect(runGrpcSecurityRules(corpusFiles, { repositoryId: "safe-corpus" })).toEqual([]);
  });

  it("parses rules.grpc options and resolves allowlists, loopback behavior, and disable flags", () => {
    const cfg = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          grpc: {
            enabled: true,
            allowedTargets: ["mock-grpc:50051", "*.dev.local"],
            loopbackBehavior: "skip",
            allowTestFiles: true,
          },
          disabledRules: [GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR],
        },
      }),
    );

    expect(resolveGrpcRuleOptions(cfg)).toEqual({
      enabled: true,
      disabledRules: [GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR],
      allowedTargets: ["mock-grpc:50051", "*.dev.local"],
      loopbackBehavior: "skip",
      allowTestFiles: true,
    });

    const disabledCfg = parseSecureFlowConfig(JSON.stringify({ grpcRulesEnabled: false }));
    expect(resolveGrpcRuleOptions(disabledCfg).enabled).toBe(false);
  });
});
