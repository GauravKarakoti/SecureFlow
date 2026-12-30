import { describe, expect, it } from "vitest";
import * as fc from "fast-check";
import type { FileChange } from "@/lib/armor/scanner";
import { runDeterministicPrecheck } from "@/lib/armor/precheck";
import { detectSecretsInPatch } from "@/lib/armor/secret-detector";
import { runCloudProviderRules } from "./cloud-provider-rules";
import { runCorsCookieSecurityRules } from "./cors-cookie-rules";
import { runDataPlatformRules } from "./data-platform-rules";
import { runDefaultCredentialRules } from "./default-credential-rules";
import { extractChangedManifestDependencies } from "./dependency-cve-rules";
import { runDependencySecurityRules } from "./dependency-rules";
import { runErrorStackDebugRules } from "./error-stack-debug-rules";
import { runIacSecurityRules } from "./iac-rules";
import { runJwtSecurityRules } from "./jwt-rules";
import { runLicenseSecurityRules } from "./license-rules";
import { runObfuscationSecurityRules } from "./obfuscation-rules";
import { runOpenRedirectRules } from "./open-redirect-rules";
import { runOutboundSecurityRules } from "./outbound-rules";
import { runPathTraversalRules } from "./path-traversal-rules";
import { runPatternSecurityRules } from "./pattern-rules";
import { runPaymentGatewayRules } from "./payment-gateway-rules";
import { runUserDumpRules } from "./user-dump-rules";
import { runFrameworkConfigRules } from "./framework-config-rules";
import { runSocialGamingSecretRules } from "./social-gaming-secrets-rules";
import { runFrameworkSecretRules } from "./framework-secrets-rules";
import { runCredentialFileRules } from "./credential-file-rules";
import { runDnsCdnRules } from "./dns-cdn-rules";
import { runBrokerSearchRules } from "./broker-search-rules";
import { runAuthCmsSecretRules } from "./auth-cms-secrets-rules";
import { runCryptoExchangeRules } from "./crypto-exchange-rules";
import { scanChangedFileForPrototypePollution } from "./prototype-pollution-rules";
import { runRedosSecurityRules } from "./redos-rules";
import { runSaasTokenRules } from "./saas-token-rules";
import { runSensitiveFileRules } from "./sensitive-file-rules";
import { runSsrfSecurityRules } from "./ssrf-rules";
import { runUnicodeSecurityRules } from "./unicode-rules";
import { runWeakCryptoRules } from "./weak-crypto-rules";
import { runWorkflowSecurityRules } from "./workflow-rules";
import { runRegistryTokenRules } from "./registry-token-rules";
import { runAiPlatformKeyRules } from "./ai-platform-key-rules";
import { runMonitoringAdminKeyRules } from "./monitoring-key-rules";
import { runPresignedUrlSecurityRules } from "./presigned-url-rules";
import { runSourceMapSecurityRules } from "./sourcemap-rules";
import { runIdeConfigSecurityRules } from "./ide-config-rules";
import { runLogFileSecurityRules } from "./log-file-rules";
import { runIotEmbeddedRules } from "./iot-embedded-rules";
import { runDataScienceCredentialRules } from "./data-science-credential-rules";
import { runLegacyCredentialRules } from "./legacy-credential-rules";
import { runHistoryFileSecurityRules } from "./history-file-rules";
import { runWebServerConfigRules } from "./webserver-rules";
import { runGrpcSecurityRules } from "./grpc-rules";
import { runDockerAuthConfigRules } from "./docker-auth-rules";
import { runPasswordManagerExportRules } from "./password-manager-rules";
import { runMailArchiveRules } from "./mail-archive-rules";

const ADVERSARIAL_PAYLOADS: string[] = [
  // Repeated zeros inside Uint8Array (triggers unfixed weak-crypto-rules nested quantifier)
  `const iv = new Uint8Array([${"0".repeat(12000)}!);`,
  // Repeated dashes inside compose filename check (handled separately too)
  `${" ".repeat(12000)}RUN curl ${"https://x.test/".repeat(500)} |`,
  // Unclosed jsonify + whitespace (polynomial backtracking guard)
  `return jsonify(${" ".repeat(12000)}error = str(err))`,
  // Repeated template chunks inside open-redirect / SSRF safe literal checks
  `res.redirect(\`/${"${x}/a".repeat(2500)}!\`);`,
  `fetch(\`https://api.example.com/${"${x}/a".repeat(2500)}!\`);`,
  // Repeated TS `as` assertions in JWT rules
  `jwt.sign(payload, "s"${" as string".repeat(2000)}!!);`,
  // Deeply nested brackets and slashes
  `${"[".repeat(5000)}${"]".repeat(5000)}${"/..".repeat(4000)}`,
  // Workflow YAML long lines
  `on: ${" ".repeat(12000)}pull_request_target\nref: ${" ".repeat(12000)}main`,
  // Long package.json / go.mod lines
  `require ${"a".repeat(12000)} v1.2.3-${"beta".repeat(2000)}`,
];

function makePatchFromPayload(payload: string): string {
  const lines = payload.split("\n");
  return `@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l}`).join("\n")}`;
}

const MAX_RULE_FUZZ_BUDGET_MS = 500;

describe("Rule Regex Adversarial Fuzz Suite (#2925)", () => {
  const combinedAdversarial = ADVERSARIAL_PAYLOADS.join("\n");
  const patch = makePatchFromPayload(combinedAdversarial);

  const testCases: Array<{
    name: string;
    run: (files: FileChange[]) => unknown;
    filenames: string[];
  }> = [
    {
      name: "workflow-rules",
      filenames: [".github/workflows/ci.yml"],
      run: (files) => runWorkflowSecurityRules(files),
    },
    {
      name: "dependency-rules",
      filenames: ["package.json", "yarn.lock", "pnpm-lock.yaml"],
      run: (files) => runDependencySecurityRules(files),
    },
    {
      name: "iac-rules",
      filenames: ["Dockerfile", `docker-compose${"-a".repeat(4000)}.yml`, "infra/main.tf"],
      run: (files) => runIacSecurityRules(files),
    },
    {
      name: "license-rules",
      filenames: ["package.json", "Cargo.toml"],
      run: (files) => runLicenseSecurityRules(files),
    },
    {
      name: "pattern-rules",
      filenames: ["src/app.ts", "app.py"],
      run: (files) => runPatternSecurityRules(files),
    },
    {
      name: "unicode-rules",
      filenames: ["src/app.ts"],
      run: (files) => runUnicodeSecurityRules(files),
    },
    {
      name: "obfuscation-rules",
      filenames: ["src/app.ts"],
      run: (files) => runObfuscationSecurityRules(files),
    },
    {
      name: "outbound-rules",
      filenames: ["src/app.ts", "app.py"],
      run: (files) => runOutboundSecurityRules(files),
    },
    {
      name: "sensitive-file-rules",
      filenames: ["src/app.ts", `.env.${"a".repeat(2000)}`],
      run: (files) => runSensitiveFileRules(files),
    },
    {
      name: "weak-crypto-rules",
      filenames: ["src/crypto.ts", "crypto.py"],
      run: (files) => runWeakCryptoRules(files),
    },
    {
      name: "redos-rules",
      filenames: ["src/regex.ts", "regex.py"],
      run: (files) => runRedosSecurityRules(files),
    },
    {
      name: "path-traversal-rules",
      filenames: ["src/files.ts", "files.py"],
      run: (files) => runPathTraversalRules(files),
    },
    {
      name: "jwt-rules",
      filenames: ["src/auth.ts", "auth.py"],
      run: (files) => runJwtSecurityRules(files),
    },
    {
      name: "ssrf-rules",
      filenames: ["src/proxy.ts", "proxy.py"],
      run: (files) => runSsrfSecurityRules(files),
    },
    {
      name: "open-redirect-rules",
      filenames: ["src/redirect.ts", "redirect.py"],
      run: (files) => runOpenRedirectRules(files),
    },
    {
      name: "cors-cookie-rules",
      filenames: ["src/server.ts", "settings.py"],
      run: (files) => runCorsCookieSecurityRules(files),
    },
    {
      name: "default-credential-rules",
      filenames: ["src/config.ts", "config.py"],
      run: (files) => runDefaultCredentialRules(files),
    },
    {
      name: "error-stack-debug-rules",
      filenames: ["src/errors.ts", "errors.py"],
      run: (files) => runErrorStackDebugRules(files),
    },
    {
      name: "registry-token-rules",
      filenames: [".pypirc", ".gem/credentials", "NuGet.config", "scripts/publish.ts"],
      run: (files) => runRegistryTokenRules(files),
    },
    {
      name: "ai-platform-key-rules",
      filenames: ["scripts/infer.py", "src/ai.ts"],
      run: (files) => runAiPlatformKeyRules(files),
    },
    {
      name: "monitoring-key-rules",
      filenames: ["src/telemetry.ts", "config/analytics.ts"],
      run: (files) => runMonitoringAdminKeyRules(files),
    },
    {
      name: "presigned-url-rules",
      filenames: ["src/storage.ts", "config/urls.json"],
      run: (files) => runPresignedUrlSecurityRules(files),
    },
    {
      name: "sourcemap-rules",
      filenames: ["dist/app.js.map"],
      run: (files) => runSourceMapSecurityRules(files),
    },
    {
      name: "ide-config-rules",
      filenames: [
        ".vscode/launch.json",
        ".vscode/settings.json",
        ".idea/runConfigurations/Api.xml",
      ],
      run: (files) => runIdeConfigSecurityRules(files),
    },
    {
      name: "log-file-rules",
      filenames: ["npm-debug.log", "yarn-error.log", "logs/app.log"],
      run: (files) => runLogFileSecurityRules(files),
    },
    {
      name: "iot-embedded-rules",
      filenames: ["sketch.ino", "mqtt_client.cpp", "secrets.yaml"],
      run: (files) => runIotEmbeddedRules(files),
    },
    {
      name: "data-science-credential-rules",
      filenames: [".kaggle/kaggle.json", "train.py", ".Renviron"],
      run: (files) => runDataScienceCredentialRules(files),
    },
    {
      name: "legacy-credential-rules",
      filenames: ["deploy.sh", "mailer.py", "sync.ts"],
      run: (files) => runLegacyCredentialRules(files),
    },
    {
      name: "history-file-rules",
      filenames: [".bash_history", ".zsh_history", ".python_history", ".viminfo"],
      run: (files) => runHistoryFileSecurityRules(files),
    },
    {
      name: "webserver-rules",
      filenames: ["deploy/nginx/nginx.conf", "deploy/apache/httpd.conf"],
      run: (files) => runWebServerConfigRules(files),
    },
    {
      name: "grpc-rules",
      filenames: ["src/client.ts", "client.py", "client.go", "Client.java"],
      run: (files) => runGrpcSecurityRules(files),
    },
    {
      name: "dependency-cve-rules",
      filenames: ["go.mod", "requirements.txt", "package.json"],
      run: (files) => extractChangedManifestDependencies(files),
    },
    {
      name: "prototype-pollution-rules",
      filenames: ["src/merge.ts"],
      run: (files) => files.map((f) => scanChangedFileForPrototypePollution(f)),
    },
    {
      name: "deterministic-precheck",
      filenames: ["src/secrets.ts"],
      run: (files) => runDeterministicPrecheck(files),
    },
    {
      name: "cloud-provider-rules",
      filenames: [".env.production", "infra/cloud.ts", ".oci/config"],
      run: (files) => runCloudProviderRules(files),
    },
    {
      name: "saas-token-rules",
      filenames: [".env.production", "src/integrations/crm.ts"],
      run: (files) => runSaasTokenRules(files),
    },
    {
      name: "payment-gateway-rules",
      filenames: [".env.production", "src/payments/checkout.ts"],
      run: (files) => runPaymentGatewayRules(files),
    },
    {
      name: "user-dump-rules",
      filenames: ["dump.txt", "users.csv"],
      run: (files) => runUserDumpRules(files),
    },
    {
      name: "framework-config-rules",
      filenames: ["web.config", "appsettings.json", "application.properties", "application.yml"],
      run: (files) => runFrameworkConfigRules(files),
    },
    {
      name: "social-gaming-secrets-rules",
      filenames: [".env.production", "src/auth/social.ts", "src/gaming/steam.ts"],
      run: (files) => runSocialGamingSecretRules(files),
    },
    {
      name: "framework-secrets-rules",
      filenames: ["settings.py", "config/secrets.yml", ".env", "wp-config.php"],
      run: (files) => runFrameworkSecretRules(files),
    },
    {
      name: "credential-file-rules",
      filenames: ["AuthKey_1234567890.p8", "client_secret.json", "firebase-adminsdk.json"],
      run: (files) => runCredentialFileRules(files),
    },
    {
      name: "dns-cdn-rules",
      filenames: [".env.production", ".edgerc", "src/infra/dns.ts"],
      run: (files) => runDnsCdnRules(files),
    },
    {
      name: "broker-search-rules",
      filenames: [
        ".env.production",
        "nats-user.creds",
        "src/search/meili.ts",
        "src/search/typesense.ts",
      ],
      run: (files) => runBrokerSearchRules(files),
    },
    {
      name: "auth-cms-secrets-rules",
      filenames: [
        ".env.production",
        "src/auth/clerk.ts",
        "config/keycloak.json",
        "src/cms/sanity.ts",
      ],
      run: (files) => runAuthCmsSecretRules(files),
    },
    {
      name: "crypto-exchange-rules",
      filenames: [".env.production", "src/bots/binance.ts", "scripts/kraken.py"],
      run: (files) => runCryptoExchangeRules(files),
    },
    {
      name: "data-platform-rules",
      filenames: [".env.production", "src/db.ts", "config/kafka.properties"],
      run: (files) => runDataPlatformRules(files),
    },
    {
      name: "docker-auth-rules",
      filenames: [".docker/config.json", ".dockerconfigjson", "k8s/pull-secret.yaml"],
      run: (files) => runDockerAuthConfigRules(files),
    },
    {
      name: "password-manager-rules",
      filenames: ["vault.kdbx", "vault.json", "vault.csv"],
      run: (files) => runPasswordManagerExportRules(files),
    },
    {
      name: "mail-archive-rules",
      filenames: ["mail.pst", "mail.mbox", "mail.eml"],
      run: (files) => runMailArchiveRules(files),
    },
  ];

  it.each(testCases)(
    "completes $name within time budget on long adversarial strings",
    ({ run, filenames }) => {
      const files: FileChange[] = filenames.map((filename) => ({
        filename,
        patch,
        content: combinedAdversarial,
      }));
      const t0 = performance.now();
      run(files);
      const elapsed = performance.now() - t0;
      expect(elapsed).toBeLessThan(MAX_RULE_FUZZ_BUDGET_MS);
    },
  );

  it("handles property-based arbitrary adversarial strings smoothly across secret and pattern scanners", () => {
    fc.assert(
      fc.property(fc.string({ minLength: 100, maxLength: 3000 }), (arbitraryLine) => {
        const t0 = performance.now();
        const linePatch = makePatchFromPayload(arbitraryLine);
        detectSecretsInPatch("src/secrets.ts", linePatch);
        runIacSecurityRules([{ filename: "Dockerfile", patch: linePatch }]);
        runWeakCryptoRules([{ filename: "app.ts", patch: linePatch }]);
        runOpenRedirectRules([{ filename: "app.ts", patch: linePatch }]);
        runSsrfSecurityRules([{ filename: "app.ts", patch: linePatch }]);
        expect(performance.now() - t0).toBeLessThan(MAX_RULE_FUZZ_BUDGET_MS);
      }),
      { numRuns: 25 },
    );
  });
});
