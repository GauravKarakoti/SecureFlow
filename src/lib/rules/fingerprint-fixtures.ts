import fs from "node:fs";
import path from "node:path";
import { FINGERPRINT_ALGORITHM_VERSION, dynamicFingerprintEngine } from "@/lib/armor/fingerprint";
import { runDeterministicPrecheck } from "@/lib/armor/precheck";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { FRAMEWORK_PRESET_IDS, runPresetSecurityRules } from "@/lib/policies/presets";
import { runCloudProviderRules } from "./cloud-provider-rules";
import { runCorsCookieSecurityRules } from "./cors-cookie-rules";
import { runDataPlatformRules } from "./data-platform-rules";
import { runDefaultCredentialRules } from "./default-credential-rules";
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
import { runWebServerConfigRules } from "./webserver-rules";
import { runGrpcSecurityRules } from "./grpc-rules";
import { runDockerAuthConfigRules } from "./docker-auth-rules";
import { runMobileConfigRules } from "./mobile-config-rules";
import { runPasswordManagerExportRules } from "./password-manager-rules";
import { runMailArchiveRules } from "./mail-archive-rules";
import { runXxeRules } from "./xxe-rules";
import { runSstiRules } from "./ssti-rules";
import { runMassAssignmentRules } from "./mass-assignment-rules";
import { runMissingAuthRouteRules } from "./missing-auth-route-rules";
import { runFileUploadRules } from "./file-upload-rules";
import { runWebSocketSecurityRules } from "./websocket-security-rules";
import { runAndroidManifestRules } from "./android-manifest-rules";
import { runDependencyConfusionRules } from "./dependency-confusion-rules";

export const FINGERPRINT_FIXTURE_REPO_ID = "fingerprint-stability-fixture";
export const FIXTURES_DIR = path.resolve(process.cwd(), "src/lib/rules/fixtures");
export const FINGERPRINT_SNAPSHOT_PATH = path.resolve(
  process.cwd(),
  "src/lib/rules/__snapshots__/fixture-fingerprints.snapshot.json",
);

export interface StoredFindingFingerprint {
  type: string;
  lineStart: number | null;
  matchedSignatures: string[];
  fingerprint: string | null;
  dynamicFingerprint: string | null;
}

export interface StoredFixtureSnapshotEntry {
  ruleId: string;
  source: string;
  virtualPath: string;
  findings: StoredFindingFingerprint[];
}

export interface FixtureFingerprintSnapshot {
  fingerprintVersion: string;
  dynamicSignatureVersion: string;
  migrationNote: string;
  repositoryId: string;
  fixtures: Record<string, StoredFixtureSnapshotEntry>;
}

export interface RuleFixtureSpec {
  id: string;
  ruleId: string;
  source: string;
  virtualPath: string;
  content: string;
  run: (files: FileChange[]) => ScanFinding[];
}

function toAddedPatch(content: string): string {
  const normalized = content.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

function makeFileChange(virtualPath: string, content: string): FileChange {
  return {
    filename: virtualPath,
    patch: toAddedPatch(content),
    content: content.replace(/\r\n/g, "\n"),
  };
}

/**
 * Resolves the rule family, canonical virtual file path, and runner for any
 * `*.vulnerable.*` fixture under `src/lib/rules/fixtures/`.
 */
export function resolveDiskFixtureSpec(filename: string, content: string): RuleFixtureSpec {
  const repoId = FINGERPRINT_FIXTURE_REPO_ID;

  if (filename.startsWith("compose-")) {
    return {
      id: filename,
      ruleId: "iac-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: "docker-compose.yml",
      content,
      run: (files) => runIacSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("dockerfile-") || filename === "iac-latest-tag.vulnerable.Dockerfile") {
    return {
      id: filename,
      ruleId: "iac-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: "Dockerfile",
      content,
      run: (files) => runIacSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("k8s-") || filename.startsWith("iac-k8s-")) {
    return {
      id: filename,
      ruleId: "iac-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `k8s/${filename}`,
      content,
      run: (files) => runIacSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("tf-") || (filename.startsWith("iac-") && filename.endsWith(".tf"))) {
    return {
      id: filename,
      ruleId: "iac-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `infra/${filename}`,
      content,
      run: (files) => runIacSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("iac-")) {
    return {
      id: filename,
      ruleId: "iac-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `policies/${filename}`,
      content,
      run: (files) => runIacSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("package-")) {
    return {
      id: filename,
      ruleId: "dependency-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: "package.json",
      content,
      run: (files) => runDependencySecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("requirements-")) {
    return {
      id: filename,
      ruleId: "dependency-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: "requirements.txt",
      content,
      run: (files) => runDependencySecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("rule") && (filename.endsWith(".yml") || filename.endsWith(".yaml"))) {
    return {
      id: filename,
      ruleId: "workflow-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `.github/workflows/${filename}`,
      content,
      run: (files) => runWorkflowSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("cors-cookie-")) {
    return {
      id: filename,
      ruleId: "cors-cookie-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runCorsCookieSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("error-exposure-")) {
    return {
      id: filename,
      ruleId: "error-stack-debug-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/handlers/${filename}`,
      content,
      run: (files) => runErrorStackDebugRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("jwt-")) {
    return {
      id: filename,
      ruleId: "jwt-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runJwtSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("open-redirect-")) {
    return {
      id: filename,
      ruleId: "open-redirect-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runOpenRedirectRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("path-traversal-")) {
    return {
      id: filename,
      ruleId: "path-traversal-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runPathTraversalRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("pattern-")) {
    const virtualPath =
      filename === "pattern-debug.vulnerable.py" ? "settings.py" : `src/fixtures/${filename}`;
    return {
      id: filename,
      ruleId: "pattern-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath,
      content,
      run: (files) => runPatternSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("redos-")) {
    return {
      id: filename,
      ruleId: "redos-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runRedosSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("ssrf-")) {
    return {
      id: filename,
      ruleId: "ssrf-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runSsrfSecurityRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("weak-crypto-")) {
    return {
      id: filename,
      ruleId: "weak-crypto-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runWeakCryptoRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("registry-tokens")) {
    return {
      id: filename,
      ruleId: "registry-token-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runRegistryTokenRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("ai-platform-")) {
    return {
      id: filename,
      ruleId: "ai-platform-key-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runAiPlatformKeyRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("monitoring-")) {
    return {
      id: filename,
      ruleId: "monitoring-key-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runMonitoringAdminKeyRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("presigned-url-")) {
    return {
      id: filename,
      ruleId: "presigned-url-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) =>
        runPresignedUrlSecurityRules(files, {
          repositoryId: repoId,
          now: new Date("2026-12-02T00:00:00Z"),
        }),
    };
  }
  if (filename.startsWith("webserver-")) {
    return {
      id: filename,
      ruleId: "webserver-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename.includes("nginx")
        ? "deploy/nginx/site.conf"
        : "deploy/apache/vhost.conf",
      content,
      run: (files) => runWebServerConfigRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("grpc-")) {
    return {
      id: filename,
      ruleId: "grpc-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/fixtures/${filename}`,
      content,
      run: (files) => runGrpcSecurityRules(files, { repositoryId: repoId }),
    };
  }

  if (filename.startsWith("data-platforms.")) {
    return {
      id: filename,
      ruleId: "data-platform-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: ".env.production",
      content,
      run: (files) => runDataPlatformRules(files, { repositoryId: repoId }),
    };
  }

  if (filename.startsWith("payment-gateways.")) {
    return {
      id: filename,
      ruleId: "payment-gateway-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: ".env.production",
      content,
      run: (files) => runPaymentGatewayRules(files, { repositoryId: repoId }),
    };
  }

  if (filename.startsWith("user-dump-")) {
    return {
      id: filename,
      ruleId: "user-dump-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runUserDumpRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("fw-config-")) {
    return {
      id: filename,
      ruleId: "framework-config-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runFrameworkConfigRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("social-") || filename.startsWith("gaming-")) {
    return {
      id: filename,
      ruleId: "social-gaming-secrets-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runSocialGamingSecretRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("framework-")) {
    return {
      id: filename,
      ruleId: "framework-secrets-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runFrameworkSecretRules(files, { repositoryId: repoId }),
    };
  }
  if (
    filename.startsWith("apple-") ||
    filename.startsWith("google-client-secret") ||
    filename.startsWith("firebase-adminsdk")
  ) {
    return {
      id: filename,
      ruleId: "credential-file-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runCredentialFileRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("dns-") || filename.startsWith("cdn-")) {
    return {
      id: filename,
      ruleId: "dns-cdn-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runDnsCdnRules(files, { repositoryId: repoId }),
    };
  }
  if (
    filename.startsWith("broker-") ||
    filename.startsWith("search-meilisearch") ||
    filename.startsWith("search-typesense")
  ) {
    return {
      id: filename,
      ruleId: "broker-search-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runBrokerSearchRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("auth-cms-")) {
    return {
      id: filename,
      ruleId: "auth-cms-secrets-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runAuthCmsSecretRules(files, { repositoryId: repoId }),
    };
  }
  if (filename.startsWith("crypto-exchange-")) {
    return {
      id: filename,
      ruleId: "crypto-exchange-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runCryptoExchangeRules(files, { repositoryId: repoId }),
    };
  }

  if (filename.startsWith("saas-tokens.")) {
    return {
      id: filename,
      ruleId: "saas-token-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: ".env.production",
      content,
      run: (files) => runSaasTokenRules(files, { repositoryId: repoId }),
    };
  }

  if (filename.startsWith("cloud-providers.")) {
    return {
      id: filename,
      ruleId: "cloud-provider-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: ".env.production",
      content,
      run: (files) => runCloudProviderRules(files, { repositoryId: repoId }),
    };
  }

  if (filename.startsWith("docker-auth-")) {
    return {
      id: filename,
      ruleId: "docker-auth-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runDockerAuthConfigRules(files, { repositoryId: repoId }),
    };
  }

  if (filename.startsWith("password-manager-")) {
    return {
      id: filename,
      ruleId: "password-manager-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runPasswordManagerExportRules(files, { repositoryId: repoId }),
    };
  }

  if (filename.startsWith("mail-archive-")) {
    return {
      id: filename,
      ruleId: "mail-archive-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: filename,
      content,
      run: (files) => runMailArchiveRules(files, { repositoryId: repoId }),
    };
  }

  if (filename.startsWith("xxe-")) {
    const ext = filename.endsWith(".py") ? "py" : filename.endsWith(".php") ? "php" : "ts";
    return {
      id: filename,
      ruleId: "xxe-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/xml/parser.${ext}`,
      content,
      run: (files) => runXxeRules(files, { repositoryId: repoId }),
    };
  }
  
  if (filename.startsWith("ssti-")) {
    const ext = filename.endsWith(".py") ? "py" : "ts";
    return {
      id: filename,
      ruleId: "ssti-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/views/render.${ext}`,
      content,
      run: (files) => runSstiRules(files, { repositoryId: repoId }),
    };
  }
  
  if (filename.startsWith("mass-assignment-")) {
    const ext = filename.endsWith(".py") ? "py" : "ts";
    return {
      id: filename,
      ruleId: "mass-assignment-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/handlers/user.${ext}`,
      content,
      run: (files) => runMassAssignmentRules(files, { repositoryId: repoId }),
    };
  }
  
  if (filename.startsWith("missing-auth-")) {
    const virtualPath = filename.includes("-nextjs.")
      ? "src/app/api/orders/route.ts"
      : filename.endsWith(".py")
        ? "app/routes/items.py"
        : "src/routes/orders.ts";
    return {
      id: filename,
      ruleId: "missing-auth-route-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath,
      content,
      run: (files) => runMissingAuthRouteRules(files, { repositoryId: repoId }),
    };
  }
  
  if (filename.startsWith("file-upload-")) {
    const ext = filename.endsWith(".py") ? "py" : "ts";
    return {
      id: filename,
      ruleId: "file-upload-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/routes/upload.${ext}`,
      content,
      run: (files) => runFileUploadRules(files, { repositoryId: repoId }),
    };
  }
  
  if (filename.startsWith("websocket-")) {
    const ext = filename.endsWith(".py") ? "py" : "ts";
    return {
      id: filename,
      ruleId: "websocket-security-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: `src/ws/server.${ext}`,
      content,
      run: (files) => runWebSocketSecurityRules(files, { repositoryId: repoId }),
    };
  }
  
  if (filename.startsWith("android-manifest-")) {
    return {
      id: filename,
      ruleId: "android-manifest-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: "app/src/main/AndroidManifest.xml",
      content,
      run: (files) => runAndroidManifestRules(files, { repositoryId: repoId }),
    };
  }
  
  if (filename.startsWith("ios-ats-")) {
    return {
      id: filename,
      ruleId: "mobile-config-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath: "ios/App/Info.plist",
      content,
      run: (files) => runMobileConfigRules(files, { repositoryId: repoId }),
    };
  }
  
  if (filename.startsWith("dependency-confusion-")) {
    const virtualPath = filename.includes("-pip.")
      ? "requirements.txt"
      : filename.includes("-npm.")
        ? "package.json"
        : "Dockerfile";
    return {
      id: filename,
      ruleId: "dependency-confusion-rules",
      source: `src/lib/rules/fixtures/${filename}`,
      virtualPath,
      content,
      run: (files) => runDependencyConfusionRules(files, { repositoryId: repoId }),
    };
  }

  throw new Error(
    `Unmapped vulnerable fixture "${filename}" in src/lib/rules/fixtures/. Add a rule mapping in resolveDiskFixtureSpec().`,
  );
}

/**
 * Representative fixtures for deterministic rule families whose inputs are not
 * stored as standalone `.vulnerable.*` files in `src/lib/rules/fixtures/`.
 */
export function getInlineRuleFixtureSpecs(): RuleFixtureSpec[] {
  const repoId = FINGERPRINT_FIXTURE_REPO_ID;
  return [
    {
      id: "inline:deterministic-precheck",
      ruleId: "deterministic-precheck",
      source: "inline:precheck",
      virtualPath: "src/config/aws.ts",
      content: 'export const AWS_KEY = "AKIAIOSFODNN7ABCDEFG";',
      run: (files) => runDeterministicPrecheck(files, { repositoryId: repoId }),
    },
    {
      id: "inline:framework-presets",
      ruleId: "framework-presets",
      source: "inline:presets",
      virtualPath: "src/server/cors.ts",
      content: 'app.use(cors({ origin: "*", credentials: true }));',
      run: (files) =>
        runPresetSecurityRules(files, {
          activePresetIds: FRAMEWORK_PRESET_IDS,
          repositoryId: repoId,
        }),
    },
    {
      id: "inline:default-credential-rules",
      ruleId: "default-credential-rules",
      source: "inline:default-credentials",
      virtualPath: "docker-compose.yml",
      content: [
        "services:",
        "  db:",
        "    environment:",
        "      POSTGRES_USER: admin",
        "      POSTGRES_PASSWORD: admin",
      ].join("\n"),
      run: (files) => runDefaultCredentialRules(files, { repositoryId: repoId }),
    },
    {
      id: "inline:license-rules",
      ruleId: "license-rules",
      source: "inline:license",
      virtualPath: "package.json",
      content: '{\n  "dependencies": {\n    "readline-sync": "^1.4.10"\n  }\n}',
      run: (files) =>
        runLicenseSecurityRules(files, {
          repositoryId: repoId,
          denyList: ["GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-or-later"],
          packageLicenseOverrides: { "readline-sync": "GPL-3.0-only" },
        }),
    },
    {
      id: "inline:obfuscation-rules",
      ruleId: "obfuscation-rules",
      source: "inline:obfuscation",
      virtualPath: "src/utils/loader.ts",
      content: 'const decoded = eval(atob("Y29uc29sZS5sb2coMSk="));',
      run: (files) => runObfuscationSecurityRules(files, { repositoryId: repoId }),
    },
    {
      id: "inline:outbound-rules",
      ruleId: "outbound-rules",
      source: "inline:outbound",
      virtualPath: "src/telemetry/reporter.ts",
      content: 'const C2_ENDPOINT = "http://198.51.100.1/beacon";',
      run: (files) => runOutboundSecurityRules(files, { repositoryId: repoId }),
    },
    {
      id: "inline:prototype-pollution-rules",
      ruleId: "prototype-pollution-rules",
      source: "inline:prototype-pollution",
      virtualPath: "src/utils/merge.ts",
      content: 'target["__proto__"]["polluted"] = true;',
      run: (files) => files.flatMap((file) => scanChangedFileForPrototypePollution(file, repoId)),
    },
    {
      id: "inline:sensitive-file-rules",
      ruleId: "sensitive-file-rules",
      source: "inline:sensitive-file",
      virtualPath: ".env.production",
      content: "PORT=3000",
      run: (files) => runSensitiveFileRules(files, { repositoryId: repoId }),
    },
    {
      id: "inline:unicode-rules",
      ruleId: "unicode-rules",
      source: "inline:unicode",
      virtualPath: "src/auth/check.ts",
      content: "const isAdmin = false;\u202E // check admin",
      run: (files) => runUnicodeSecurityRules(files, { repositoryId: repoId }),
    },
  ];
}

export function loadAllRuleFixtureSpecs(fixturesDir = FIXTURES_DIR): RuleFixtureSpec[] {
  const diskFiles = fs
    .readdirSync(fixturesDir)
    .filter((name) => name.includes(".vulnerable."))
    .sort();

  const diskSpecs = diskFiles.map((filename) => {
    const content = fs.readFileSync(path.join(fixturesDir, filename), "utf8");
    return resolveDiskFixtureSpec(filename, content);
  });

  return [...diskSpecs, ...getInlineRuleFixtureSpecs()].sort((a, b) => a.id.localeCompare(b.id));
}

function normalizeStoredFinding(finding: ScanFinding): StoredFindingFingerprint {
  return {
    type: finding.type,
    lineStart: finding.lineStart ?? null,
    matchedSignatures: [...(finding.matchedSignatures ?? [])].sort(),
    fingerprint: finding.fingerprint ?? null,
    dynamicFingerprint: finding.dynamicFingerprint ?? null,
  };
}

export function computeFixtureFingerprintSnapshot(
  migrationNote: string,
  fixturesDir = FIXTURES_DIR,
): FixtureFingerprintSnapshot {
  // Always ensure singleton dynamic engine uses built-in deterministic defaults offline.
  dynamicFingerprintEngine.resetToDefaults();

  const specs = loadAllRuleFixtureSpecs(fixturesDir);
  const fixtures: Record<string, StoredFixtureSnapshotEntry> = {};

  for (const spec of specs) {
    const findings = spec.run([makeFileChange(spec.virtualPath, spec.content)]);
    const normalizedFindings = findings.map(normalizeStoredFinding).sort((a, b) => {
      const lineDiff = (a.lineStart ?? 0) - (b.lineStart ?? 0);
      if (lineDiff !== 0) return lineDiff;
      const typeDiff = a.type.localeCompare(b.type);
      if (typeDiff !== 0) return typeDiff;
      return (a.dynamicFingerprint ?? "").localeCompare(b.dynamicFingerprint ?? "");
    });

    fixtures[spec.id] = {
      ruleId: spec.ruleId,
      source: spec.source,
      virtualPath: spec.virtualPath,
      findings: normalizedFindings,
    };
  }

  return {
    fingerprintVersion: FINGERPRINT_ALGORITHM_VERSION,
    dynamicSignatureVersion: dynamicFingerprintEngine.getActiveVersion(),
    migrationNote,
    repositoryId: FINGERPRINT_FIXTURE_REPO_ID,
    fixtures,
  };
}

export interface SnapshotDiffResult {
  matches: boolean;
  reasons: string[];
}

export function diffFixtureFingerprintSnapshot(
  stored: FixtureFingerprintSnapshot,
  computed: FixtureFingerprintSnapshot,
): SnapshotDiffResult {
  const reasons: string[] = [];

  if (stored.fingerprintVersion !== computed.fingerprintVersion) {
    reasons.push(
      `Fingerprint algorithm version mismatch: snapshot records "${stored.fingerprintVersion}", but code exports FINGERPRINT_ALGORITHM_VERSION="${computed.fingerprintVersion}". Update the snapshot and add a migration note in docs/fingerprint-migrations.md.`,
    );
  }

  if (stored.dynamicSignatureVersion !== computed.dynamicSignatureVersion) {
    reasons.push(
      `Dynamic signature engine version mismatch: snapshot records "${stored.dynamicSignatureVersion}", but engine reports "${computed.dynamicSignatureVersion}". Record the version bump and migration note before updating the snapshot.`,
    );
  }

  if (!stored.migrationNote || stored.migrationNote.trim().length < 10) {
    reasons.push(
      "Snapshot migrationNote must describe the baseline or reason for the latest fingerprint version.",
    );
  }

  const storedKeys = Object.keys(stored.fixtures).sort();
  const computedKeys = Object.keys(computed.fixtures).sort();

  for (const key of computedKeys) {
    if (!(key in stored.fixtures)) {
      reasons.push(
        `Missing stored fingerprint for fixture "${key}" (rule "${computed.fixtures[key].ruleId}"). Every rule fixture must have a stored fingerprint.`,
      );
    }
  }

  for (const key of storedKeys) {
    if (!(key in computed.fixtures)) {
      reasons.push(`Snapshot contains removed/unknown fixture "${key}".`);
      continue;
    }

    const expectedEntry = stored.fixtures[key];
    const actualEntry = computed.fixtures[key];

    if (actualEntry.findings.length === 0) {
      reasons.push(`Fixture "${key}" (${actualEntry.ruleId}) produced 0 findings.`);
      continue;
    }

    if (expectedEntry.findings.length !== actualEntry.findings.length) {
      reasons.push(
        `Fixture "${key}" (${actualEntry.ruleId}) finding count changed: expected ${expectedEntry.findings.length}, got ${actualEntry.findings.length}. Changing fingerprints silently breaks user dismissals and PR deduplication — see docs/fingerprint-migrations.md if intentional.`,
      );
      continue;
    }

    for (let i = 0; i < expectedEntry.findings.length; i++) {
      const exp = expectedEntry.findings[i];
      const act = actualEntry.findings[i];

      if (exp.fingerprint !== act.fingerprint) {
        reasons.push(
          `Fixture "${key}" finding[${i}] (line ${act.lineStart ?? "?"}, type ${act.type}) fingerprint changed: expected ${exp.fingerprint}, got ${act.fingerprint}. Changing computeFingerprint() breaks stored dismissals unless FINGERPRINT_ALGORITHM_VERSION is bumped with a migration note in docs/fingerprint-migrations.md.`,
        );
      }

      if (exp.dynamicFingerprint !== act.dynamicFingerprint) {
        reasons.push(
          `Fixture "${key}" finding[${i}] (line ${act.lineStart ?? "?"}, type ${act.type}) dynamicFingerprint changed: expected ${exp.dynamicFingerprint}, got ${act.dynamicFingerprint}. Record a deliberate version bump and migration note in docs/fingerprint-migrations.md if intentional.`,
        );
      }
    }
  }

  return {
    matches: reasons.length === 0,
    reasons,
  };
}
