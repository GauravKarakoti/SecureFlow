export * from "secureflow-cli/contracts";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { runDeterministicPrecheck } from "@/lib/armor/precheck";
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
import { runUserDumpRules } from "./user-dump-rules";
import { runFrameworkConfigRules } from "./framework-config-rules";
import { runSocialGamingSecretRules } from "./social-gaming-secrets-rules";
import { runFrameworkSecretRules } from "./framework-secrets-rules";
import { runCredentialFileRules } from "./credential-file-rules";
import { runDnsCdnRules } from "./dns-cdn-rules";
import { runBrokerSearchRules } from "./broker-search-rules";
import { runAuthCmsSecretRules } from "./auth-cms-secrets-rules";
import { runCryptoExchangeRules } from "./crypto-exchange-rules";
import { runXxeRules } from "./xxe-rules";
import { runSstiRules } from "./ssti-rules";
import { runMassAssignmentRules } from "./mass-assignment-rules";
import { runMissingAuthRouteRules } from "./missing-auth-route-rules";
import { runFileUploadRules } from "./file-upload-rules";
import { runWebSocketSecurityRules } from "./websocket-security-rules";
import { runAndroidManifestRules } from "./android-manifest-rules";
import { runDependencyConfusionRules } from "./dependency-confusion-rules";
import { runHelperContextSecurityRules } from "./helper-context-rules";
import { runAnsibleServerlessRules } from "./ansible-serverless-rules";
import { runApiCollectionHarRules } from "./api-collection-har-rules";
import { runAzureIacRules } from "./azure-iac-rules";
import { runCiPipelineSecurityRules } from "./ci-pipeline-rules";
import { runClientEnvSecurityRules } from "./client-env-rules";
import { runFrontendSecurityRules } from "./frontend-security-rules";
import { runGraphqlSecurityRules } from "./graphql-rules";
import { runMobileConfigRules } from "./mobile-config-rules";
import { runNotebookSecurityRules } from "./notebook-rules";
import { runPiiSecurityRules } from "./pii-rules";
import { runSubmoduleSecurityRules } from "./submodule-rules";

export interface RuleRunnerContext {
  repositoryId?: string;
  activePresetIds?: readonly string[];
}

export interface RegisteredRuleRunner {
  /** Stable identifier for the rule family or preset suite. */
  id: string;
  /** Human-readable name reported in test failures. */
  name: string;
  /** Module filename under `src/lib/rules/` (or workspace path for core/preset runners). */
  moduleFile: string;
  /** Executes the rule family deterministically across changed files. */
  run: (files: readonly FileChange[], context?: RuleRunnerContext) => ScanFinding[];
}

export interface IntentionalRuleException {
  /** Module filename under `src/lib/rules/` (or rule identifier). */
  moduleFile: string;
  /** Clear explanation of why this module is excluded from synchronous offline corpus checks. */
  reason: string;
}

export interface RuleExecutionFinding {
  runnerId: string;
  runnerName: string;
  finding: ScanFinding;
}

/**
 * Registry of all synchronous deterministic rule suites executed during PR scans.
 * Adding a new rule family here (or a new `*-rules.ts` file under `src/lib/rules/`)
 * automatically includes it in the safe-corpus zero-false-positive check.
 */
export const REGISTERED_RULE_RUNNERS: readonly RegisteredRuleRunner[] = [
  {
    id: "deterministic-precheck",
    name: "Deterministic Secret Pre-Scanner",
    moduleFile: "@/lib/armor/precheck.ts",
    run: (files, ctx) =>
      runDeterministicPrecheck([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "framework-presets",
    name: "Framework Policy Presets",
    moduleFile: "@/lib/policies/presets.ts",
    run: (files, ctx) =>
      runPresetSecurityRules(files, {
        activePresetIds: ctx?.activePresetIds ?? FRAMEWORK_PRESET_IDS,
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "cloud-provider-rules",
    name: "Extended Cloud Provider Credential Rules",
    moduleFile: "cloud-provider-rules.ts",
    run: (files, ctx) =>
      runCloudProviderRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "cors-cookie-rules",
    name: "CORS & Cookie Security Rules",
    moduleFile: "cors-cookie-rules.ts",
    run: (files, ctx) =>
      runCorsCookieSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "data-platform-rules",
    name: "Data Platform & Analytics Credential Rules",
    moduleFile: "data-platform-rules.ts",
    run: (files, ctx) =>
      runDataPlatformRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "default-credential-rules",
    name: "Default & Weak Credential Rules",
    moduleFile: "default-credential-rules.ts",
    run: (files, ctx) =>
      runDefaultCredentialRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "dependency-rules",
    name: "Dependency Supply-Chain Rules",
    moduleFile: "dependency-rules.ts",
    run: (files, ctx) =>
      runDependencySecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "error-stack-debug-rules",
    name: "Error Stack Trace & Debug Mode Rules",
    moduleFile: "error-stack-debug-rules.ts",
    run: (files, ctx) =>
      runErrorStackDebugRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "iac-rules",
    name: "Infrastructure-as-Code Rules",
    moduleFile: "iac-rules.ts",
    run: (files, ctx) =>
      runIacSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "jwt-rules",
    name: "JWT Misuse Detection Rules",
    moduleFile: "jwt-rules.ts",
    run: (files, ctx) =>
      runJwtSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "license-rules",
    name: "License Compliance Rules",
    moduleFile: "license-rules.ts",
    run: (files, ctx) =>
      runLicenseSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "obfuscation-rules",
    name: "Code Obfuscation Rules",
    moduleFile: "obfuscation-rules.ts",
    run: (files, ctx) =>
      runObfuscationSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "open-redirect-rules",
    name: "Open Redirect Rules",
    moduleFile: "open-redirect-rules.ts",
    run: (files, ctx) =>
      runOpenRedirectRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "outbound-rules",
    name: "Outbound Destination Rules",
    moduleFile: "outbound-rules.ts",
    run: (files, ctx) =>
      runOutboundSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "path-traversal-rules",
    name: "Path Traversal & Zip Slip Rules",
    moduleFile: "path-traversal-rules.ts",
    run: (files, ctx) =>
      runPathTraversalRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "pattern-rules",
    name: "Dangerous Pattern Rules",
    moduleFile: "pattern-rules.ts",
    run: (files, ctx) =>
      runPatternSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "payment-gateway-rules",
    name: "Payment Gateway Live & Sandbox Key Rules",
    moduleFile: "payment-gateway-rules.ts",
    run: (files, ctx) =>
      runPaymentGatewayRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "prototype-pollution-rules",
    name: "Prototype Pollution Rules",
    moduleFile: "prototype-pollution-rules.ts",
    run: (files, ctx) =>
      files.flatMap((file) =>
        scanChangedFileForPrototypePollution(file, ctx?.repositoryId ?? "safe-corpus"),
      ),
  },
  {
    id: "redos-rules",
    name: "ReDoS Regular Expression Rules",
    moduleFile: "redos-rules.ts",
    run: (files, ctx) =>
      runRedosSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "saas-token-rules",
    name: "Business SaaS API Token Rules",
    moduleFile: "saas-token-rules.ts",
    run: (files, ctx) =>
      runSaasTokenRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "sensitive-file-rules",
    name: "Sensitive Filename Rules",
    moduleFile: "sensitive-file-rules.ts",
    run: (files, ctx) =>
      runSensitiveFileRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "ssrf-rules",
    name: "SSRF Rules",
    moduleFile: "ssrf-rules.ts",
    run: (files, ctx) =>
      runSsrfSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "unicode-rules",
    name: "Hidden Unicode & Trojan Source Rules",
    moduleFile: "unicode-rules.ts",
    run: (files, ctx) =>
      runUnicodeSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "weak-crypto-rules",
    name: "Weak Cryptography & Randomness Rules",
    moduleFile: "weak-crypto-rules.ts",
    run: (files, ctx) =>
      runWeakCryptoRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "workflow-rules",
    name: "GitHub Actions Workflow Rules",
    moduleFile: "workflow-rules.ts",
    run: (files, ctx) =>
      runWorkflowSecurityRules([...files], {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "registry-token-rules",
    name: "Package & Container Registry Token Rules",
    moduleFile: "registry-token-rules.ts",
    run: (files, ctx) =>
      runRegistryTokenRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "ai-platform-key-rules",
    name: "AI Platform API Key & Token Rules",
    moduleFile: "ai-platform-key-rules.ts",
    run: (files, ctx) =>
      runAiPlatformKeyRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "monitoring-key-rules",
    name: "Monitoring, Search & Analytics Admin Key Rules",
    moduleFile: "monitoring-key-rules.ts",
    run: (files, ctx) =>
      runMonitoringAdminKeyRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "presigned-url-rules",
    name: "Pre-Signed Storage URL & SAS Rules",
    moduleFile: "presigned-url-rules.ts",
    run: (files, ctx) =>
      runPresignedUrlSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "sourcemap-rules",
    name: "Source Map Inspection Rules",
    moduleFile: "sourcemap-rules.ts",
    run: (files, ctx) =>
      runSourceMapSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "ide-config-rules",
    name: "IDE Launch & Workspace Config Rules",
    moduleFile: "ide-config-rules.ts",
    run: (files, ctx) =>
      runIdeConfigSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "log-file-rules",
    name: "Committed Log & Debug Output Rules",
    moduleFile: "log-file-rules.ts",
    run: (files, ctx) =>
      runLogFileSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "iot-embedded-rules",
    name: "Embedded, Arduino/ESP32, MQTT & Home Assistant Credential Rules",
    moduleFile: "iot-embedded-rules.ts",
    run: (files, ctx) =>
      runIotEmbeddedRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "data-science-credential-rules",
    name: "Data Science, Experiment Tracking & .Renviron Credential Rules",
    moduleFile: "data-science-credential-rules.ts",
    run: (files, ctx) =>
      runDataScienceCredentialRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "legacy-credential-rules",
    name: "Legacy Mail, LDAP, FTP, Rsync & Curl Credential Rules",
    moduleFile: "legacy-credential-rules.ts",
    run: (files, ctx) =>
      runLegacyCredentialRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "history-file-rules",
    name: "Committed Shell & Editor History File Rules",
    moduleFile: "history-file-rules.ts",
    run: (files, ctx) =>
      runHistoryFileSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "webserver-rules",
    name: "Nginx & Apache Web Server Config Rules",
    moduleFile: "webserver-rules.ts",
    run: (files, ctx) =>
      runWebServerConfigRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "grpc-rules",
    name: "gRPC Transport & Authentication Rules",
    moduleFile: "grpc-rules.ts",
    run: (files, ctx) =>
      runGrpcSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "docker-auth-rules",
    name: "Docker & Kubernetes Registry Auth Rules",
    moduleFile: "docker-auth-rules.ts",
    run: (files, ctx) =>
      runDockerAuthConfigRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "password-manager-rules",
    name: "Password Manager Export Rules",
    moduleFile: "password-manager-rules.ts",
    run: (files, ctx) =>
      runPasswordManagerExportRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "mail-archive-rules",
    name: "PST, MBOX & EML Mail Archive Rules",
    moduleFile: "mail-archive-rules.ts",
    run: (files, ctx) =>
      runMailArchiveRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "user-dump-rules",
    name: "SQL & CSV User Dump Password Hash Rules",
    moduleFile: "user-dump-rules.ts",
    run: (files, ctx) =>
      runUserDumpRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "framework-config-rules",
    name: "Framework Configuration Credential Rules",
    moduleFile: "framework-config-rules.ts",
    run: (files, ctx) =>
      runFrameworkConfigRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "social-gaming-secrets-rules",
    name: "Social & Gaming Platform App Secret Rules",
    moduleFile: "social-gaming-secrets-rules.ts",
    run: (files, ctx) =>
      runSocialGamingSecretRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "framework-secrets-rules",
    name: "Application Framework Session & Encryption Secret Rules",
    moduleFile: "framework-secrets-rules.ts",
    run: (files, ctx) =>
      runFrameworkSecretRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "credential-file-rules",
    name: "Apple .p8, Google OAuth & Firebase Admin Credential File Rules",
    moduleFile: "credential-file-rules.ts",
    run: (files, ctx) =>
      runCredentialFileRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "dns-cdn-rules",
    name: "DNS & CDN Provider Token Rules",
    moduleFile: "dns-cdn-rules.ts",
    run: (files, ctx) =>
      runDnsCdnRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "broker-search-rules",
    name: "Message Broker & Search Engine Credential Rules",
    moduleFile: "broker-search-rules.ts",
    run: (files, ctx) =>
      runBrokerSearchRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "auth-cms-secrets-rules",
    name: "Auth Provider & CMS Secret Rules",
    moduleFile: "auth-cms-secrets-rules.ts",
    run: (files, ctx) =>
      runAuthCmsSecretRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "crypto-exchange-rules",
    name: "Cryptocurrency Exchange API Credential Rules",
    moduleFile: "crypto-exchange-rules.ts",
    run: (files, ctx) =>
      runCryptoExchangeRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "xxe-rules",
    name: "XML External Entity (XXE) Prevention Rules",
    moduleFile: "xxe-rules.ts",
    run: (files, ctx) =>
      runXxeRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "ssti-rules",
    name: "Server-Side Template Injection Rules",
    moduleFile: "ssti-rules.ts",
    run: (files, ctx) =>
      runSstiRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "mass-assignment-rules",
    name: "Mass Assignment Protection Rules",
    moduleFile: "mass-assignment-rules.ts",
    run: (files, ctx) =>
      runMassAssignmentRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "missing-auth-route-rules",
    name: "Unauthenticated Mutating Route Rules",
    moduleFile: "missing-auth-route-rules.ts",
    run: (files, ctx) =>
      runMissingAuthRouteRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "file-upload-rules",
    name: "Arbitrary File Upload Security Rules",
    moduleFile: "file-upload-rules.ts",
    run: (files, ctx) =>
      runFileUploadRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "websocket-security-rules",
    name: "WebSocket Origin & Authentication Rules",
    moduleFile: "websocket-security-rules.ts",
    run: (files, ctx) =>
      runWebSocketSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "android-manifest-rules",
    name: "AndroidManifest.xml Security Rules",
    moduleFile: "android-manifest-rules.ts",
    run: (files, ctx) =>
      runAndroidManifestRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "dependency-confusion-rules",
    name: "Dependency Confusion & Registry Configuration Rules",
    moduleFile: "dependency-confusion-rules.ts",
    run: (files, ctx) =>
      runDependencyConfusionRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "helper-context-rules",
    name: "Cross-File & Helper Context Sink Rules",
    moduleFile: "helper-context-rules.ts",
    run: (files, ctx) =>
      runHelperContextSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "ansible-serverless-rules",
    name: "Ansible Playbook & Serverless Framework Security Rules",
    moduleFile: "ansible-serverless-rules.ts",
    run: (files, ctx) =>
      runAnsibleServerlessRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "api-collection-har-rules",
    name: "API Collection & HAR Credential Rules",
    moduleFile: "api-collection-har-rules.ts",
    run: (files, ctx) =>
      runApiCollectionHarRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "azure-iac-rules",
    name: "Azure Bicep & ARM JSON IaC Security Rules",
    moduleFile: "azure-iac-rules.ts",
    run: (files, ctx) =>
      runAzureIacRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "ci-pipeline-rules",
    name: "CI Pipeline Security Rules",
    moduleFile: "ci-pipeline-rules.ts",
    run: (files, ctx) =>
      runCiPipelineSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "client-env-rules",
    name: "Client-Exposed Environment Variable Rules",
    moduleFile: "client-env-rules.ts",
    run: (files, ctx) =>
      runClientEnvSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "frontend-security-rules",
    name: "Frontend Browser Security Rules",
    moduleFile: "frontend-security-rules.ts",
    run: (files, ctx) =>
      runFrontendSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "graphql-rules",
    name: "GraphQL Security Rules",
    moduleFile: "graphql-rules.ts",
    run: (files, ctx) =>
      runGraphqlSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "mobile-config-rules",
    name: "Mobile Configuration Security Rules",
    moduleFile: "mobile-config-rules.ts",
    run: (files, ctx) =>
      runMobileConfigRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "notebook-rules",
    name: "Jupyter Notebook Secret Rules",
    moduleFile: "notebook-rules.ts",
    run: (files, ctx) =>
      runNotebookSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "pii-rules",
    name: "PII & Privacy Detection Rules",
    moduleFile: "pii-rules.ts",
    run: (files, ctx) =>
      runPiiSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
  {
    id: "submodule-rules",
    name: "Git Submodule & Gitlink Security Rules",
    moduleFile: "submodule-rules.ts",
    run: (files, ctx) =>
      runSubmoduleSecurityRules(files, {
        repositoryId: ctx?.repositoryId ?? "safe-corpus",
      }),
  },
];

/**
 * Rule modules under `src/lib/rules/` intentionally excluded from the
 * offline deterministic safe-corpus run, each paired with an explicit reason.
 */
export const INTENTIONAL_RULE_EXCEPTIONS: readonly IntentionalRuleException[] = [
  {
    moduleFile: "dependency-cve-rules.ts",
    reason:
      "Async OSV.dev advisory lookup (POST /v1/querybatch) requires outbound network/API mocks rather than offline pattern evaluation; covered separately in dependency-cve-rules.test.ts.",
  },
];

/**
 * Runs every registered synchronous rule runner against the supplied files and
 * returns findings tagged with the runner that emitted them.
 */
export function runAllRegisteredRules(
  files: readonly FileChange[],
  context: RuleRunnerContext = {},
): RuleExecutionFinding[] {
  const results: RuleExecutionFinding[] = [];
  for (const runner of REGISTERED_RULE_RUNNERS) {
    const findings = runner.run(files, context);
    for (const finding of findings) {
      results.push({
        runnerId: runner.id,
        runnerName: runner.name,
        finding,
      });
    }
  }
  return results;
}
