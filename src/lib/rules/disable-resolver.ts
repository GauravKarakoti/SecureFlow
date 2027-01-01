import { auditRuleDisableConflicts, type RuleOverrideAuditResult } from "./budget-override-auditor";
import {
  auditRuleDisableDirectives,
  type RuleDisableAuditReport,
  type RuleDisableDirective,
} from "./redos-disable-guard";

/**
 * Shared Deterministic Rule Disable Resolver (#2915)
 *
 * Canonical configuration form (recommended):
 * ```json
 * {
 *   "rules": {
 *     "disabledRules": ["SEC_SSRF", "SEC_COOKIE_MISSING_SAMESITE"]
 *   }
 * }
 * ```
 *
 * Deprecated legacy forms still supported for backward compatibility:
 * - `rules.<family>: false` (or `rules.<ruleId>: false`)
 * - Top-level `<family>RulesEnabled: false`
 * - `rules.<family>.enabled: false` (or top-level `<family>.enabled: false`)
 *
 * Unknown rule IDs or unrecognized rule disable keys are recorded in
 * `RuleDisableConfigResult.warnings` so scan output (PR comment & Check Run)
 * notifies operators instead of silently leaving a rule enabled on a typo.
 */

export type RuleFamilyKey =
  | "iac"
  | "dependencyCve"
  | "patterns"
  | "unicode"
  | "ssrf"
  | "openRedirect"
  | "corsCookie"
  | "defaultCredentials"
  | "errorStackDebug"
  | "weakCrypto"
  | "redos"
  | "pathTraversal"
  | "jwt"
  | "licenses"
  | "obfuscation"
  | "outbound"
  | "sensitiveFile"
  | "dependency"
  | "workflow"
  | "cloudProviders"
  | "saasTokens"
  | "paymentGateways"
  | "dataPlatforms"
  | "registryTokens"
  | "aiPlatformKeys"
  | "monitoringKeys"
  | "presignedUrls"
  | "sourceMaps"
  | "ideConfig"
  | "logFiles"
  | "iotEmbedded"
  | "dataScience"
  | "legacyCredentials"
  | "historyFiles"
  | "webserver"
  | "grpc"
  | "dockerAuth"
  | "passwordManagers"
  | "mailArchives"
  | "userDumps"
  | "frameworkConfig"
  | "socialGaming"
  | "frameworkSecrets"
  | "credentialFiles"
  | "dnsCdn"
  | "brokerSearch"
  | "authCmsSecrets"
  | "cryptoExchanges"
  | "massAssignment"
  | "missingAuthRoute"
  | "websocket"
  | "androidManifest"
  | "dependencyConfusion"
  | "helperContext"
  | "ansibleServerless"
  | "apiCollectionHar"
  | "azureIac"
  | "ciPipelines"
  | "clientEnv"
  | "frontendSecurity"
  | "graphql"
  | "mobileConfig"
  | "notebook"
  | "pii"
  | "submodule";

export interface RuleFamilySpec {
  readonly family: RuleFamilyKey;
  /** Canonical key inside `rules` (documented, though `rules.disabledRules` is preferred). */
  readonly canonicalKey: string;
  /** Object keys accepted under root / gate / rules for this family. */
  readonly keyAliases: readonly string[];
  /** Top-level `<key>RulesEnabled` flag in `GateConfig`. */
  readonly topLevelFlag: string;
  /** Family-level strings recognized inside `disabledRules` arrays. */
  readonly disableAliases: readonly string[];
  /** Canonical rule IDs belonging to this family. */
  readonly ruleIds: readonly string[];
}

export const RULE_FAMILY_SPECS: Record<RuleFamilyKey, RuleFamilySpec> = {
  iac: {
    family: "iac",
    canonicalKey: "iac",
    keyAliases: ["iac", "iacRules"],
    topLevelFlag: "iacRulesEnabled",
    disableAliases: ["iac", "iac-rules", "iacRules"],
    ruleIds: [
      "IAC_DOCKERFILE_USER_ROOT",
      "IAC_K8S_PRIVILEGED_CONTAINER",
      "IAC_K8S_HOSTPATH_VOLUME",
      "IAC_LATEST_IMAGE_TAG",
      "IAC_TF_OPEN_INGRESS",
      "IAC_TF_PUBLIC_S3_ACL",
      "IAC_TF_UNENCRYPTED_STORAGE",
      "IAC_DOCKER_SOCKET_MOUNT",
      "IAC_CONTAINER_HOST_NAMESPACE",
      "IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP",
      "IAC_TF_IAM_WILDCARD_POLICY",
      "IAC_IAM_WILDCARD_FULL_ADMIN",
      "IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS",
      "IAC_IAM_PASSROLE_WILDCARD",
      "IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC",
      "IAC_DOCKERFILE_SECRET_ENV_ARG",
      "IAC_DOCKERFILE_CURL_PIPE_SHELL",
      "IAC_COMPOSE_PRIVILEGED_CONTAINER",
    ],
  },
  dependencyCve: {
    family: "dependencyCve",
    canonicalKey: "dependencyCve",
    keyAliases: ["dependencyCve", "dependencyCveRules"],
    topLevelFlag: "dependencyCveEnabled",
    disableAliases: ["dependency-cve", "dependencyCve", "dependencyCveRules"],
    ruleIds: ["flag-known-vulnerable-dependencies"],
  },
  patterns: {
    family: "patterns",
    canonicalKey: "patterns",
    keyAliases: ["patterns", "patternRules"],
    topLevelFlag: "patternRulesEnabled",
    disableAliases: [
      "patterns",
      "pattern-rules",
      "patternRules",
      "prototype-pollution",
      "prototypePollution",
    ],
    ruleIds: [
      "SEC_PY_TLS_VERIFY_DISABLED",
      "SEC_PY_UNSAFE_YAML_LOAD",
      "SEC_PY_UNSAFE_PICKLE",
      "SEC_PY_DEBUG_ENABLED",
      "SEC_JS_TLS_REJECT_UNAUTHORIZED",
      "SEC_JS_EVAL_USAGE",
      "SEC_JS_DANGEROUS_INNER_HTML",
      "SEC_SHELL_CHMOD_777",
      "SEC_SHELL_CURL_PIPE_SH",
      "SEC_JS_PROTOTYPE_POLLUTION_DIRECT",
      "SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN",
      "SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN",
      "SEC_XXE_NODE_XML_ENTITY",
      "SEC_XXE_PYTHON_XML_ENTITY",
      "SEC_XXE_PHP_LIBXML_ENTITY",
      "SEC_SSTI_PYTHON_TEMPLATE_INJECTION",
      "SEC_SSTI_NODE_TEMPLATE_INJECTION",
      "SEC_UPLOAD_NODE_MISSING_LIMITS_FILTER",
      "SEC_UPLOAD_PYTHON_UNVALIDATED_FILENAME",
    ],
  },
  unicode: {
    family: "unicode",
    canonicalKey: "unicode",
    keyAliases: ["unicode", "unicodeRules"],
    topLevelFlag: "unicodeRulesEnabled",
    disableAliases: ["unicode", "unicode-rules", "unicodeRules"],
    ruleIds: [
      "SEC_UNICODE_BIDI_CONTROL",
      "SEC_UNICODE_ZERO_WIDTH",
      "SEC_UNICODE_HOMOGLYPH_IDENTIFIER",
    ],
  },
  ssrf: {
    family: "ssrf",
    canonicalKey: "ssrf",
    keyAliases: ["ssrf", "ssrfRules"],
    topLevelFlag: "ssrfRulesEnabled",
    disableAliases: ["ssrf", "ssrf-rules", "ssrfRules"],
    ruleIds: ["SEC_SSRF"],
  },
  openRedirect: {
    family: "openRedirect",
    canonicalKey: "openRedirect",
    keyAliases: ["openRedirect", "openRedirectRules"],
    topLevelFlag: "openRedirectRulesEnabled",
    disableAliases: ["open-redirect", "open-redirect-rules", "openRedirect", "openRedirectRules"],
    ruleIds: ["SEC_OPEN_REDIRECT"],
  },
  corsCookie: {
    family: "corsCookie",
    canonicalKey: "corsCookie",
    keyAliases: ["corsCookie", "corsCookieRules", "cors"],
    topLevelFlag: "corsCookieRulesEnabled",
    disableAliases: ["cors", "cors-cookie", "cors-cookie-rules", "corsCookie", "corsCookieRules"],
    ruleIds: [
      "SEC_CORS_WILDCARD_CREDENTIALS",
      "SEC_CORS_ORIGIN_REFLECTION",
      "SEC_COOKIE_MISSING_HTTPONLY",
      "SEC_COOKIE_MISSING_SECURE",
      "SEC_COOKIE_MISSING_SAMESITE",
    ],
  },
  defaultCredentials: {
    family: "defaultCredentials",
    canonicalKey: "defaultCredentials",
    keyAliases: ["defaultCredentials", "defaultCredentialRules"],
    topLevelFlag: "defaultCredentialRulesEnabled",
    disableAliases: ["default-credentials", "defaultCredentials", "defaultCredentialRules"],
    ruleIds: ["SEC_DEFAULT_CREDENTIAL_PAIR", "SEC_WEAK_DEFAULT_PASSWORD"],
  },
  errorStackDebug: {
    family: "errorStackDebug",
    canonicalKey: "errorStackDebug",
    keyAliases: ["errorStackDebug", "errorStackDebugRules", "errorStack", "errorExposure"],
    topLevelFlag: "errorStackDebugRulesEnabled",
    disableAliases: [
      "error-stack",
      "errorStack",
      "error-exposure",
      "errorExposure",
      "errorStackDebug",
      "errorStackDebugRules",
    ],
    ruleIds: [
      "SEC_ERROR_STACK_EXPOSURE",
      "SEC_ERROR_EXCEPTION_EXPOSURE",
      "SEC_ERROR_DB_EXPOSURE",
      "SEC_DEBUG_MODE_ENABLED",
    ],
  },
  weakCrypto: {
    family: "weakCrypto",
    canonicalKey: "weakCrypto",
    keyAliases: ["weakCrypto", "weakCryptoRules", "crypto"],
    topLevelFlag: "weakCryptoRulesEnabled",
    disableAliases: ["weak-crypto", "weakCrypto", "weakCryptoRules", "crypto"],
    ruleIds: [
      "SEC_CRYPTO_WEAK_HASH",
      "SEC_CRYPTO_WEAK_CIPHER_OR_ECB",
      "SEC_CRYPTO_STATIC_IV",
      "SEC_CRYPTO_INSECURE_RANDOM",
      "SEC_CRYPTO_WEAK_RSA_KEY",
    ],
  },
  redos: {
    family: "redos",
    canonicalKey: "redos",
    keyAliases: ["redos", "redosRules"],
    topLevelFlag: "redosRulesEnabled",
    disableAliases: ["redos", "redos-rules", "redosRules"],
    ruleIds: ["SEC_REDOS"],
  },
  pathTraversal: {
    family: "pathTraversal",
    canonicalKey: "pathTraversal",
    keyAliases: ["pathTraversal", "pathTraversalRules", "zipSlip"],
    topLevelFlag: "pathTraversalRulesEnabled",
    disableAliases: [
      "path-traversal",
      "pathTraversal",
      "pathTraversalRules",
      "zip-slip",
      "zipSlip",
    ],
    ruleIds: ["SEC_PATH_TRAVERSAL", "SEC_ZIP_SLIP"],
  },
  jwt: {
    family: "jwt",
    canonicalKey: "jwt",
    keyAliases: ["jwt", "jwtRules"],
    topLevelFlag: "jwtRulesEnabled",
    disableAliases: ["jwt", "jwt-rules", "jwtRules"],
    ruleIds: [
      "SEC_JWT_MISSING_VERIFICATION",
      "SEC_JWT_NONE_ALGORITHM",
      "SEC_JWT_WEAK_LITERAL_SECRET",
      "SEC_JWT_EXCESSIVE_EXPIRY",
    ],
  },
  licenses: {
    family: "licenses",
    canonicalKey: "licenses",
    keyAliases: ["licenses", "licenseRules"],
    topLevelFlag: "licenseRulesEnabled",
    disableAliases: ["licenses", "license", "license-rules", "licenseRules"],
    ruleIds: ["SEC_LICENSE_DENIED", "SEC_LICENSE_UNKNOWN"],
  },
  obfuscation: {
    family: "obfuscation",
    canonicalKey: "obfuscation",
    keyAliases: ["obfuscation", "obfuscationRules"],
    topLevelFlag: "obfuscationRulesEnabled",
    disableAliases: ["obfuscation", "obfuscation-rules", "obfuscationRules"],
    ruleIds: [
      "SEC_OBFUSC_DECODE_EXECUTE",
      "SEC_OBFUSC_LONG_BASE64_BLOB",
      "SEC_OBFUSC_LONG_HEX_BLOB",
    ],
  },
  outbound: {
    family: "outbound",
    canonicalKey: "outbound",
    keyAliases: ["outbound", "outboundRules"],
    topLevelFlag: "outboundRulesEnabled",
    disableAliases: ["outbound", "outbound-rules", "outboundRules"],
    ruleIds: ["SEC_OUTBOUND_RAW_IP", "SEC_OUTBOUND_URL_SHORTENER", "SEC_OUTBOUND_PASTE_SITE"],
  },
  sensitiveFile: {
    family: "sensitiveFile",
    canonicalKey: "sensitiveFile",
    keyAliases: ["sensitiveFile", "sensitiveFiles", "sensitiveFileRules"],
    topLevelFlag: "sensitiveFileRulesEnabled",
    disableAliases: [
      "sensitive-file",
      "sensitive-files",
      "sensitiveFile",
      "sensitiveFiles",
      "sensitiveFileRules",
    ],
    ruleIds: ["SEC_SENSITIVE_FILE_NAME"],
  },
  dependency: {
    family: "dependency",
    canonicalKey: "dependency",
    keyAliases: ["dependency", "dependencies", "dependencyRules"],
    topLevelFlag: "dependencyRulesEnabled",
    disableAliases: ["dependency", "dependencies", "dependency-rules", "dependencyRules"],
    ruleIds: ["DEPENDENCY_TYPOSQUAT", "DEPENDENCY_GIT_OR_TARBALL", "DEPENDENCY_LIFECYCLE_SCRIPT"],
  },
  workflow: {
    family: "workflow",
    canonicalKey: "workflow",
    keyAliases: ["workflow", "workflows", "workflowRules"],
    topLevelFlag: "workflowRulesEnabled",
    disableAliases: ["workflow", "workflows", "workflow-rules", "workflowRules"],
    ruleIds: [
      "WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT",
      "WORKFLOW_SCRIPT_INJECTION",
      "WORKFLOW_UNPINNED_ACTION",
      "WORKFLOW_PERMISSIONS_BROAD_OR_MISSING",
      "WORKFLOW_SECRETS_INHERIT_THIRD_PARTY",
    ],
  },
  cloudProviders: {
    family: "cloudProviders",
    canonicalKey: "cloudProviders",
    keyAliases: ["cloudProviders", "cloudProvider", "cloudProviderRules"],
    topLevelFlag: "cloudProviderRulesEnabled",
    disableAliases: [
      "cloud-providers",
      "cloud-provider",
      "cloudProviders",
      "cloudProvider",
      "cloudProviderRules",
    ],
    ruleIds: [
      "SEC_CLOUD_ALIBABA_ACCESS_KEY",
      "SEC_CLOUD_TENCENT_SECRET",
      "SEC_CLOUD_HUAWEI_SECRET",
      "SEC_CLOUD_ORACLE_SIGNING_KEY",
      "SEC_CLOUD_IBM_CLOUD_KEY",
      "SEC_CLOUD_LINODE_TOKEN",
      "SEC_CLOUD_VULTR_TOKEN",
      "SEC_CLOUD_SCALEWAY_TOKEN",
    ],
  },
  saasTokens: {
    family: "saasTokens",
    canonicalKey: "saasTokens",
    keyAliases: ["saasTokens", "saasToken", "saasTokenRules"],
    topLevelFlag: "saasTokenRulesEnabled",
    disableAliases: ["saas-tokens", "saas-token", "saasTokens", "saasToken", "saasTokenRules"],
    ruleIds: [
      "SEC_SAAS_ATLASSIAN_TOKEN",
      "SEC_SAAS_AIRTABLE_PAT",
      "SEC_SAAS_HUBSPOT_TOKEN",
      "SEC_SAAS_SALESFORCE_SECRET",
      "SEC_SAAS_AUTH0_SECRET",
      "SEC_SAAS_OKTA_TOKEN",
      "SEC_SAAS_ZENDESK_TOKEN",
      "SEC_SAAS_SHOPIFY_TOKEN",
      "SEC_SAAS_NOTION_TOKEN",
    ],
  },
  paymentGateways: {
    family: "paymentGateways",
    canonicalKey: "paymentGateways",
    keyAliases: ["paymentGateways", "paymentGateway", "paymentGatewayRules"],
    topLevelFlag: "paymentGatewayRulesEnabled",
    disableAliases: [
      "payment-gateways",
      "payment-gateway",
      "paymentGateways",
      "paymentGateway",
      "paymentGatewayRules",
    ],
    ruleIds: [
      "SEC_PAY_RAZORPAY_SECRET",
      "SEC_PAY_PAYTM_SECRET",
      "SEC_PAY_PAYPAL_SECRET",
      "SEC_PAY_PLAID_SECRET",
      "SEC_PAY_SQUARE_SECRET",
      "SEC_PAY_ADYEN_SECRET",
      "SEC_PAY_CASHFREE_SECRET",
    ],
  },
  dataPlatforms: {
    family: "dataPlatforms",
    canonicalKey: "dataPlatforms",
    keyAliases: ["dataPlatforms", "dataPlatform", "dataPlatformRules"],
    topLevelFlag: "dataPlatformRulesEnabled",
    disableAliases: [
      "data-platforms",
      "data-platform",
      "dataPlatforms",
      "dataPlatform",
      "dataPlatformRules",
    ],
    ruleIds: [
      "SEC_DATA_DATABRICKS_TOKEN",
      "SEC_DATA_SNOWFLAKE_CREDENTIALS",
      "SEC_DATA_ELASTICSEARCH_KEY",
      "SEC_DATA_KAFKA_SASL_CREDENTIALS",
      "SEC_DATA_MONGODB_ATLAS_KEY",
      "SEC_DATA_PLANETSCALE_TOKEN",
      "SEC_DATA_SUPABASE_SERVICE_ROLE_JWT",
    ],
  },
  registryTokens: {
    family: "registryTokens",
    canonicalKey: "registryTokens",
    keyAliases: ["registryTokens", "registryToken", "registries", "registryTokenRules"],
    topLevelFlag: "registryTokenRulesEnabled",
    disableAliases: ["registryTokens", "registry-tokens", "registryTokenRules", "registries"],
    ruleIds: [
      "SEC_REGISTRY_PYPI_TOKEN",
      "SEC_REGISTRY_RUBYGEMS_KEY",
      "SEC_REGISTRY_NUGET_KEY",
      "SEC_REGISTRY_CRATES_IO_TOKEN",
      "SEC_REGISTRY_DOCKER_HUB_TOKEN",
      "SEC_REGISTRY_PACKAGIST_TOKEN",
    ],
  },
  aiPlatformKeys: {
    family: "aiPlatformKeys",
    canonicalKey: "aiPlatformKeys",
    keyAliases: ["aiPlatformKeys", "aiKeys", "aiSecrets", "aiPlatformKeyRules"],
    topLevelFlag: "aiPlatformKeyRulesEnabled",
    disableAliases: ["aiPlatformKeys", "ai-platform-keys", "aiKeys", "aiPlatformKeyRules"],
    ruleIds: [
      "SEC_AI_HUGGINGFACE_TOKEN",
      "SEC_AI_COHERE_KEY",
      "SEC_AI_REPLICATE_TOKEN",
      "SEC_AI_MISTRAL_KEY",
      "SEC_AI_PERPLEXITY_KEY",
      "SEC_AI_ELEVENLABS_KEY",
    ],
  },
  monitoringKeys: {
    family: "monitoringKeys",
    canonicalKey: "monitoringKeys",
    keyAliases: [
      "monitoringKeys",
      "monitoringKey",
      "analyticsKeys",
      "monitoring",
      "monitoringKeyRules",
    ],
    topLevelFlag: "monitoringKeyRulesEnabled",
    disableAliases: ["monitoringKeys", "monitoring-keys", "monitoringKeyRules", "analyticsKeys"],
    ruleIds: [
      "SEC_MONITORING_NEW_RELIC_USER_KEY",
      "SEC_MONITORING_SENTRY_AUTH_TOKEN",
      "SEC_MONITORING_HONEYCOMB_API_KEY",
      "SEC_MONITORING_MAPBOX_SECRET_TOKEN",
      "SEC_MONITORING_ALGOLIA_ADMIN_KEY",
      "SEC_MONITORING_MIXPANEL_SERVICE_SECRET",
      "SEC_MONITORING_LAUNCHDARKLY_SDK_KEY",
      "SEC_MONITORING_POSTHOG_PERSONAL_KEY",
    ],
  },
  presignedUrls: {
    family: "presignedUrls",
    canonicalKey: "presignedUrls",
    keyAliases: ["presignedUrls", "presignedUrl", "sasTokens", "signedUrls", "presignedUrlRules"],
    topLevelFlag: "presignedUrlRulesEnabled",
    disableAliases: [
      "presignedUrls",
      "presigned-urls",
      "presignedUrlRules",
      "signedUrls",
      "sasTokens",
    ],
    ruleIds: ["SEC_AWS_PRESIGNED_URL", "SEC_GCP_SIGNED_URL", "SEC_AZURE_SAS_TOKEN"],
  },
  sourceMaps: {
    family: "sourceMaps",
    canonicalKey: "sourceMaps",
    keyAliases: ["sourceMaps", "sourceMap", "sourcemap", "sourcemaps", "sourceMapRules"],
    topLevelFlag: "sourceMapRulesEnabled",
    disableAliases: ["sourceMaps", "source-maps", "sourcemap", "sourcemaps", "sourceMapRules"],
    ruleIds: [
      "SEC_SOURCEMAP_SOURCES_CONTENT_SECRET",
      "SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE",
      "SEC_SOURCEMAP_NO_SOURCES_CONTENT",
    ],
  },
  ideConfig: {
    family: "ideConfig",
    canonicalKey: "ideConfig",
    keyAliases: ["ideConfig", "ide", "vscode", "idea", "ideConfigRules"],
    topLevelFlag: "ideConfigRulesEnabled",
    disableAliases: ["ideConfig", "ide-config", "ideConfigRules", "vscode", "idea"],
    ruleIds: ["SEC_IDE_CONFIG_SECRET"],
  },
  logFiles: {
    family: "logFiles",
    canonicalKey: "logFiles",
    keyAliases: ["logFiles", "logFile", "logs", "logFileRules"],
    topLevelFlag: "logFileRulesEnabled",
    disableAliases: ["logFiles", "log-files", "logFile", "log-file", "logFileRules", "logs"],
    ruleIds: ["SEC_LOG_SECRET_EXPOSURE"],
  },
  iotEmbedded: {
    family: "iotEmbedded",
    canonicalKey: "iotEmbedded",
    keyAliases: ["iotEmbedded", "iot", "embedded", "iotRules", "iotEmbeddedRules"],
    topLevelFlag: "iotEmbeddedRulesEnabled",
    disableAliases: [
      "iotEmbedded",
      "iot-embedded",
      "iot",
      "embedded",
      "iotRules",
      "iotEmbeddedRules",
    ],
    ruleIds: ["SEC_IOT_WIFI_CREDENTIALS", "SEC_IOT_MQTT_CREDENTIALS", "SEC_IOT_HASS_SECRETS_YAML"],
  },
  dataScience: {
    family: "dataScience",
    canonicalKey: "dataScience",
    keyAliases: ["dataScience", "dataScienceRules", "kaggle", "wandb", "mlflow", "renviron"],
    topLevelFlag: "dataScienceRulesEnabled",
    disableAliases: [
      "dataScience",
      "data-science",
      "dataScienceRules",
      "kaggle",
      "wandb",
      "comet",
      "mlflow",
      "renviron",
    ],
    ruleIds: [
      "SEC_DS_KAGGLE_CREDENTIALS",
      "SEC_DS_WANDB_KEY",
      "SEC_DS_COMET_KEY",
      "SEC_DS_MLFLOW_CREDENTIALS",
      "SEC_DS_RENVIRON_SECRET",
    ],
  },
  legacyCredentials: {
    family: "legacyCredentials",
    canonicalKey: "legacyCredentials",
    keyAliases: ["legacyCredentials", "legacyCredential", "legacyCredentialRules"],
    topLevelFlag: "legacyCredentialRulesEnabled",
    disableAliases: [
      "legacyCredentials",
      "legacy-credentials",
      "legacyCredential",
      "legacyCredentialRules",
    ],
    ruleIds: [
      "SEC_LEGACY_MAIL_CREDENTIALS",
      "SEC_LEGACY_LDAP_BIND_PASSWORD",
      "SEC_LEGACY_FTP_URL_CREDENTIALS",
      "SEC_LEGACY_RSYNC_PASSWORD",
      "SEC_LEGACY_CURL_CREDENTIALS",
    ],
  },
  historyFiles: {
    family: "historyFiles",
    canonicalKey: "historyFiles",
    keyAliases: ["historyFiles", "historyFile", "shellHistory", "historyFileRules"],
    topLevelFlag: "historyFileRulesEnabled",
    disableAliases: [
      "historyFiles",
      "history-files",
      "historyFile",
      "history-file",
      "shellHistory",
      "historyFileRules",
    ],
    ruleIds: ["SEC_HISTORY_FILE_COMMITTED", "SEC_HISTORY_FILE_SECRET"],
  },
  webserver: {
    family: "webserver",
    canonicalKey: "webserver",
    keyAliases: ["webserver", "webServer", "webserverRules", "webServerRules", "nginx", "apache"],
    topLevelFlag: "webserverRulesEnabled",
    disableAliases: [
      "webserver",
      "web-server",
      "webServer",
      "webserver-rules",
      "webserverRules",
      "nginx",
      "apache",
    ],
    ruleIds: [
      "SEC_WEBSERVER_DIR_LISTING",
      "SEC_WEBSERVER_VERSION_DISCLOSURE",
      "SEC_WEBSERVER_OUTDATED_TLS",
      "SEC_WEBSERVER_WEAK_CIPHERS",
      "SEC_WEBSERVER_MISSING_HEADERS",
      "SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER",
    ],
  },
  grpc: {
    family: "grpc",
    canonicalKey: "grpc",
    keyAliases: ["grpc", "grpcRules"],
    topLevelFlag: "grpcRulesEnabled",
    disableAliases: ["grpc", "grpc-rules", "grpcRules"],
    ruleIds: [
      "SEC_GRPC_PLAINTEXT_CHANNEL",
      "SEC_GRPC_SERVER_NO_TLS",
      "SEC_GRPC_NO_AUTH_INTERCEPTOR",
    ],
  },
  dockerAuth: {
    family: "dockerAuth",
    canonicalKey: "dockerAuth",
    keyAliases: ["dockerAuth", "dockerAuthRules", "dockerConfig"],
    topLevelFlag: "dockerAuthRulesEnabled",
    disableAliases: ["docker-auth", "dockerAuth", "dockerAuthRules", "dockerconfigjson"],
    ruleIds: ["SEC_DOCKER_REGISTRY_AUTH_CONFIG"],
  },
  passwordManagers: {
    family: "passwordManagers",
    canonicalKey: "passwordManagers",
    keyAliases: ["passwordManagers", "passwordManager", "passwordManagerRules"],
    topLevelFlag: "passwordManagerRulesEnabled",
    disableAliases: [
      "password-managers",
      "passwordManagers",
      "passwordManager",
      "passwordManagerRules",
    ],
    ruleIds: [
      "SEC_KEEPASS_DATABASE_EXPORT",
      "SEC_BITWARDEN_VAULT_EXPORT",
      "SEC_ONEPASSWORD_VAULT_EXPORT",
    ],
  },
  mailArchives: {
    family: "mailArchives",
    canonicalKey: "mailArchives",
    keyAliases: ["mailArchives", "mailArchive", "mailArchiveRules"],
    topLevelFlag: "mailArchiveRulesEnabled",
    disableAliases: ["mail-archives", "mailArchives", "mailArchive", "mailArchiveRules"],
    ruleIds: ["SEC_MAIL_ARCHIVE_ARTIFACT", "SEC_MAIL_ARCHIVE_SECRET"],
  },
  userDumps: {
    family: "userDumps",
    canonicalKey: "userDumps",
    keyAliases: ["userDumps", "userDumpRules"],
    topLevelFlag: "userDumpRulesEnabled",
    disableAliases: ["user-dumps", "userDumps", "userDumpRules"],
    ruleIds: ["SEC_DUMP_SQL_PASSWORD_HASHES", "SEC_DUMP_CSV_PASSWORD_HASHES"],
  },
  frameworkConfig: {
    family: "frameworkConfig",
    canonicalKey: "frameworkConfig",
    keyAliases: ["frameworkConfig", "frameworkConfigRules"],
    topLevelFlag: "frameworkConfigRulesEnabled",
    disableAliases: ["framework-config", "frameworkConfig", "frameworkConfigRules"],
    ruleIds: [
      "SEC_FW_CONFIG_WEB_CONFIG",
      "SEC_FW_CONFIG_APPSETTINGS",
      "SEC_FW_CONFIG_SPRING_PROPERTIES",
    ],
  },
  socialGaming: {
    family: "socialGaming",
    canonicalKey: "socialGaming",
    keyAliases: ["socialGaming", "socialGamingRules", "socialSecrets"],
    topLevelFlag: "socialGamingRulesEnabled",
    disableAliases: ["social-gaming", "socialGaming", "socialGamingRules", "socialSecrets"],
    ruleIds: [
      "SEC_SOCIAL_FACEBOOK_APP_SECRET",
      "SEC_SOCIAL_X_API_CREDENTIALS",
      "SEC_SOCIAL_LINKEDIN_CLIENT_SECRET",
      "SEC_GAMING_TWITCH_CLIENT_SECRET",
      "SEC_GAMING_STEAM_API_KEY",
      "SEC_SOCIAL_DISCORD_CLIENT_SECRET",
    ],
  },
  frameworkSecrets: {
    family: "frameworkSecrets",
    canonicalKey: "frameworkSecrets",
    keyAliases: ["frameworkSecrets", "frameworkSecretRules", "appFrameworkSecrets"],
    topLevelFlag: "frameworkSecretRulesEnabled",
    disableAliases: [
      "framework-secrets",
      "frameworkSecrets",
      "frameworkSecretRules",
      "appFrameworkSecrets",
    ],
    ruleIds: [
      "SEC_FRAMEWORK_DJANGO_SECRET_KEY",
      "SEC_FRAMEWORK_RAILS_SECRET",
      "SEC_FRAMEWORK_LARAVEL_APP_KEY",
      "SEC_FRAMEWORK_WORDPRESS_SALTS",
    ],
  },
  credentialFiles: {
    family: "credentialFiles",
    canonicalKey: "credentialFiles",
    keyAliases: ["credentialFiles", "credentialFile", "credentialFileRules"],
    topLevelFlag: "credentialFileRulesEnabled",
    disableAliases: [
      "credential-files",
      "credentialFiles",
      "credentialFile",
      "credentialFileRules",
    ],
    ruleIds: [
      "SEC_APPLE_P8_PRIVATE_KEY",
      "SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE",
      "SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT",
    ],
  },
  dnsCdn: {
    family: "dnsCdn",
    canonicalKey: "dnsCdn",
    keyAliases: ["dnsCdn", "dnsCdnRules", "dns", "cdn"],
    topLevelFlag: "dnsCdnRulesEnabled",
    disableAliases: ["dns-cdn", "dnsCdn", "dnsCdnRules", "dns", "cdn"],
    ruleIds: [
      "SEC_DNS_CLOUDFLARE_TOKEN",
      "SEC_DNS_GODADDY_KEY",
      "SEC_DNS_NAMECHEAP_KEY",
      "SEC_CDN_FASTLY_TOKEN",
      "SEC_CDN_AKAMAI_EDGEGRID",
    ],
  },
  brokerSearch: {
    family: "brokerSearch",
    canonicalKey: "brokerSearch",
    keyAliases: ["brokerSearch", "brokerSearchRules", "brokers", "searchEngines"],
    topLevelFlag: "brokerSearchRulesEnabled",
    disableAliases: [
      "broker-search",
      "brokerSearch",
      "brokerSearchRules",
      "brokers",
      "searchEngines",
    ],
    ruleIds: [
      "SEC_BROKER_AMQP_CREDENTIALS",
      "SEC_BROKER_NATS_CREDENTIALS",
      "SEC_SEARCH_MEILISEARCH_KEY",
      "SEC_SEARCH_TYPESENSE_KEY",
    ],
  },
  authCmsSecrets: {
    family: "authCmsSecrets",
    canonicalKey: "authCmsSecrets",
    keyAliases: ["authCmsSecrets", "authCmsSecret", "authCmsSecretRules", "authCms"],
    topLevelFlag: "authCmsSecretRulesEnabled",
    disableAliases: [
      "auth-cms-secrets",
      "authCmsSecrets",
      "authCmsSecretRules",
      "auth-cms",
      "authCms",
    ],
    ruleIds: [
      "SEC_AUTH_CLERK_SECRET_KEY",
      "SEC_AUTH_COGNITO_CLIENT_SECRET",
      "SEC_AUTH_KEYCLOAK_CLIENT_SECRET",
      "SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN",
      "SEC_CMS_SANITY_TOKEN",
      "SEC_CMS_STRAPI_API_TOKEN",
    ],
  },
  cryptoExchanges: {
    family: "cryptoExchanges",
    canonicalKey: "cryptoExchanges",
    keyAliases: ["cryptoExchanges", "cryptoExchange", "cryptoExchangeRules", "exchanges"],
    topLevelFlag: "cryptoExchangeRulesEnabled",
    disableAliases: [
      "crypto-exchanges",
      "crypto-exchange",
      "cryptoExchanges",
      "cryptoExchange",
      "cryptoExchangeRules",
    ],
    ruleIds: [
      "SEC_EXCHANGE_BINANCE_CREDENTIALS",
      "SEC_EXCHANGE_COINBASE_CREDENTIALS",
      "SEC_EXCHANGE_KRAKEN_CREDENTIALS",
    ],
  },
  massAssignment: {
    family: "massAssignment",
    canonicalKey: "massAssignment",
    keyAliases: ["massAssignment", "massAssignmentRules"],
    topLevelFlag: "massAssignmentRulesEnabled",
    disableAliases: ["mass-assignment", "massAssignment", "cwe-915"],
    ruleIds: ["SEC_MASS_ASSIGNMENT_NODE", "SEC_MASS_ASSIGNMENT_PYTHON"],
  },
  missingAuthRoute: {
    family: "missingAuthRoute",
    canonicalKey: "missingAuthRoute",
    keyAliases: ["missingAuthRoute", "missingAuthRouteRules", "unauthenticatedRoutes"],
    topLevelFlag: "missingAuthRouteRulesEnabled",
    disableAliases: ["missing-auth-route", "missingAuthRoute", "missing-auth-routes", "cwe-862"],
    ruleIds: ["SEC_ROUTE_MISSING_AUTH_NODE", "SEC_ROUTE_MISSING_AUTH_PYTHON"],
  },
  websocket: {
    family: "websocket",
    canonicalKey: "websocket",
    keyAliases: ["websocket", "websocketRules", "websockets"],
    topLevelFlag: "websocketRulesEnabled",
    disableAliases: ["websocket", "websockets", "websocket-security", "cswsh"],
    ruleIds: ["SEC_WS_NODE_NO_ORIGIN_OR_AUTH", "SEC_WS_PYTHON_NO_ORIGIN_OR_AUTH"],
  },
  androidManifest: {
    family: "androidManifest",
    canonicalKey: "androidManifest",
    keyAliases: ["androidManifest", "androidManifestRules", "manifest"],
    topLevelFlag: "androidManifestRulesEnabled",
    disableAliases: ["android-manifest", "androidManifest", "androidManifestRules"],
    ruleIds: [
      "SEC_ANDROID_MANIFEST_DEBUGGABLE",
      "SEC_ANDROID_MANIFEST_ALLOW_BACKUP",
      "SEC_ANDROID_MANIFEST_CLEARTEXT_TRAFFIC",
      "SEC_ANDROID_MANIFEST_EXPORTED_COMPONENT",
    ],
  },
  dependencyConfusion: {
    family: "dependencyConfusion",
    canonicalKey: "dependencyConfusion",
    keyAliases: [
      "dependencyConfusion",
      "dependencyConfusionRules",
      "packageRegistries",
      "registryConfusion",
    ],
    topLevelFlag: "dependencyConfusionRulesEnabled",
    disableAliases: [
      "dependency-confusion",
      "dependencyConfusion",
      "dependencyConfusionRules",
      "package-registries",
      "packageRegistries",
    ],
    ruleIds: [
      "SEC_DEP_PIP_EXTRA_INDEX_URL",
      "SEC_DEP_NPM_SCOPED_NO_REGISTRY_MAPPING",
      "SEC_DEP_UNSCOPED_PRIVATE_REGISTRY",
    ],
  },
  helperContext: {
    family: "helperContext",
    canonicalKey: "helperContext",
    keyAliases: ["helperContext", "helperContextRules"],
    topLevelFlag: "helperContextRulesEnabled",
    disableAliases: ["helper-context", "helperContext", "helperContextRules"],
    ruleIds: [
      "SEC_HELPER_CMD_INJECTION",
      "SEC_HELPER_SQL_INJECTION",
      "SEC_HELPER_XSS",
      "SEC_HELPER_CODE_INJECTION",
    ],
  },
  ansibleServerless: {
    family: "ansibleServerless",
    canonicalKey: "ansibleServerless",
    keyAliases: ["ansibleServerless", "ansible", "serverless", "ansibleServerlessRules"],
    topLevelFlag: "ansibleServerlessRulesEnabled",
    disableAliases: ["ansible-serverless", "ansibleServerless", "ansible", "serverless"],
    ruleIds: [
      "SEC_ANSIBLE_UNENCRYPTED_SECRET",
      "SEC_ANSIBLE_MISSING_NO_LOG",
      "SEC_ANSIBLE_DISABLED_CERT_VALIDATION",
      "SEC_SERVERLESS_WILDCARD_IAM",
      "SEC_SERVERLESS_ENVIRONMENT_SECRET",
    ],
  },
  apiCollectionHar: {
    family: "apiCollectionHar",
    canonicalKey: "apiCollectionHar",
    keyAliases: ["apiCollectionHar", "apiCollectionHarRules"],
    topLevelFlag: "apiCollectionHarRulesEnabled",
    disableAliases: ["apiCollectionHar", "api-collection-har", "postman", "har"],
    ruleIds: [
      "SEC_POSTMAN_COLLECTION_CREDENTIAL",
      "SEC_POSTMAN_ENV_SECRET",
      "SEC_HAR_CREDENTIAL_OR_COOKIE",
    ],
  },
  azureIac: {
    family: "azureIac",
    canonicalKey: "azureIac",
    keyAliases: ["azureIac", "azureIacRules"],
    topLevelFlag: "azureIacRulesEnabled",
    disableAliases: ["azure-iac", "azureIac", "azure_iac"],
    ruleIds: [
      "SEC_AZURE_STORAGE_PUBLIC_BLOB",
      "SEC_AZURE_INSECURE_HTTP",
      "SEC_AZURE_TLS_MIN_VERSION",
      "SEC_AZURE_PLAINTEXT_SECRET_PARAM",
    ],
  },
  ciPipelines: {
    family: "ciPipelines",
    canonicalKey: "ciPipelines",
    keyAliases: ["ciPipelines", "ciPipelineRules"],
    topLevelFlag: "ciPipelineRulesEnabled",
    disableAliases: ["ci-pipelines", "ciPipelines", "ci-pipeline", "ciPipeline"],
    ruleIds: [
      "SEC_CI_PLAINTEXT_CREDENTIAL",
      "SEC_CI_EMBEDDED_TOKEN_SCRIPT",
      "SEC_CI_UNSAFE_PIPE_TO_SHELL",
    ],
  },
  clientEnv: {
    family: "clientEnv",
    canonicalKey: "clientEnv",
    keyAliases: ["clientEnv", "clientEnvRules"],
    topLevelFlag: "clientEnvRulesEnabled",
    disableAliases: ["client-env", "clientEnv", "clientEnvRules"],
    ruleIds: ["SEC_CLIENT_EXPOSED_SECRET_ENV"],
  },
  frontendSecurity: {
    family: "frontendSecurity",
    canonicalKey: "frontendSecurity",
    keyAliases: ["frontendSecurity", "frontend", "frontendSecurityRules"],
    topLevelFlag: "frontendSecurityRulesEnabled",
    disableAliases: ["frontend", "frontend-security", "frontendSecurity"],
    ruleIds: [
      "SEC_FE_WEB_STORAGE_TOKEN",
      "SEC_FE_POSTMESSAGE_WILDCARD_ORIGIN",
      "SEC_FE_POSTMESSAGE_MISSING_ORIGIN_CHECK",
      "SEC_FE_TARGET_BLANK_NOOPENER",
    ],
  },
  graphql: {
    family: "graphql",
    canonicalKey: "graphql",
    keyAliases: ["graphql", "graphqlRules"],
    topLevelFlag: "graphqlRulesEnabled",
    disableAliases: ["graphql", "graphqlRules", "graphql-rules"],
    ruleIds: ["SEC_GRAPHQL_INTROSPECTION_ENABLED", "SEC_GRAPHQL_NO_DEPTH_OR_COST_LIMIT"],
  },
  mobileConfig: {
    family: "mobileConfig",
    canonicalKey: "mobileConfig",
    keyAliases: ["mobileConfig", "mobile", "mobileConfigRules"],
    topLevelFlag: "mobileConfigRulesEnabled",
    disableAliases: ["mobile-config", "mobileConfig", "mobile"],
    ruleIds: [
      "SEC_MOBILE_SERVICE_ACCOUNT_CREDENTIAL",
      "SEC_MOBILE_SIGNING_OR_PRIVATE_KEY",
      "SEC_MOBILE_PUBLIC_CLIENT_IDENTIFIER",
      "SEC_MOBILE_IOS_ATS_ARBITRARY_LOADS",
      "SEC_MOBILE_IOS_ATS_INSECURE_HTTP_DOMAIN",
      "SEC_MOBILE_IOS_ATS_LOCAL_NETWORKING",
    ],
  },
  notebook: {
    family: "notebook",
    canonicalKey: "notebook",
    keyAliases: ["notebook", "notebooks", "notebookRules"],
    topLevelFlag: "notebookRulesEnabled",
    disableAliases: ["notebook", "notebooks", "ipynb"],
    ruleIds: ["SEC_NOTEBOOK_CELL_SECRET", "SEC_NOTEBOOK_OUTPUT_SECRET"],
  },
  pii: {
    family: "pii",
    canonicalKey: "pii",
    keyAliases: ["pii", "privacy", "piiRules"],
    topLevelFlag: "piiRulesEnabled",
    disableAliases: ["pii", "privacy", "piiRules", "pii-rules"],
    ruleIds: ["SEC_PII_PAYMENT_CARD", "SEC_PII_AADHAAR", "SEC_PII_US_SSN"],
  },
  submodule: {
    family: "submodule",
    canonicalKey: "submodule",
    keyAliases: ["submodule", "submodules", "submoduleRules"],
    topLevelFlag: "submoduleRulesEnabled",
    disableAliases: ["submodule", "submodules"],
    ruleIds: [
      "SEC_SUBMODULE_ADDED",
      "SEC_SUBMODULE_URL_CHANGED",
      "SEC_SUBMODULE_EMBEDDED_CREDENTIALS",
      "SEC_SUBMODULE_NON_HTTPS_URL",
      "SEC_SUBMODULE_UNTRUSTED_HOST",
      "SEC_SUBMODULE_GITLINK_MODIFIED",
    ],
  },
};

export interface RuleConfigWarning {
  kind: "unknown_rule_id" | "unknown_rule_key";
  input: string;
  location: string;
  suggestion?: string;
  message: string;
}

export interface RuleDisableConfigResult {
  familyEnabled: Partial<Record<RuleFamilyKey, boolean>>;
  disabledRules: string[];
  rawFamilyValues: Partial<Record<RuleFamilyKey, unknown>>;
  warnings: RuleConfigWarning[];
  deprecatedShapesUsed: string[];
}

export interface RuleDisableFilter {
  readonly familyDisabled: boolean;
  isRuleDisabled(ruleId: string): boolean;
}

/** Reserved non-family keys accepted inside the `rules` block. */
const KNOWN_RULES_RESERVED_KEYS = new Set([
  "disabled",
  "disabledRules",
  "presets",
  "licenses",
  "commitEmail",
]);

/** Non-rule `*Enabled` top-level / `gate` flags allowed in `.secureflow.json`. */
const KNOWN_NON_RULE_ENABLED_FLAGS = new Set([
  "skipLabelEnabled",
  "skipDrafts",
  "verifyCritical",
  "verifyCriticalFindings",
  "postMergeScan",
  "commitEmailCheckEnabled",
]);

const ALL_KNOWN_RULE_IDS: readonly string[] = Object.values(RULE_FAMILY_SPECS).flatMap(
  (spec) => spec.ruleIds,
);

const KNOWN_RULE_ID_UPPER_MAP = new Map<string, string>(
  ALL_KNOWN_RULE_IDS.map((id) => [id.toUpperCase(), id]),
);

const KNOWN_DISABLE_TOKEN_LOWER_SET = new Set<string>(
  Object.values(RULE_FAMILY_SPECS).flatMap((spec) => [
    ...spec.ruleIds.map((id) => id.toLowerCase()),
    ...spec.disableAliases.map((a) => a.toLowerCase()),
  ]),
);

const KNOWN_RULES_OBJECT_KEYS = new Set<string>([
  ...KNOWN_RULES_RESERVED_KEYS,
  ...Object.values(RULE_FAMILY_SPECS).flatMap((spec) => spec.keyAliases),
]);

const KNOWN_TOP_LEVEL_RULE_FLAGS = new Set<string>(
  Object.values(RULE_FAMILY_SPECS).map((spec) => spec.topLevelFlag),
);

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[] = Array.from({ length: n + 1 }, (_, j) => j);

  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      if (a[i - 1] === b[j - 1]) {
        dp[j] = prev;
      } else {
        dp[j] = 1 + Math.min(prev, dp[j], dp[j - 1]);
      }
      prev = temp;
    }
  }
  return dp[n];
}

function findClosestMatch(input: string, candidates: readonly string[]): string | undefined {
  const needle = input.trim().toLowerCase();
  if (!needle || candidates.length === 0) return undefined;

  let best: string | undefined;
  let bestDist = Infinity;
  const maxAllowed = Math.max(2, Math.floor(needle.length * 0.45));

  for (const candidate of candidates) {
    const dist = levenshtein(needle, candidate.toLowerCase());
    if (dist <= maxAllowed && dist < bestDist) {
      bestDist = dist;
      best = candidate;
    }
  }

  return best;
}

function asPlainObject(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

/**
 * Shared parser for all deterministic rule disable configurations across:
 * 1. Canonical `rules.disabledRules: [...]` (also `rules.disabled`, root/gate `disabledRules`)
 * 2. Deprecated `rules.<familyOrRuleId>: false`
 * 3. Deprecated top-level `<family>RulesEnabled: false`
 * 4. Deprecated `rules.<family>.enabled: false`
 *
 * Also validates supplied rule IDs and keys and collects actionable warnings for typos.
 */
export function parseRuleDisableConfig(
  root: Record<string, unknown>,
  gateObj: Record<string, unknown>,
  rawRulesObj?: Record<string, unknown>,
): RuleDisableConfigResult {
  const familyEnabled: Partial<Record<RuleFamilyKey, boolean>> = {};
  const rawFamilyValues: Partial<Record<RuleFamilyKey, unknown>> = {};
  const disabledRulesSet = new Set<string>();
  const warnings: RuleConfigWarning[] = [];
  const deprecatedShapes = new Set<string>();
  const seenWarningKeys = new Set<string>();

  const pushWarning = (warning: RuleConfigWarning) => {
    const dedupKey = `${warning.kind}:${warning.location}:${warning.input}`;
    if (seenWarningKeys.has(dedupKey)) return;
    seenWarningKeys.add(dedupKey);
    warnings.push(warning);
  };

  const collectDisabledEntries = (arr: unknown, location: string) => {
    if (!Array.isArray(arr)) return;
    for (const item of arr) {
      if (typeof item !== "string") continue;
      const trimmed = item.trim();
      if (!trimmed) continue;
      disabledRulesSet.add(trimmed);

      const lower = trimmed.toLowerCase();
      const upper = trimmed.toUpperCase();
      if (!KNOWN_RULE_ID_UPPER_MAP.has(upper) && !KNOWN_DISABLE_TOKEN_LOWER_SET.has(lower)) {
        const candidates = [
          ...ALL_KNOWN_RULE_IDS,
          ...Object.values(RULE_FAMILY_SPECS).flatMap((s) => s.disableAliases),
        ];
        const suggestion = findClosestMatch(trimmed, candidates);
        const hint = suggestion ? ` Did you mean \`${suggestion}\`?` : "";
        pushWarning({
          kind: "unknown_rule_id",
          input: trimmed,
          location,
          ...(suggestion ? { suggestion } : {}),
          message: `Unknown rule ID \`${trimmed}\` in \`${location}\`.${hint} Use \`rules.disabledRules\` with a valid rule ID (see \`docs/rules.md\`).`,
        });
      }
    }
  };

  if (root.disabledRules !== undefined) {
    deprecatedShapes.add("disabledRules");
    collectDisabledEntries(root.disabledRules, "disabledRules");
  }
  if (gateObj.disabledRules !== undefined) {
    deprecatedShapes.add("gate.disabledRules");
    collectDisabledEntries(gateObj.disabledRules, "gate.disabledRules");
  }
  if (rawRulesObj?.disabled !== undefined) {
    deprecatedShapes.add("rules.disabled");
    collectDisabledEntries(rawRulesObj.disabled, "rules.disabled");
  }
  if (rawRulesObj?.disabledRules !== undefined) {
    collectDisabledEntries(rawRulesObj.disabledRules, "rules.disabledRules");
  }

  for (const spec of Object.values(RULE_FAMILY_SPECS)) {
    const candidates: Array<{ value: unknown; fromRulesBlock: boolean }> = [];
    for (const alias of spec.keyAliases) {
      if (root[alias] !== undefined) candidates.push({ value: root[alias], fromRulesBlock: false });
      if (gateObj[alias] !== undefined)
        candidates.push({ value: gateObj[alias], fromRulesBlock: false });
      if (rawRulesObj && rawRulesObj[alias] !== undefined) {
        candidates.push({ value: rawRulesObj[alias], fromRulesBlock: true });
      }
    }

    const firstVal = candidates[candidates.length - 1]?.value;
    if (firstVal !== undefined) {
      rawFamilyValues[spec.family] = firstVal;
    }

    let resolvedEnabled: boolean | undefined;

    for (const candidate of candidates) {
      if (typeof candidate.value === "boolean") {
        resolvedEnabled = candidate.value;
        if (candidate.value === false) {
          deprecatedShapes.add(`rules.${spec.canonicalKey}: false`);
        }
      } else {
        const obj = asPlainObject(candidate.value);
        if (obj) {
          if (typeof obj.enabled === "boolean") {
            resolvedEnabled = obj.enabled;
            if (obj.enabled === false) {
              deprecatedShapes.add(`rules.${spec.canonicalKey}.enabled: false`);
            }
          }
          if (obj.disabled !== undefined) {
            deprecatedShapes.add(`rules.${spec.canonicalKey}.disabled`);
            collectDisabledEntries(obj.disabled, `rules.${spec.canonicalKey}.disabled`);
          }
          if (obj.disabledRules !== undefined) {
            deprecatedShapes.add(`rules.${spec.canonicalKey}.disabledRules`);
            collectDisabledEntries(obj.disabledRules, `rules.${spec.canonicalKey}.disabledRules`);
          }
        }
      }
    }

    const rawTopLevel = root[spec.topLevelFlag] ?? gateObj[spec.topLevelFlag];
    if (typeof rawTopLevel === "boolean") {
      if (rawTopLevel === false) {
        resolvedEnabled = false;
        deprecatedShapes.add(`${spec.topLevelFlag}: false`);
      } else if (resolvedEnabled === undefined) {
        resolvedEnabled = rawTopLevel;
      }
    }

    if (resolvedEnabled !== undefined) {
      familyEnabled[spec.family] = resolvedEnabled;
    }
  }

  // Handle `rules.<RULE_ID>: false` and catch unrecognized keys inside `rules`.
  if (rawRulesObj) {
    for (const [key, val] of Object.entries(rawRulesObj)) {
      if (KNOWN_RULES_OBJECT_KEYS.has(key)) {
        continue;
      }

      const canonicalRuleId = KNOWN_RULE_ID_UPPER_MAP.get(key.trim().toUpperCase());
      if (canonicalRuleId) {
        if (val === false) {
          disabledRulesSet.add(canonicalRuleId);
          deprecatedShapes.add(`rules.${canonicalRuleId}: false`);
        }
        continue;
      }

      // Unknown key inside `rules`
      const suggestion = findClosestMatch(key, [
        ...Object.values(RULE_FAMILY_SPECS).map((s) => s.canonicalKey),
        ...ALL_KNOWN_RULE_IDS,
      ]);
      const hint = suggestion ? ` Did you mean \`${suggestion}\`?` : "";
      pushWarning({
        kind: "unknown_rule_key",
        input: key,
        location: `rules.${key}`,
        ...(suggestion ? { suggestion } : {}),
        message: `Unknown key \`rules.${key}\` in configuration.${hint} Use \`rules.disabledRules: ["RULE_ID"]\` to disable rules.`,
      });
    }
  }

  // Catch misspelled top-level `*RulesEnabled` or `*RuleEnabled` flags in root / gate.
  const checkTopLevelFlags = (obj: Record<string, unknown>, prefix: string) => {
    for (const key of Object.keys(obj)) {
      if (KNOWN_TOP_LEVEL_RULE_FLAGS.has(key) || KNOWN_NON_RULE_ENABLED_FLAGS.has(key)) {
        continue;
      }
      if (/rules?enabled$/i.test(key)) {
        const location = prefix ? `${prefix}.${key}` : key;
        const suggestion = findClosestMatch(key, Array.from(KNOWN_TOP_LEVEL_RULE_FLAGS));
        const hint = suggestion ? ` Did you mean \`${suggestion}\`?` : "";
        pushWarning({
          kind: "unknown_rule_key",
          input: key,
          location,
          ...(suggestion ? { suggestion } : {}),
          message: `Unknown rule toggle \`${location}\` in configuration.${hint} Prefer \`rules.disabledRules: ["RULE_ID"]\`.`,
        });
      }
    }
  };
  checkTopLevelFlags(root, "");
  if (gateObj !== root) {
    checkTopLevelFlags(gateObj, "gate");
  }

  return {
    familyEnabled,
    disabledRules: Array.from(disabledRulesSet),
    rawFamilyValues,
    warnings,
    deprecatedShapesUsed: Array.from(deprecatedShapes),
  };
}

/**
 * Shared option resolver used by `gate-config.ts` and `scanEngine.ts` to read
 * resolved `{ enabled, disabledRules }` for any rule family.
 */
export function resolveRuleFamilyOptions(
  config: Record<string, unknown> | null | undefined,
  family: RuleFamilyKey,
): { enabled: boolean; disabledRules: string[] } {
  if (!config) {
    return { enabled: true, disabledRules: [] };
  }

  const spec = RULE_FAMILY_SPECS[family];
  const disabledRules = Array.isArray(config.disabledRules)
    ? config.disabledRules.filter((x): x is string => typeof x === "string")
    : [];

  const topLevelEnabled = config[spec.topLevelFlag] !== false;
  const filter = createRuleDisableFilter({ enabled: topLevelEnabled, disabledRules }, family);

  return {
    enabled: !filter.familyDisabled,
    disabledRules,
  };
}

/**
 * Shared runtime rule-disable filter used directly inside every deterministic
 * rule module (`src/lib/rules/*-rules.ts`), replacing duplicated per-file
 * `disabledRules` / `enabled` parsing.
 */
export function createRuleDisableFilter(
  options: { enabled?: boolean; disabledRules?: readonly string[] } | undefined,
  family: RuleFamilyKey,
): RuleDisableFilter {
  if (options?.enabled === false) {
    return {
      familyDisabled: true,
      isRuleDisabled: () => true,
    };
  }

  const rawEntries = options?.disabledRules ?? [];
  if (rawEntries.length === 0) {
    return {
      familyDisabled: false,
      isRuleDisabled: () => false,
    };
  }

  const spec = RULE_FAMILY_SPECS[family];
  const exactSet = new Set<string>();
  const lowerSet = new Set<string>();

  for (const entry of rawEntries) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    exactSet.add(trimmed);
    lowerSet.add(trimmed.toLowerCase());
  }

  const familyDisabled =
    spec.disableAliases.some((alias) => lowerSet.has(alias.toLowerCase())) ||
    (spec.ruleIds.length > 0 &&
      spec.ruleIds.every((id) => exactSet.has(id) || lowerSet.has(id.toLowerCase())));

  return {
    familyDisabled,
    isRuleDisabled: (ruleId: string) => {
      if (familyDisabled) return true;
      const trimmed = ruleId.trim();
      return exactSet.has(trimmed) || lowerSet.has(trimmed.toLowerCase());
    },
  };
}

/**
 * Formats unknown rule ID / key warnings for GitHub PR summary comments.
 */
export function formatRuleConfigWarningsSection(warnings: readonly RuleConfigWarning[]): string {
  if (!warnings || warnings.length === 0) return "";
  const lines = warnings.map((w) => `- ⚠️ ${w.message}`);
  return [`### ⚠️ Unknown Rule Configuration Keys or IDs (${warnings.length})`, "", ...lines].join(
    "\n",
  );
}

/**
 * Formats unknown rule ID / key warnings for GitHub Check Run notices.
 */
export function formatRuleConfigWarningsNotice(
  warnings: readonly RuleConfigWarning[],
): string | undefined {
  if (!warnings || warnings.length === 0) return undefined;
  return [
    `⚠️ ${warnings.length} unknown rule configuration key(s) or ID(s) detected:`,
    ...warnings.map((w) => `- ${w.message}`),
  ].join("\n");
}

/**
 * Audits configured enabled/disabled rule overrides for contradictory flags
 * and unknown rule IDs.
 */
export function auditRuleConfigOverrides(input: {
  enabledRuleIds?: readonly string[];
  disabledRuleIds?: readonly string[];
  knownRuleIds?: ReadonlySet<string> | readonly string[];
}): RuleOverrideAuditResult {
  return auditRuleDisableConflicts(input);
}

export function auditProtectedRuleDisableDirectives(
  directives: readonly RuleDisableDirective[],
  criticalRuleIds: ReadonlySet<string> | readonly string[],
  options: { requireReason?: boolean; nowMs?: number } = {},
): RuleDisableAuditReport {
  return auditRuleDisableDirectives(directives, criticalRuleIds, options);
}
