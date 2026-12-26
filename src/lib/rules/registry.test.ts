import { describe, expect, it } from "vitest";
import {
  DETERMINISTIC_RULE_REGISTRY,
  NO_CWE_VALUE,
  RULE_REGISTRY_BY_ID,
  validateRuleRegistry,
} from "@/lib/rules/registry";
import { CLOUD_PROVIDER_RULE_IDS } from "@/lib/rules/cloud-provider-rules";
import { CORS_COOKIE_RULE_IDS } from "@/lib/rules/cors-cookie-rules";
import { DATA_PLATFORM_RULE_IDS } from "@/lib/rules/data-platform-rules";
import { DEFAULT_CREDENTIAL_RULE_IDS } from "@/lib/rules/default-credential-rules";
import { DOCKER_AUTH_RULE_IDS } from "@/lib/rules/docker-auth-rules";
import { XXE_RULE_IDS } from "@/lib/rules/xxe-rules";
import { SSTI_RULE_IDS } from "@/lib/rules/ssti-rules";
import { MASS_ASSIGNMENT_RULE_IDS } from "@/lib/rules/mass-assignment-rules";
import { MISSING_AUTH_ROUTE_RULE_IDS } from "@/lib/rules/missing-auth-route-rules";
import { FILE_UPLOAD_RULE_IDS } from "@/lib/rules/file-upload-rules";
import { WEBSOCKET_RULE_IDS } from "@/lib/rules/websocket-security-rules";
import { ANDROID_MANIFEST_RULE_IDS } from "@/lib/rules/android-manifest-rules";
import { DEPENDENCY_CONFUSION_RULE_IDS } from "@/lib/rules/dependency-confusion-rules";
import { DEPENDENCY_RULE_IDS } from "@/lib/rules/dependency-rules";
import { ERROR_STACK_DEBUG_RULE_IDS } from "@/lib/rules/error-stack-debug-rules";
import { IAC_RULE_IDS } from "@/lib/rules/iac-rules";
import { JWT_RULE_IDS } from "@/lib/rules/jwt-rules";
import { LICENSE_RULE_IDS } from "@/lib/rules/license-rules";
import { MAIL_ARCHIVE_RULE_IDS } from "@/lib/rules/mail-archive-rules";
import { OBFUSCATION_RULE_IDS } from "@/lib/rules/obfuscation-rules";
import { PASSWORD_MANAGER_RULE_IDS } from "@/lib/rules/password-manager-rules";
import { OPEN_REDIRECT_RULE_IDS } from "@/lib/rules/open-redirect-rules";
import { OUTBOUND_RULE_IDS } from "@/lib/rules/outbound-rules";
import { PATH_TRAVERSAL_RULE_IDS } from "@/lib/rules/path-traversal-rules";
import { PATTERN_RULE_IDS } from "@/lib/rules/pattern-rules";
import { PAYMENT_GATEWAY_RULE_IDS } from "@/lib/rules/payment-gateway-rules";
import { USER_DUMP_RULE_IDS } from "@/lib/rules/user-dump-rules";
import { FRAMEWORK_CONFIG_RULE_IDS } from "@/lib/rules/framework-config-rules";
import { SOCIAL_GAMING_RULE_IDS } from "@/lib/rules/social-gaming-secrets-rules";
import { FRAMEWORK_SECRET_RULE_IDS } from "@/lib/rules/framework-secrets-rules";
import { CREDENTIAL_FILE_RULE_IDS } from "@/lib/rules/credential-file-rules";
import { DNS_CDN_RULE_IDS } from "@/lib/rules/dns-cdn-rules";
import { BROKER_SEARCH_RULE_IDS } from "@/lib/rules/broker-search-rules";
import { AUTH_CMS_SECRET_RULE_IDS } from "@/lib/rules/auth-cms-secrets-rules";
import { CRYPTO_EXCHANGE_RULE_IDS } from "@/lib/rules/crypto-exchange-rules";
import { PROTOTYPE_POLLUTION_RULE_IDS } from "@/lib/rules/prototype-pollution-rules";
import { REDOS_RULE_IDS } from "@/lib/rules/redos-rules";
import { SAAS_TOKEN_RULE_IDS } from "@/lib/rules/saas-token-rules";
import { SENSITIVE_FILE_RULE_IDS } from "@/lib/rules/sensitive-file-rules";
import { SSRF_RULE_IDS } from "@/lib/rules/ssrf-rules";
import { UNICODE_RULE_IDS } from "@/lib/rules/unicode-rules";
import { WEAK_CRYPTO_RULE_IDS } from "@/lib/rules/weak-crypto-rules";
import { RULE_IDS as WORKFLOW_SERVER_RULE_IDS } from "@/lib/rules/workflow-rules";
import { WORKFLOW_RULE_IDS as WORKFLOW_CLI_RULE_IDS } from "../../../packages/cli/src/workflow-rules";
import { QNX_BUILD_RULES } from "../../../packages/cli/src/qnx-build-rules";
import { QNX_RULES } from "../../../packages/cli/src/qnx-ddk-rules";

describe("Canonical Deterministic Rule Registry completeness (#2908)", () => {
  it("passes schema and metadata validation for every registered rule", () => {
    const validation = validateRuleRegistry(DETERMINISTIC_RULE_REGISTRY);
    expect(validation.errors).toEqual([]);
    expect(validation.valid).toBe(true);
  });

  it("registers every deterministic rule exported by server rule modules and CLI rule modules", () => {
    const allExportedIds = new Set<string>([
      ...Object.values(CLOUD_PROVIDER_RULE_IDS),
      ...Object.values(CORS_COOKIE_RULE_IDS),
      ...Object.values(DATA_PLATFORM_RULE_IDS),
      ...Object.values(DEFAULT_CREDENTIAL_RULE_IDS),
      ...Object.values(DOCKER_AUTH_RULE_IDS),
      ...Object.values(XXE_RULE_IDS),
      ...Object.values(SSTI_RULE_IDS),
      ...Object.values(MASS_ASSIGNMENT_RULE_IDS),
      ...Object.values(MISSING_AUTH_ROUTE_RULE_IDS),
      ...Object.values(FILE_UPLOAD_RULE_IDS),
      ...Object.values(WEBSOCKET_RULE_IDS),
      ...Object.values(ANDROID_MANIFEST_RULE_IDS),
      ...Object.values(DEPENDENCY_CONFUSION_RULE_IDS),
      ...Object.values(DEPENDENCY_RULE_IDS),
      ...Object.values(ERROR_STACK_DEBUG_RULE_IDS),
      ...Object.values(IAC_RULE_IDS),
      ...Object.values(JWT_RULE_IDS),
      ...Object.values(LICENSE_RULE_IDS),
      ...Object.values(MAIL_ARCHIVE_RULE_IDS),
      ...Object.values(OBFUSCATION_RULE_IDS),
      ...Object.values(PASSWORD_MANAGER_RULE_IDS),
      ...Object.values(OPEN_REDIRECT_RULE_IDS),
      ...Object.values(OUTBOUND_RULE_IDS),
      ...Object.values(PATH_TRAVERSAL_RULE_IDS),
      ...Object.values(PATTERN_RULE_IDS),
      ...Object.values(PAYMENT_GATEWAY_RULE_IDS),
      ...Object.values(USER_DUMP_RULE_IDS),
      ...Object.values(FRAMEWORK_CONFIG_RULE_IDS),
      ...Object.values(SOCIAL_GAMING_RULE_IDS),
      ...Object.values(FRAMEWORK_SECRET_RULE_IDS),
      ...Object.values(CREDENTIAL_FILE_RULE_IDS),
      ...Object.values(DNS_CDN_RULE_IDS),
      ...Object.values(BROKER_SEARCH_RULE_IDS),
      ...Object.values(AUTH_CMS_SECRET_RULE_IDS),
      ...Object.values(CRYPTO_EXCHANGE_RULE_IDS),
      ...Object.values(PROTOTYPE_POLLUTION_RULE_IDS),
      ...Object.values(REDOS_RULE_IDS),
      ...Object.values(SAAS_TOKEN_RULE_IDS),
      ...Object.values(SENSITIVE_FILE_RULE_IDS),
      ...Object.values(SSRF_RULE_IDS),
      ...Object.values(UNICODE_RULE_IDS),
      ...Object.values(WEAK_CRYPTO_RULE_IDS),
      ...Object.values(WORKFLOW_SERVER_RULE_IDS),
      ...Object.values(WORKFLOW_CLI_RULE_IDS),
      ...Object.values(QNX_BUILD_RULES).map((rule) => rule.id),
      ...Object.values(QNX_RULES).map((rule) => rule.id),
    ]);

    const missingIds = [...allExportedIds].filter((id) => !RULE_REGISTRY_BY_ID.has(id));
    expect(missingIds).toEqual([]);

    for (const id of allExportedIds) {
      const entry = RULE_REGISTRY_BY_ID.get(id);
      expect(entry, `Missing registry entry for ${id}`).toBeDefined();
      expect(entry!.id).toBe(id);
      expect(entry!.name.trim().length).toBeGreaterThan(0);
      expect(entry!.family.trim().length).toBeGreaterThan(0);
      expect(entry!.cwe === NO_CWE_VALUE || /^CWE-\d+$/.test(entry!.cwe)).toBe(true);
      expect(entry!.languages.length).toBeGreaterThan(0);
      expect(entry!.disableKeys.length).toBeGreaterThan(0);
      expect(entry!.description.trim().length).toBeGreaterThan(0);
    }
  });
});
