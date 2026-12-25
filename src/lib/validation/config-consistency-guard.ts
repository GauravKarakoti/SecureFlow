export type ZeroRetentionViolationCode =
  | "ZDR_SNIPPET_PERSISTENCE_CONFLICT"
  | "ZDR_PROMPT_LOGGING_CONFLICT"
  | "LOCAL_ENDPOINT_MISSING";
import {
  evaluateProductionSecurityConfig,
  type SecurityConfigAuditInput,
  type SecurityConfigAuditResult,
} from "./ssrf-config-guard";

export interface ZeroRetentionPolicyAuditInput {
  zeroDataRetention: boolean;
  enableSnippetPersistence?: boolean;
  enableRawPromptLogging?: boolean;
  provider?: string;
  endpointUrl?: string;
}

export interface ZeroRetentionPolicyValidationResult {
  valid: boolean;
  violationCodes: ZeroRetentionViolationCode[];
  messages: string[];
}

export interface OpenApiRouteCoverageResult {
  complete: boolean;
  undocumentedRoutes: string[];
  documentedCount: number;
  registeredCount: number;
}

/**
 * Validates that zero-data-retention (ZDR) settings do not conflict with
 * snippet persistence, raw prompt logging, or missing self-hosted endpoints.
 */
export function validateZeroRetentionPolicyConsistency(
  input: ZeroRetentionPolicyAuditInput,
): ZeroRetentionPolicyValidationResult {
  const violationCodes: ZeroRetentionViolationCode[] = [];
  const messages: string[] = [];

  if (input.zeroDataRetention && input.enableSnippetPersistence) {
    violationCodes.push("ZDR_SNIPPET_PERSISTENCE_CONFLICT");
    messages.push("enableSnippetPersistence must be false when zeroDataRetention is enabled");
  }

  if (input.zeroDataRetention && input.enableRawPromptLogging) {
    violationCodes.push("ZDR_PROMPT_LOGGING_CONFLICT");
    messages.push("enableRawPromptLogging must be false when zeroDataRetention is enabled");
  }

  if (input.provider === "local-self-hosted" && !input.endpointUrl?.trim()) {
    violationCodes.push("LOCAL_ENDPOINT_MISSING");
    messages.push("endpointUrl is required when provider is 'local-self-hosted'");
  }

  return {
    valid: violationCodes.length === 0,
    violationCodes,
    messages,
  };
}

/**
 * Checks registered API routes against OpenAPI documented paths and surfaces
 * any undocumented endpoints.
 */
export function auditOpenApiRouteCoverage(input: {
  registeredRoutes: readonly string[];
  documentedPaths: Record<string, unknown>;
}): OpenApiRouteCoverageResult {
  const docKeys = new Set(Object.keys(input.documentedPaths).map((p) => p.trim()));
  const undocumentedRoutes: string[] = [];

  for (const route of input.registeredRoutes) {
    const normalized = route.trim();
    if (normalized && !docKeys.has(normalized)) {
      undocumentedRoutes.push(normalized);
    }
  }

  undocumentedRoutes.sort();

  return {
    complete: undocumentedRoutes.length === 0,
    undocumentedRoutes,
    documentedCount: docKeys.size,
    registeredCount: input.registeredRoutes.length,
  };
}

export function auditSecurityConfigConsistency(
  input: SecurityConfigAuditInput,
): SecurityConfigAuditResult {
  return evaluateProductionSecurityConfig(input);
}
