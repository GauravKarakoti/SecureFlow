import { describe, expect, it } from "vitest";
import { validateEnterpriseRetentionPolicy } from "../armor/zero-retention-config";
import {
  buildGeneratedOpenApiSpec,
  checkOpenApiRouteCoverage,
} from "./openapi-generator";

describe("config-consistency-guard", () => {
  it("flags conflicting zero-retention and snippet/prompt persistence settings via zero-retention-config", () => {
    const valid = validateEnterpriseRetentionPolicy({
      provider: "groq-enterprise",
      zeroDataRetention: true,
      enablePrecomputationScrubbing: true,
      enableEntropyMasking: true,
      enableRegexRedaction: true,
      isolateContextHunks: true,
      enableSnippetPersistence: false,
      enableRawPromptLogging: false,
    });
    expect(valid.valid).toBe(true);
    expect(valid.violationCodes).toEqual([]);

    const conflict = validateEnterpriseRetentionPolicy({
      provider: "local-self-hosted",
      zeroDataRetention: true,
      enablePrecomputationScrubbing: true,
      enableEntropyMasking: true,
      enableRegexRedaction: true,
      isolateContextHunks: false,
      enableSnippetPersistence: true,
      enableRawPromptLogging: true,
    });
    expect(conflict.valid).toBe(false);
    expect(conflict.violationCodes).toEqual([
      "ZDR_SNIPPET_PERSISTENCE_CONFLICT",
      "ZDR_PROMPT_LOGGING_CONFLICT",
      "LOCAL_ENDPOINT_MISSING",
    ]);
  });

  it("detects undocumented API routes against generated OpenAPI spec paths", () => {
    const spec = buildGeneratedOpenApiSpec();
    const ok = checkOpenApiRouteCoverage(Object.keys(spec.paths));
    expect(ok.complete).toBe(true);
    expect(ok.undocumentedRoutes).toEqual([]);

    const drifted = checkOpenApiRouteCoverage([
      ...Object.keys(spec.paths),
      "/api/admin/tenants",
    ]);
    expect(drifted.complete).toBe(false);
    expect(drifted.undocumentedRoutes).toEqual(["/api/admin/tenants"]);
  });
});
