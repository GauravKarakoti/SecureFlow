import { describe, expect, it } from "vitest";
import {
  buildGeneratedOpenApiSpec,
  detectOpenApiSchemaDrift,
  generateOpenApiComponentSchemas,
} from "./openapi-generator";

describe("openapi-generator (#2789)", () => {
  it("generates OpenAPI 3.1.0 spec with component schemas derived from Zod", () => {
    const spec = buildGeneratedOpenApiSpec();
    expect(spec.openapi).toBe("3.1.0");
    expect(spec.components.schemas.FindingSeverity.enum).toContain("CRITICAL");
    expect(spec.components.schemas.BadgeParams.required).toEqual(
      expect.arrayContaining(["owner", "repo"]),
    );
    expect(Object.keys(spec.paths).length).toBeGreaterThanOrEqual(4);
  });

  it("reports zero drift against itself and flags missing properties/required fields", () => {
    const generated = generateOpenApiComponentSchemas();
    expect(detectOpenApiSchemaDrift(generated, generated)).toEqual([]);

    const staleDoc = {
      ...generated,
      BadgeParams: {
        type: "object",
        properties: { owner: { type: "string" } },
        required: ["owner"],
      },
    };
    const drift = detectOpenApiSchemaDrift(staleDoc, generated);
    expect(drift.map((d) => d.kind)).toEqual(
      expect.arrayContaining(["MISSING_PROPERTY", "MISSING_REQUIRED_FIELD"]),
    );
  });
});
