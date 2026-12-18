import { describe, it, expect } from "vitest";
import { API_COLLECTION_HAR_RULE_IDS, runApiCollectionHarRules } from "./api-collection-har-rules";
import type { FileChange } from "@/lib/armor/scanner";

function makeJsonPatch(filename: string, obj: unknown): FileChange {
  const raw = JSON.stringify(obj, null, 2);
  const lines = raw.split("\n");
  const diffBody = lines.map((line) => `+${line}`).join("\n");
  return {
    filename,
    patch: `@@ -0,0 +1,${lines.length} @@\n${diffBody}`,
  };
}

describe("Exported API Collection & HAR Security Rules (#2836)", () => {
  describe("Postman Collection detection", () => {
    it("flags a bearer token in an auth block and reports the request name while masking the token", () => {
      const liveJwt =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyJ9.sigTokenValue998877";
      const collection = {
        info: {
          name: "Payments API",
          schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        item: [
          {
            name: "Admin",
            item: [
              {
                name: "Get User Profile",
                request: {
                  method: "GET",
                  auth: {
                    type: "bearer",
                    bearer: [{ key: "token", value: liveJwt, type: "string" }],
                  },
                  header: [
                    { key: "X-API-Key", value: "postman_placeholder_disabled", disabled: true },
                    { key: "Accept", value: "application/json" },
                  ],
                  url: "https://api.example.com/v1/users/me",
                },
              },
              {
                name: "Safe Templated Request",
                request: {
                  method: "GET",
                  auth: {
                    type: "bearer",
                    bearer: [{ key: "token", value: "{{API_BEARER_TOKEN}}", type: "string" }],
                  },
                  url: "https://api.example.com/v1/health",
                },
              },
            ],
          },
        ],
      };

      const findings = runApiCollectionHarRules([
        makeJsonPatch("collections/payments.postman_collection.json", collection),
      ]);

      expect(findings).toHaveLength(1);
      const finding = findings[0]!;
      expect(finding.severity).toBe("HIGH");
      expect(finding.matchedSignatures).toContain(
        API_COLLECTION_HAR_RULE_IDS.POSTMAN_COLLECTION_CREDENTIAL,
      );
      expect(finding.type).toContain("Get User Profile");
      expect(finding.description).toContain("Admin / Get User Profile");
      expect(finding.codeSnippet).not.toContain(liveJwt);
      expect(finding.description).not.toContain(liveJwt);
    });
  });

  describe("Postman Environment detection", () => {
    it("flags a real key in an environment variable and skips empty or placeholder values", () => {
      const realKey = ["sk", "live", "51TestEnvKeySecretValue987654"].join("_");
      const envJson = {
        id: "env-1",
        name: "Production Env",
        _postman_variable_scope: "environment",
        values: [
          { key: "STRIPE_SECRET_KEY", value: realKey, type: "secret", enabled: true },
          { key: "EMPTY_TOKEN", value: "", type: "secret", enabled: true },
          { key: "TEMPLATE_TOKEN", value: "{{STRIPE_SECRET}}", type: "default", enabled: true },
          {
            key: "PLACEHOLDER_API_KEY",
            value: "YOUR_API_KEY_HERE",
            type: "default",
            enabled: true,
          },
          { key: "BASE_URL", value: "https://api.example.com", type: "default", enabled: true },
        ],
      };

      const findings = runApiCollectionHarRules([
        makeJsonPatch("env/prod.postman_environment.json", envJson),
      ]);

      expect(findings).toHaveLength(1);
      const finding = findings[0]!;
      expect(finding.severity).toBe("HIGH");
      expect(finding.matchedSignatures).toContain(API_COLLECTION_HAR_RULE_IDS.POSTMAN_ENV_SECRET);
      expect(finding.type).toContain("STRIPE_SECRET_KEY");
      expect(finding.description).toContain("STRIPE_SECRET_KEY");
      expect(finding.codeSnippet).not.toContain(realKey);
      expect(finding.description).not.toContain(realKey);
    });
  });

  describe("HAR Capture detection", () => {
    it("detects HAR Authorization headers and request/response cookies with masking", () => {
      const bearerVal = "Bearer real_har_session_bearer_token_991122";
      const cookieSecret = "sess_9f8e7d6c5b4a3210fedcba";
      const harDoc = {
        log: {
          version: "1.2",
          entries: [
            {
              request: {
                method: "POST",
                url: "https://api.example.com/v1/checkout?debug=1",
                headers: [
                  { name: "Authorization", value: bearerVal },
                  { name: "Content-Type", value: "application/json" },
                ],
                cookies: [{ name: "session_id", value: cookieSecret }],
              },
              response: {
                status: 200,
                headers: [],
                cookies: [],
              },
            },
          ],
        },
      };

      const findings = runApiCollectionHarRules([makeJsonPatch("captures/checkout.har", harDoc)]);

      expect(findings).toHaveLength(2);

      const authFinding = findings.find((f) => f.type.includes("Authorization"));
      expect(authFinding).toBeDefined();
      expect(authFinding!.matchedSignatures).toContain(
        API_COLLECTION_HAR_RULE_IDS.HAR_CREDENTIAL_OR_COOKIE,
      );
      expect(authFinding!.description).toContain("POST https://api.example.com/v1/checkout");
      expect(authFinding!.codeSnippet).not.toContain("real_har_session_bearer_token_991122");

      const cookieFinding = findings.find((f) => f.type.includes("session_id"));
      expect(cookieFinding).toBeDefined();
      expect(cookieFinding!.codeSnippet).not.toContain(cookieSecret);
      expect(cookieFinding!.description).toContain("session_id");
    });
  });

  describe("Edge cases & configuration", () => {
    it("does not crash on invalid JSON and ignores regular JSON files", () => {
      const brokenHar: FileChange = {
        filename: "broken.har",
        patch: "@@ -0,0 +1,1 @@\n+{ invalid json ::: [",
      };
      const packageJson = makeJsonPatch("package.json", { name: "demo", version: "1.0.0" });

      expect(() => runApiCollectionHarRules([brokenHar, packageJson])).not.toThrow();
      expect(runApiCollectionHarRules([brokenHar, packageJson])).toEqual([]);
    });

    it("respects enabled: false and disabledRules", () => {
      const envFile = makeJsonPatch("prod.postman_environment.json", {
        name: "Prod",
        _postman_variable_scope: "environment",
        values: [{ key: "API_TOKEN", value: "live_secret_token_99887766", enabled: true }],
      });

      expect(runApiCollectionHarRules([envFile], { enabled: false })).toEqual([]);
      expect(
        runApiCollectionHarRules([envFile], {
          disabledRules: [API_COLLECTION_HAR_RULE_IDS.POSTMAN_ENV_SECRET],
        }),
      ).toEqual([]);
    });
  });
});
