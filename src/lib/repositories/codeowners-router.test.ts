import { describe, expect, it } from "vitest";
import {
  matchCodeownersPattern,
  parseCodeowners,
  routeFindingsToCodeowners,
} from "./codeowners-router";
import { routeTriageFindingsByCodeowners } from "@/lib/triage/queries";

const SAMPLE_CODEOWNERS = `
# Global default owners
* @sec-team

# Backend auth owned by platform security
/src/lib/auth/ @auth-lead @sec-team
*.sql @dba-team
/src/app/api/billing/** @payments-team
`;

describe("codeowners-router (#2817)", () => {
  it("parses CODEOWNERS rules ignoring comments and blank lines", () => {
    const rules = parseCodeowners(SAMPLE_CODEOWNERS);
    expect(rules).toHaveLength(4);
    expect(rules[1]).toMatchObject({
      pattern: "/src/lib/auth/",
      owners: ["@auth-lead", "@sec-team"],
    });
  });

  it("applies GitHub last-match-wins precedence across patterns", () => {
    expect(matchCodeownersPattern("/src/lib/auth/", "src/lib/auth/jwt.ts")).toBe(true);
    expect(matchCodeownersPattern("*.sql", "db/migrations/001.sql")).toBe(true);

    const routed = routeFindingsToCodeowners(SAMPLE_CODEOWNERS, [
      { fileLocation: "README.md" },
      { fileLocation: "src/lib/auth/jwt.ts" },
      { fileLocation: "db/migrations/001.sql" },
      { fileLocation: "src/app/api/billing/checkout/route.ts" },
    ]);

    expect(routed.map((r) => r.primaryAssignee)).toEqual([
      "@sec-team",
      "@auth-lead",
      "@dba-team",
      "@payments-team",
    ]);
  });

  it("integrates with triage queries via routeTriageFindingsByCodeowners", () => {
    const routed = routeTriageFindingsByCodeowners(SAMPLE_CODEOWNERS, [
      { fileLocation: "src/lib/auth/session.ts" },
    ]);
    expect(routed[0].owners).toEqual(["@auth-lead", "@sec-team"]);
  });
});
