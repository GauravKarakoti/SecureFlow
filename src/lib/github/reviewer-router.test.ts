import { describe, expect, it } from "vitest";
import { routeSecurityReviewers } from "./reviewer-router";
import { routeSecurityReviewers as routeViaCodeowners } from "./codeowners";

describe("CODEOWNERS-Aware Security Reviewer Router (#2320)", () => {
  const sampleCodeOwners = `
# Global default owner
* @org/security-triage

# Specific backend & auth overrides (last match wins)
src/api/** @alice @bob @org/backend-sec
src/api/auth/** @carol @org/auth-team
`;

  it("applies last-match-wins precedence and separates users from teams", () => {
    const res = routeSecurityReviewers({
      filePaths: ["src/api/auth/login.ts", "src/api/users.ts"],
      codeOwnersText: sampleCodeOwners,
    });

    expect(res.matchedByPath["src/api/auth/login.ts"]).toEqual(["@carol", "@org/auth-team"]);
    expect(res.matchedByPath["src/api/users.ts"]).toEqual(["@alice", "@bob", "@org/backend-sec"]);
    expect(res.reviewers).toEqual(["carol", "alice", "bob"]);
    expect(res.teamReviewers).toEqual(["auth-team", "backend-sec"]);
    expect(res.usedFallback).toBe(false);
  });

  it("excludes PR author and enforces maxReviewers cap", () => {
    const res = routeViaCodeowners({
      filePaths: ["src/api/users.ts"],
      codeOwnersText: sampleCodeOwners,
      excludeAuthor: "@alice",
      maxReviewers: 2,
    });

    expect(res.reviewers).toEqual(["bob"]);
    expect(res.teamReviewers).toEqual(["backend-sec"]);
  });

  it("falls back to default security reviewers when paths have no CODEOWNERS match", () => {
    const res = routeSecurityReviewers({
      filePaths: ["docs/architecture.md"],
      codeOwnersText: "src/** @alice",
      fallbackReviewers: ["@sec-lead", "@org/appsec"],
    });

    expect(res.unownedPaths).toEqual(["docs/architecture.md"]);
    expect(res.usedFallback).toBe(true);
    expect(res.reviewers).toEqual(["sec-lead"]);
    expect(res.teamReviewers).toEqual(["appsec"]);
  });
});
