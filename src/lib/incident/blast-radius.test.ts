import { describe, expect, it } from "vitest";
import { classifyIncidentBlastRadius } from "./blast-radius";
import { assessIncidentBlastRadius } from "./incident-logger";

describe("Incident Blast-Radius Classifier & Escalation Recommender (#2324)", () => {
  it("classifies ORG_CRITICAL + SEV1 when secrets span multiple repositories", () => {
    const assessment = classifyIncidentBlastRadius([
      {
        repositoryId: "repo-1",
        type: "SECRET",
        severity: "CRITICAL",
        fileLocation: "infra/deploy.yml",
      },
      {
        repositoryId: "repo-2",
        type: "API_TOKEN",
        severity: "HIGH",
        fileLocation: "src/auth/client.ts",
      },
    ]);

    expect(assessment.blastRadius).toBe("ORG_CRITICAL");
    expect(assessment.escalationLevel).toBe("SEV1");
    expect(assessment.affectedRepoCount).toBe(2);
    expect(assessment.secretExposureCount).toBe(2);
    expect(assessment.productionPathHits).toBe(2);
    expect(assessment.recommendedActions.length).toBeGreaterThanOrEqual(3);
  });

  it("classifies ISOLATED + SEV4 for single-repo low-severity non-prod findings", () => {
    const assessment = assessIncidentBlastRadius([
      {
        repositoryId: "repo-1",
        type: "MISCONFIG",
        severity: "LOW",
        fileLocation: "docs/example.md",
      },
    ]);

    expect(assessment.blastRadius).toBe("ISOLATED");
    expect(assessment.escalationLevel).toBe("SEV4");
    expect(assessment.recommendedActions).toEqual([
      "Assign finding to repository code owner for standard triage.",
    ]);
  });
});
