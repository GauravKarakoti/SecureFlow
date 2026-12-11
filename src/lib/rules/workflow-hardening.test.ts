import { describe, expect, it } from "vitest";
import { analyzeWorkflowHardening } from "./workflow-hardening";

describe("workflow-hardening (#2624)", () => {
  it("flags OIDC id-token: write on pull_request_target, unpinned SHA, and script injection", () => {
    const findings = analyzeWorkflowHardening([
      {
        filename: ".github/workflows/deploy.yml",
        patch: [
          "@@ -1,1 +1,6 @@",
          "+on: pull_request_target",
          "+permissions:",
          "+  id-token: write",
          "+      - uses: actions/checkout@v4",
          "+      - run: echo \"${{ github.event.pull_request.title }}\"",
        ].join("\n"),
      },
    ]);

    expect(findings.map((f) => f.ruleId)).toEqual([
      "WORKFLOW_OIDC_PR_TARGET",
      "WORKFLOW_UNPINNED_SHA",
      "WORKFLOW_SCRIPT_INJECTION_EXPR",
    ]);
    expect(findings[0]?.cwe).toBe("CWE-829");
    expect(findings[2]?.cwe).toBe("CWE-94");
  });

  it("allows SHA-pinned actions and local reusable workflows", () => {
    const findings = analyzeWorkflowHardening([
      {
        filename: ".github/workflows/ci.yml",
        patch: [
          "@@ -1,1 +1,3 @@",
          "+      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11",
          "+      - uses: ./.github/actions/setup",
        ].join("\n"),
      },
    ]);
    expect(findings).toEqual([]);
  });
});
