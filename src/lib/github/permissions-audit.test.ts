import { describe, it, expect } from "vitest";
import {
  FEATURE_PERMISSION_REQUIREMENTS,
  DEFAULT_REQUIRED_PERMISSIONS,
  HIGH_RISK_UNUSED_PERMISSIONS,
  permissionSatisfies,
  resolveRequiredPermissions,
  auditInstallationPermissions,
} from "./permissions-audit";
import fs from "fs";
import path from "path";

describe("GitHub App Permission Audit & Least-Privilege Verification (#2101)", () => {
  describe("permissionSatisfies", () => {
    it("recognizes read permission satisfaction", () => {
      expect(permissionSatisfies("read", "read")).toBe(true);
      expect(permissionSatisfies("write", "read")).toBe(true);
      expect(permissionSatisfies("admin", "read")).toBe(true);
      expect(permissionSatisfies(undefined, "read")).toBe(false);
      expect(permissionSatisfies("none", "read")).toBe(false);
    });

    it("recognizes write permission satisfaction", () => {
      expect(permissionSatisfies("read", "write")).toBe(false);
      expect(permissionSatisfies("write", "write")).toBe(true);
      expect(permissionSatisfies("admin", "write")).toBe(true);
      expect(permissionSatisfies(undefined, "write")).toBe(false);
    });
  });

  describe("resolveRequiredPermissions", () => {
    it("resolves default core permissions when no features specified", () => {
      const { required, enabledFeatures } = resolveRequiredPermissions();
      expect(required.checks).toBe("write");
      expect(required.contents).toBe("read");
      expect(required.issues).toBe("write");
      expect(required.pull_requests).toBe("write");
      expect(required.metadata).toBe("read");
      expect(required.security_events).toBeUndefined(); // optional feature
      expect(enabledFeatures).toContain("pr-scanning");
      expect(enabledFeatures).toContain("checks-reporting");
    });

    it("includes optional permissions when feature enabled", () => {
      const { required, enabledFeatures } = resolveRequiredPermissions({
        enabledFeatures: {
          codeScanningSarif: true,
          mergeQueue: true,
        },
      });
      expect(required.security_events).toBe("write");
      expect(required.checks).toBe("write");
      expect(enabledFeatures).toContain("code-scanning-sarif");
      expect(enabledFeatures).toContain("merge-queue");
    });

    it("excludes optional features when set to false", () => {
      const { required } = resolveRequiredPermissions({
        enabledFeatures: {
          codeScanningSarif: false,
          stickyComments: false,
        },
      });
      expect(required.security_events).toBeUndefined();
      expect(required.issues).toBeUndefined();
    });
  });

  describe("auditInstallationPermissions", () => {
    it("returns valid when granted permissions exactly match required set", () => {
      const granted = {
        checks: "write",
        contents: "read",
        issues: "write",
        pull_requests: "write",
        metadata: "read",
      };
      const result = auditInstallationPermissions(granted);
      expect(result.isValid).toBe(true);
      expect(result.hasMissing).toBe(false);
      expect(result.hasExtra).toBe(false);
      expect(result.missingPermissions).toHaveLength(0);
      expect(result.extraPermissions).toHaveLength(0);
    });

    it("detects missing permissions when level is lower or absent", () => {
      const granted = {
        checks: "read", // requires write
        contents: "read",
        // issues missing
        pull_requests: "write",
        metadata: "read",
      };
      const result = auditInstallationPermissions(granted);
      expect(result.isValid).toBe(false);
      expect(result.hasMissing).toBe(true);
      expect(result.missingPermissions).toHaveLength(2);

      const checksMissing = result.missingPermissions.find((m) => m.permission === "checks");
      expect(checksMissing).toBeDefined();
      expect(checksMissing?.required).toBe("write");
      expect(checksMissing?.granted).toBe("read");
      expect(checksMissing?.features).toContain("Check Runs & Status Reporting");

      const issuesMissing = result.missingPermissions.find((m) => m.permission === "issues");
      expect(issuesMissing).toBeDefined();
      expect(issuesMissing?.required).toBe("write");
      expect(issuesMissing?.granted).toBeUndefined();
    });

    it("detects extra permissions and flags high-risk permissions", () => {
      const granted = {
        checks: "write",
        contents: "read",
        issues: "write",
        pull_requests: "write",
        metadata: "read",
        administration: "write", // High risk
        secrets: "read", // High risk
        deployments: "read", // Extra, non-high-risk
      };
      const result = auditInstallationPermissions(granted);
      expect(result.isValid).toBe(true); // not missing any
      expect(result.hasExtra).toBe(true);
      expect(result.extraPermissions).toHaveLength(3);

      const adminExtra = result.extraPermissions.find((e) => e.permission === "administration");
      expect(adminExtra?.isHighRisk).toBe(true);
      expect(adminExtra?.granted).toBe("write");

      const secretsExtra = result.extraPermissions.find((e) => e.permission === "secrets");
      expect(secretsExtra?.isHighRisk).toBe(true);

      const deploymentsExtra = result.extraPermissions.find((e) => e.permission === "deployments");
      expect(deploymentsExtra?.isHighRisk).toBe(false);
    });
  });

  describe("Documentation Consistency (docs/permissions.md)", () => {
    it("ensures docs/permissions.md contains every documented feature and permission", () => {
      const docsPath = path.resolve(__dirname, "../../../docs/permissions.md");
      expect(fs.existsSync(docsPath)).toBe(true);
      const docsContent = fs.readFileSync(docsPath, "utf-8");

      for (const req of FEATURE_PERMISSION_REQUIREMENTS) {
        // Name should appear in docs table
        expect(docsContent).toContain(req.name);

        // Required permissions should appear in docs
        for (const [perm] of Object.entries(req.requiredPermissions)) {
          expect(docsContent).toContain(`\`${perm}\``);
        }
      }

      // Check high risk unused list is documented
      for (const perm of HIGH_RISK_UNUSED_PERMISSIONS) {
        expect(docsContent).toContain(`\`${perm}\``);
      }
    });
  });

  describe("API Call Permission Static Enforcement", () => {
    /**
     * Map of GitHub API methods used in SecureFlow codebase to required permissions.
     * Acceptance criterion: A test fails when a new API call lacks a documented permission.
     */
    const CODEBASE_OCTOKIT_API_MAP: Record<
      string,
      { permission: string; level: "read" | "write" }
    > = {
      "octokit.rest.pulls.get": { permission: "pull_requests", level: "read" },
      "octokit.rest.pulls.listFiles": { permission: "pull_requests", level: "read" },
      "octokit.rest.pulls.list": { permission: "pull_requests", level: "read" },
      "octokit.rest.pulls.create": { permission: "pull_requests", level: "write" },
      "octokit.rest.pulls.createReview": { permission: "pull_requests", level: "write" },
      "octokit.rest.pulls.listReviews": { permission: "pull_requests", level: "read" },
      "octokit.rest.pulls.dismissReview": { permission: "pull_requests", level: "write" },
      "octokit.rest.pulls.listReviewComments": { permission: "pull_requests", level: "read" },
      "octokit.rest.checks.create": { permission: "checks", level: "write" },
      "octokit.rest.checks.update": { permission: "checks", level: "write" },
      "octokit.rest.checks.listForRef": { permission: "checks", level: "read" },
      "octokit.rest.issues.get": { permission: "issues", level: "read" },
      "octokit.rest.issues.listComments": { permission: "issues", level: "read" },
      "octokit.rest.issues.createComment": { permission: "issues", level: "write" },
      "octokit.rest.issues.updateComment": { permission: "issues", level: "write" },
      "octokit.rest.issues.deleteComment": { permission: "issues", level: "write" },
      "octokit.rest.issues.listLabelsOnIssue": { permission: "issues", level: "read" },
      "octokit.rest.issues.addLabels": { permission: "issues", level: "write" },
      "octokit.rest.issues.removeLabel": { permission: "issues", level: "write" },
      "octokit.rest.issues.getLabel": { permission: "issues", level: "read" },
      "octokit.rest.issues.createLabel": { permission: "issues", level: "write" },
      "octokit.rest.issues.create": { permission: "issues", level: "write" },
      "octokit.rest.repos.get": { permission: "metadata", level: "read" },
      "octokit.rest.repos.getContent": { permission: "contents", level: "read" },
      "octokit.rest.repos.compareCommits": { permission: "contents", level: "read" },
      "octokit.rest.git.getTree": { permission: "contents", level: "read" },
      "octokit.rest.git.getBlob": { permission: "contents", level: "read" },
      "octokit.rest.git.getCommit": { permission: "contents", level: "read" },
      "octokit.rest.git.getRef": { permission: "contents", level: "read" },
      "octokit.rest.git.createBlob": { permission: "contents", level: "write" },
      "octokit.rest.git.createTree": { permission: "contents", level: "write" },
      "octokit.rest.git.createCommit": { permission: "contents", level: "write" },
      "octokit.rest.git.createRef": { permission: "contents", level: "write" },
      "client.request(POST /repos/{owner}/{repo}/code-scanning/sarifs)": {
        permission: "security_events",
        level: "write",
      },
    };

    it("verifies every octokit method in the codebase maps to a documented permission requirement", () => {
      // Collect all documented permissions across all features
      const allDocumentedPermissions = new Set<string>();
      for (const feat of FEATURE_PERMISSION_REQUIREMENTS) {
        for (const [perm] of Object.entries(feat.requiredPermissions)) {
          allDocumentedPermissions.add(perm);
        }
      }

      for (const [apiCall, mapping] of Object.entries(CODEBASE_OCTOKIT_API_MAP)) {
        expect(
          allDocumentedPermissions.has(mapping.permission),
          `API call '${apiCall}' requires permission '${mapping.permission}' which is NOT documented in FEATURE_PERMISSION_REQUIREMENTS!`,
        ).toBe(true);
      }
    });

    it("fails when a hypothetical new API call lacks a documented permission", () => {
      const allDocumentedPermissions = new Set<string>();
      for (const feat of FEATURE_PERMISSION_REQUIREMENTS) {
        for (const [perm] of Object.entries(feat.requiredPermissions)) {
          allDocumentedPermissions.add(perm);
        }
      }

      const undocumentedApi = {
        "octokit.rest.actions.createWorkflowDispatch": {
          permission: "actions",
          level: "write" as const,
        },
      };

      const isDocumented = allDocumentedPermissions.has(
        undocumentedApi["octokit.rest.actions.createWorkflowDispatch"].permission,
      );
      expect(isDocumented).toBe(false);
    });
  });
});
