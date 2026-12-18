/**
 * GitHub App Permission Auditing and Least-Privilege Verification (#2101).
 *
 * Compares an installation or App's granted permissions with the minimal set
 * required by enabled features, flagging missing permissions (silent feature breaks)
 * and extra permissions (unnecessary attack surface).
 */

export type PermissionLevel = "read" | "write";

export interface FeaturePermissionRequirement {
  id: string;
  name: string;
  featureKey?: string;
  category: "core" | "review" | "triage" | "security" | "cicd" | "management";
  description: string;
  requiredPermissions: Record<string, PermissionLevel>;
  requiredEvents?: string[];
  apiEndpoints?: string[];
  isOptional?: boolean;
}

/**
 * Complete specification of permissions and events required by SecureFlow per feature.
 * Must match docs/permissions.md.
 */
export const FEATURE_PERMISSION_REQUIREMENTS: readonly FeaturePermissionRequirement[] = [
  {
    id: "pr-scanning",
    name: "Pull Request Scanning",
    category: "core",
    description: "Read pull request metadata, head/base branch references, and changed file diffs.",
    requiredPermissions: {
      pull_requests: "write",
    },
    requiredEvents: ["pull_request"],
    apiEndpoints: [
      "GET /repos/{owner}/{repo}/pulls/{pull_number}",
      "GET /repos/{owner}/{repo}/pulls/{pull_number}/files",
    ],
  },
  {
    id: "contents-inspection",
    name: "Repository Contents Inspection",
    category: "core",
    description: "Retrieve manifest files and source contents for SBOM generation and scanning.",
    requiredPermissions: {
      contents: "read",
    },
    apiEndpoints: ["GET /repos/{owner}/{repo}/contents/{path}"],
  },
  {
    id: "checks-reporting",
    name: "Check Runs & Status Reporting",
    category: "core",
    description: "Create and update check runs and annotations on pull requests.",
    requiredPermissions: {
      checks: "write",
    },
    requiredEvents: ["check_run", "check_suite"],
    apiEndpoints: [
      "POST /repos/{owner}/{repo}/check-runs",
      "PATCH /repos/{owner}/{repo}/check-runs/{check_run_id}",
    ],
  },
  {
    id: "app-metadata",
    name: "App & Repository Metadata",
    category: "core",
    description: "Identify repository visibility, default branches, and basic metadata.",
    requiredPermissions: {
      metadata: "read",
    },
    apiEndpoints: [
      "GET /repos/{owner}/{repo}",
      "GET /app/installations/{installation_id}/repositories",
    ],
  },
  {
    id: "sticky-comments",
    name: "Sticky PR Comments & Discussions",
    featureKey: "stickyComments",
    category: "review",
    description:
      "Post, collapse, and update single summary findings table and sticky triage comments.",
    requiredPermissions: {
      issues: "write",
    },
    apiEndpoints: [
      "GET /repos/{owner}/{repo}/issues/{issue_number}/comments",
      "POST /repos/{owner}/{repo}/issues/{issue_number}/comments",
      "PATCH /repos/{owner}/{repo}/issues/comments/{comment_id}",
      "DELETE /repos/{owner}/{repo}/issues/comments/{comment_id}",
    ],
  },
  {
    id: "pr-status-labels",
    name: "Pull Request Status Labels",
    featureKey: "statusLabels",
    category: "review",
    description:
      "Optionally create and swap secureflow: blocked / warnings / clean status labels on scanned PRs.",
    requiredPermissions: {
      issues: "write",
    },
    apiEndpoints: [
      "GET /repos/{owner}/{repo}/issues/{issue_number}/labels",
      "POST /repos/{owner}/{repo}/issues/{issue_number}/labels",
      "DELETE /repos/{owner}/{repo}/issues/{issue_number}/labels/{name}",
      "GET /repos/{owner}/{repo}/labels/{name}",
      "POST /repos/{owner}/{repo}/labels",
    ],
    isOptional: true,
  },
  {
    id: "suggested-changes",
    name: "Suggested Code Fixes & Reviews",
    featureKey: "suggestedChanges",
    category: "review",
    description:
      "Submit inline code comments and automated remediation diffs into GitHub PR Reviews.",
    requiredPermissions: {
      pull_requests: "write",
    },
    apiEndpoints: [
      "POST /repos/{owner}/{repo}/pulls/{pull_number}/reviews",
      "GET /repos/{owner}/{repo}/pulls/{pull_number}/comments",
    ],
  },
  {
    id: "pr-review-blocking",
    name: "Pull Request Blocking Reviews",
    featureKey: "requestChangesOnCritical",
    category: "review",
    description:
      "Submit REQUEST_CHANGES PR reviews for CRITICAL findings and dismiss SecureFlow's own prior review once resolved.",
    requiredPermissions: {
      pull_requests: "write",
    },
    apiEndpoints: [
      "GET /repos/{owner}/{repo}/pulls/{pull_number}/reviews",
      "POST /repos/{owner}/{repo}/pulls/{pull_number}/reviews",
      "PUT /repos/{owner}/{repo}/pulls/{pull_number}/reviews/{review_id}/dismissals",
    ],
    isOptional: true,
  },
  {
    id: "automated-issues",
    name: "Automated Finding Issues",
    featureKey: "automatedIssues",
    category: "triage",
    description: "Automatically create standalone GitHub issues for unassigned Critical findings.",
    requiredPermissions: {
      issues: "write",
    },
    apiEndpoints: ["POST /repos/{owner}/{repo}/issues"],
    isOptional: true,
  },
  {
    id: "code-scanning-sarif",
    name: "Code Scanning SARIF Alerts",
    featureKey: "codeScanningSarif",
    category: "security",
    description: "Publish findings to the GitHub Security / Code scanning tab via SARIF upload.",
    requiredPermissions: {
      security_events: "write",
    },
    apiEndpoints: ["POST /repos/{owner}/{repo}/code-scanning/sarifs"],
    isOptional: true,
  },
  {
    id: "merge-queue",
    name: "Merge Queue Integration",
    featureKey: "mergeQueue",
    category: "cicd",
    description: "Compare commits and run required checks on temporary merge groups.",
    requiredPermissions: {
      checks: "write",
    },
    requiredEvents: ["merge_group"],
    apiEndpoints: ["GET /repos/{owner}/{repo}/compare/{basehead}"],
    isOptional: true,
  },
  {
    id: "installation-sync",
    name: "Installation & Repo Sync",
    category: "management",
    description: "Track installations and repository access changes on app install/uninstall.",
    requiredPermissions: {
      metadata: "read",
    },
    requiredEvents: ["installation", "installation_repositories"],
    apiEndpoints: ["GET /user/installations", "GET /installation/repositories"],
  },
] as const;

/**
 * Standard minimal permissions required by SecureFlow's default core capabilities.
 */
export const DEFAULT_REQUIRED_PERMISSIONS: Readonly<Record<string, PermissionLevel>> = {
  checks: "write",
  contents: "read",
  issues: "write",
  pull_requests: "write",
  metadata: "read",
};

/**
 * Known permissions that SecureFlow never needs or uses. If granted, these represent excess risk.
 */
export const HIGH_RISK_UNUSED_PERMISSIONS: readonly string[] = [
  "administration",
  "actions",
  "secrets",
  "workflows",
  "organization_administration",
  "organization_secrets",
  "members",
] as const;

export interface PermissionAuditResult {
  hasMissing: boolean;
  hasExtra: boolean;
  isValid: boolean;
  missingPermissions: Array<{
    permission: string;
    required: PermissionLevel;
    granted?: string;
    features: string[];
  }>;
  extraPermissions: Array<{ permission: string; granted: string; isHighRisk: boolean }>;
  grantedPermissions: Record<string, string>;
  effectiveRequiredPermissions: Record<string, PermissionLevel>;
  enabledFeatures: string[];
}

export interface PermissionAuditOptions {
  enabledFeatures?: Record<string, boolean>;
  includeOptionalFeatures?: boolean;
}

/**
 * Evaluates whether granted permission level meets the required level.
 * "write" satisfies both "read" and "write".
 * "read" only satisfies "read".
 */
export function permissionSatisfies(
  granted: string | undefined,
  required: PermissionLevel,
): boolean {
  if (!granted) return false;
  const normalized = granted.trim().toLowerCase();
  if (required === "read") {
    return normalized === "read" || normalized === "write" || normalized === "admin";
  }
  if (required === "write") {
    return normalized === "write" || normalized === "admin";
  }
  return false;
}

/**
 * Resolves the aggregated minimal required permissions based on enabled features.
 */
export function resolveRequiredPermissions(options: PermissionAuditOptions = {}): {
  required: Record<string, PermissionLevel>;
  featureMap: Record<string, string[]>;
  enabledFeatures: string[];
} {
  const required: Record<string, PermissionLevel> = {};
  const featureMap: Record<string, string[]> = {};
  const enabledFeatures: string[] = [];

  for (const feature of FEATURE_PERMISSION_REQUIREMENTS) {
    let isEnabled = true;

    if (feature.featureKey) {
      if (options.enabledFeatures && feature.featureKey in options.enabledFeatures) {
        isEnabled = Boolean(options.enabledFeatures[feature.featureKey]);
      } else if (feature.isOptional && !options.includeOptionalFeatures) {
        isEnabled = false;
      }
    }

    if (!isEnabled) continue;

    enabledFeatures.push(feature.id);

    for (const [perm, level] of Object.entries(feature.requiredPermissions)) {
      if (!featureMap[perm]) {
        featureMap[perm] = [];
      }
      featureMap[perm].push(feature.name);

      const existingLevel = required[perm];
      if (!existingLevel) {
        required[perm] = level;
      } else if (existingLevel === "read" && level === "write") {
        required[perm] = "write";
      }
    }
  }

  return { required, featureMap, enabledFeatures };
}

/**
 * Audits granted permissions against required permissions for enabled features.
 */
export function auditInstallationPermissions(
  grantedPermissions: Record<string, string | undefined> = {},
  options: PermissionAuditOptions = {},
): PermissionAuditResult {
  const normalizedGranted: Record<string, string> = {};
  for (const [k, v] of Object.entries(grantedPermissions)) {
    if (v && typeof v === "string") {
      normalizedGranted[k.toLowerCase()] = v.toLowerCase();
    }
  }

  const { required, featureMap, enabledFeatures } = resolveRequiredPermissions(options);

  const missingPermissions: PermissionAuditResult["missingPermissions"] = [];
  for (const [perm, reqLevel] of Object.entries(required)) {
    const granted = normalizedGranted[perm];
    if (!permissionSatisfies(granted, reqLevel)) {
      missingPermissions.push({
        permission: perm,
        required: reqLevel,
        granted,
        features: featureMap[perm] || [],
      });
    }
  }

  const extraPermissions: PermissionAuditResult["extraPermissions"] = [];
  for (const [perm, level] of Object.entries(normalizedGranted)) {
    // If not in required set (and not metadata, which is implicit/default on GitHub Apps)
    if (!required[perm] && perm !== "metadata") {
      const isHighRisk = HIGH_RISK_UNUSED_PERMISSIONS.includes(perm);
      extraPermissions.push({
        permission: perm,
        granted: level,
        isHighRisk,
      });
    }
  }

  const hasMissing = missingPermissions.length > 0;
  const hasExtra = extraPermissions.length > 0;

  return {
    hasMissing,
    hasExtra,
    isValid: !hasMissing,
    missingPermissions,
    extraPermissions,
    grantedPermissions: normalizedGranted,
    effectiveRequiredPermissions: required,
    enabledFeatures,
  };
}
