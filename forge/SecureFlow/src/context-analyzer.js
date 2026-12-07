/**
 * Contextual risk and readiness analyzer for SecureFlow Forge integrations.
 *
 * Combines fetched Atlassian Teamwork Graph entities (related Jira issues,
 * Confluence decision docs, deployments, goals, contributors) with live
 * SecureFlow security findings so real organizational context visibly drives
 * release gate verdicts and actionable team recommendations.
 */

const SEVERITY_RANK = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

function isClosedStatus(status) {
  const normalized = String(status || "")
    .trim()
    .toLowerCase();
  return ["done", "closed", "resolved", "completed", "cancelled", "canceled"].includes(normalized);
}

function isBlockingRelation(relation) {
  const normalized = String(relation || "")
    .trim()
    .toLowerCase();
  return (
    normalized.includes("blocked by") ||
    normalized.includes("blocks") ||
    normalized.includes("blocker") ||
    normalized.includes("depends on")
  );
}

function isFailedDeploymentState(state) {
  const normalized = String(state || "")
    .trim()
    .toLowerCase();
  return ["failed", "error", "rolled_back", "rolled back", "cancelled", "aborted"].includes(
    normalized,
  );
}

function isAtRiskGoal(goal) {
  const status = String(goal?.status || "")
    .trim()
    .toLowerCase();
  return status.includes("off") || status.includes("risk") || status.includes("behind");
}

function severityScore(severity) {
  const key = String(severity || "").toUpperCase();
  return SEVERITY_RANK[key] ?? 0;
}

/**
 * Compute an evidence-backed triage and deployment readiness verdict from
 * Teamwork Graph context and SecureFlow security findings.
 *
 * Every reason added to `reasons` cites the exact live nodes returned from the
 * graph or SecureFlow findings API (never fabricated defaults).
 */
export function analyzeWorkContext(params = {}) {
  const safeParams = params && typeof params === "object" ? params : {};
  const {
    target = "",
    severityFilter,
    jiraIssue = null,
    graphContext: rawGraphContext = {},
    findingsResult: rawFindingsResult = {},
  } = safeParams;

  const graphContext =
    rawGraphContext && typeof rawGraphContext === "object" ? rawGraphContext : {};
  const findingsResult =
    rawFindingsResult && typeof rawFindingsResult === "object" ? rawFindingsResult : {};

  const relatedIssues = Array.isArray(graphContext.relatedIssues)
    ? graphContext.relatedIssues.filter((item) => item && typeof item === "object")
    : [];
  const decisionDocs = Array.isArray(graphContext.decisionDocs)
    ? graphContext.decisionDocs.filter((item) => item && typeof item === "object")
    : [];
  const deployments = Array.isArray(graphContext.deployments)
    ? graphContext.deployments.filter((item) => item && typeof item === "object")
    : [];
  const goals = Array.isArray(graphContext.goals)
    ? graphContext.goals.filter((item) => item && typeof item === "object")
    : [];
  const contributors = Array.isArray(graphContext.contributors)
    ? graphContext.contributors.filter((item) => item && typeof item === "object")
    : [];
  const allFindings = Array.isArray(findingsResult.findings)
    ? findingsResult.findings.filter((item) => item && typeof item === "object")
    : [];

  const normalizedFilter = severityFilter ? String(severityFilter).trim().toUpperCase() : "";
  const minRank = normalizedFilter ? (SEVERITY_RANK[normalizedFilter] ?? 0) : 0;
  const relevantFindings = allFindings.filter((f) => severityScore(f.severity) >= minRank);

  const criticalFindings = relevantFindings.filter(
    (f) => String(f.severity).toUpperCase() === "CRITICAL",
  );
  const highFindings = relevantFindings.filter((f) => String(f.severity).toUpperCase() === "HIGH");
  const openBlockers = relatedIssues.filter(
    (issue) => !isClosedStatus(issue.status) && isBlockingRelation(issue.relationship),
  );
  const failedDeployments = deployments.filter((d) => isFailedDeploymentState(d.state));
  const atRiskGoals = goals.filter((g) => isAtRiskGoal(g));

  let riskScore = 0;
  const reasons = [];
  const nextSteps = [];

  if (criticalFindings.length > 0) {
    riskScore += Math.min(60, criticalFindings.length * 35);
    const sampleIds = criticalFindings
      .slice(0, 3)
      .map((f) => `${f.type || "FINDING"} in ${f.fileLocation || f.id}`)
      .join("; ");
    reasons.push(
      `${criticalFindings.length} CRITICAL SecureFlow finding(s) linked to "${target || "target"}": ${sampleIds}.`,
    );
    nextSteps.push(
      "Remediate all CRITICAL security findings in SecureFlow and re-run verification before merge or deployment.",
    );
  }

  if (highFindings.length > 0) {
    riskScore += Math.min(35, highFindings.length * 20);
    const sampleIds = highFindings
      .slice(0, 3)
      .map((f) => `${f.type || "FINDING"} in ${f.fileLocation || f.id}`)
      .join("; ");
    reasons.push(`${highFindings.length} HIGH severity finding(s) open: ${sampleIds}.`);
    nextSteps.push(
      "Review HIGH severity findings and attach remediation patches or triage sign-off.",
    );
  }

  if (failedDeployments.length > 0) {
    riskScore += Math.min(30, failedDeployments.length * 20);
    const depNames = failedDeployments
      .slice(0, 3)
      .map((d) => `${d.name || d.id} (${d.environment || "env"}: ${d.state})`)
      .join(", ");
    reasons.push(
      `Teamwork Graph shows ${failedDeployments.length} failed/rolled-back recent deployment(s): ${depNames}.`,
    );
    nextSteps.push(
      `Investigate failed deployment state (${depNames}) before promoting additional changes.`,
    );
  }

  if (openBlockers.length > 0) {
    riskScore += Math.min(25, openBlockers.length * 15);
    const blockerKeys = openBlockers
      .slice(0, 5)
      .map((b) => `${b.key} (${b.status || "Open"})`)
      .join(", ");
    reasons.push(`Active Jira dependency blockers found in Teamwork Graph: ${blockerKeys}.`);
    nextSteps.push(`Resolve or clear blocking Jira work items: ${blockerKeys}.`);
  }

  if (atRiskGoals.length > 0) {
    riskScore += 10;
    const goalNames = atRiskGoals
      .slice(0, 3)
      .map((g) => `${g.name || g.id} (${g.status})`)
      .join(", ");
    reasons.push(`Linked organizational goal(s) are off-track/at-risk: ${goalNames}.`);
  }

  if (
    jiraIssue?.priority &&
    ["highest", "blocker", "critical"].includes(String(jiraIssue.priority).toLowerCase())
  ) {
    riskScore += 15;
    reasons.push(`Target Jira issue ${jiraIssue.key} carries ${jiraIssue.priority} priority.`);
  }

  if (decisionDocs.length === 0 && (riskScore >= 25 || deployments.length > 0)) {
    riskScore += 10;
    reasons.push(
      "No Confluence architecture/decision doc is linked in Teamwork Graph for an active or elevated-risk change.",
    );
    nextSteps.push(
      "Link a Confluence architecture/decision record before requesting production release approval.",
    );
  } else if (decisionDocs.length > 0) {
    const docTitles = decisionDocs
      .slice(0, 3)
      .map((d) => d.title || d.id)
      .join(", ");
    reasons.push(`Linked Confluence decision context found: ${docTitles}.`);
  }

  if (contributors.length > 0) {
    const ownerNames = contributors
      .slice(0, 4)
      .map((c) => c.displayName || c.name || c.accountId || c.id)
      .filter(Boolean)
      .join(", ");
    if (ownerNames) {
      nextSteps.push(`Notify connected owners/reviewers before acting: ${ownerNames}.`);
    }
  }

  riskScore = Math.min(100, riskScore);

  const findingsUnavailable = ["error", "rate_limited", "permission_denied"].includes(
    findingsResult.status,
  );
  const graphDiagnostics =
    graphContext.diagnostics && typeof graphContext.diagnostics === "object"
      ? graphContext.diagnostics
      : {};
  const graphHasDiagnosticsDegradation = Boolean(
    graphDiagnostics.rateLimited ||
    (Array.isArray(graphDiagnostics.partialFailures) &&
      graphDiagnostics.partialFailures.length > 0) ||
    (Array.isArray(graphDiagnostics.missingScopes) && graphDiagnostics.missingScopes.length > 0),
  );
  const graphDegraded =
    ["rate_limited", "permission_denied", "partial", "error"].includes(graphContext.status) ||
    graphHasDiagnosticsDegradation;

  let recommendedGate = "CLEAR_TO_PROCEED";
  if (
    criticalFindings.length > 0 ||
    (highFindings.length > 0 && (failedDeployments.length > 0 || openBlockers.length > 0))
  ) {
    recommendedGate = "BLOCK_AND_REMEDIATE";
  } else if (failedDeployments.length > 0 || openBlockers.length > 0 || highFindings.length > 0) {
    recommendedGate = "HOLD_FOR_REVIEW";
  } else if (riskScore >= 15 || graphDegraded || findingsUnavailable) {
    recommendedGate = "REQUIRE_REVIEW";
  }

  if (graphContext.status === "rate_limited" || graphDiagnostics.rateLimited) {
    reasons.push(
      `Teamwork Graph rate limit encountered; wait ${graphDiagnostics.retryAfterSeconds ?? "briefly"}s before relying on full graph coverage.`,
    );
  }
  if (
    graphContext.status === "error" ||
    (Array.isArray(graphDiagnostics.partialFailures) &&
      graphDiagnostics.partialFailures.length > 0 &&
      graphContext.status === "ok")
  ) {
    reasons.push(
      graphDiagnostics.partialFailures?.[0] ||
        "Teamwork Graph query encountered an upstream error; organizational context may be incomplete.",
    );
    nextSteps.push(
      "Re-query Teamwork Graph or verify upstream Jira/Confluence connectivity before releasing.",
    );
  }
  if (findingsUnavailable) {
    reasons.push(
      findingsResult.message ||
        `SecureFlow findings lookup reported ${findingsResult.status}; live vulnerability coverage is incomplete.`,
    );
    nextSteps.push(
      "Verify SecureFlow API URL, Personal API Token scopes, or retry once rate limits clear.",
    );
  }
  if (graphContext.diagnostics?.missingScopes?.length > 0) {
    reasons.push(
      `Partial context due to missing Teamwork Graph / product permissions: ${graphContext.diagnostics.missingScopes.join(", ")}.`,
    );
  }
  if (
    graphContext.status === "empty" &&
    relevantFindings.length === 0 &&
    !findingsUnavailable &&
    reasons.length === 0
  ) {
    reasons.push(
      `No linked Teamwork Graph edges or open SecureFlow findings were reported for "${target || "this item"}".`,
    );
    nextSteps.push(
      "Link related Jira issues, Confluence decision docs, or connect your SecureFlow API instance if context is expected.",
    );
  }

  let riskLevel = "LOW";
  if (riskScore >= 70) riskLevel = "CRITICAL";
  else if (riskScore >= 40) riskLevel = "HIGH";
  else if (riskScore >= 15) riskLevel = "MEDIUM";

  return {
    recommendedGate,
    riskLevel,
    riskScore,
    reasons,
    nextSteps,
    metrics: {
      relatedIssuesCount: relatedIssues.length,
      openBlockersCount: openBlockers.length,
      decisionDocsCount: decisionDocs.length,
      deploymentsCount: deployments.length,
      failedDeploymentsCount: failedDeployments.length,
      goalsCount: goals.length,
      contributorsCount: contributors.length,
      findingsCount: relevantFindings.length,
      criticalFindingsCount: criticalFindings.length,
      highFindingsCount: highFindings.length,
    },
  };
}
