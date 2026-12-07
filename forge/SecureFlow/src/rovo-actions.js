/**
 * Assignable Rovo & Teamwork Graph action handlers for SecureFlow.
 *
 * Unifies `#2215` (Teamwork Graph correlation, UI panel context, push context)
 * and `#2216` (Rovo agent skills, typed `outputs` / `outputContext`, RBAC checks,
 * Confluence decision search, release readiness gating, and Jira remediation mutations).
 */

import { kvs } from "@forge/kvs";
import { analyzeWorkContext } from "./context-analyzer.js";
import { fetchSecureFlowFindings } from "./secureflow-client.js";
import { fetchUnifiedTeamworkContext, pushContextToTeamworkGraph } from "./teamwork-graph.js";
import {
  AtlassianApiError,
  RateLimitError,
  checkJiraPermissions,
  fetchConfiguredSecureFlowFindings,
  fetchCurrentJiraUser,
  fetchJiraIssue,
  postJiraComment,
  queryTeamworkGraphRelations,
  resolveForgeApi,
  searchConfluencePages,
  searchJiraIssuesByTarget,
  updateJiraIssue,
} from "./atlassian-client.js";
import {
  SEVERITY_RANK,
  ValidationError,
  extractPayload,
  isJiraIssueKey,
  normalizeAssigneeAccountId,
  normalizeEnvironment,
  normalizeJiraKey,
  normalizeLabel,
  normalizeOptionalBoolean,
  normalizeOptionalInteger,
  normalizeOptionalString,
  normalizePriority,
  normalizeRequiredString,
  normalizeSeverity,
  normalizeSpaceKey,
  parseChecklistItems,
} from "./validation.js";

function mapFindingSeverity(finding) {
  const raw = String(finding?.severity ?? finding?.level ?? "MEDIUM").toUpperCase();
  return SEVERITY_RANK[raw] ? raw : "MEDIUM";
}

function highestSeverityOf(severities) {
  let highest = null;
  let bestRank = 0;
  for (const level of severities) {
    const normalized = String(level ?? "").toUpperCase();
    const rank = SEVERITY_RANK[normalized] ?? 0;
    if (rank > bestRank) {
      bestRank = rank;
      highest = normalized;
    }
  }
  return highest;
}

function mapJiraPriorityToSeverity(priority) {
  const normalized = String(priority ?? "").toLowerCase();
  if (normalized === "highest" || normalized === "blocker") {
    return "CRITICAL";
  }
  if (normalized === "high") {
    return "HIGH";
  }
  if (normalized === "medium") {
    return "MEDIUM";
  }
  if (normalized === "low" || normalized === "lowest") {
    return "LOW";
  }
  return null;
}

function extractContextIds(request) {
  const ctx = request?.context ?? {};
  const ext = ctx.extension ?? {};
  const issueKey = ext.issue?.key || ctx.jira?.issue?.key || "";
  const issueId = ext.issue?.id || ctx.jira?.issue?.id || "";
  const pageId = ext.content?.id || ctx.confluence?.content?.id || "";
  const spaceId = ext.space?.id || ctx.confluence?.space?.id || "";
  const cloudId = ctx.cloudId || "";

  return { cloudId, issueKey, issueId, pageId, spaceId };
}

function buildEffectiveDeps(deps = {}) {
  const resolvedApi = resolveForgeApi(deps);
  return {
    api: resolvedApi,
    forgeApi: resolvedApi,
    kvsClient: deps.kvsClient ?? kvs,
    fetchFn:
      deps.fetchFn ?? (typeof resolvedApi?.fetch === "function" ? resolvedApi.fetch : undefined),
    env: deps.env ?? process.env,
    sleep: deps.sleep,
    graphClient: deps.graphClient,
  };
}

/**
 * Shared security + Teamwork Graph context builder powering UI Kit panels,
 * `pushTeamworkContext`, and `triageSecurityContext`.
 */
export async function buildCombinedContext(params = {}, deps = {}) {
  const safeParams = params && typeof params === "object" ? params : {};
  const {
    target = "",
    entityRef = "",
    issueKey = "",
    issueId = "",
    pageId = "",
    spaceId = "",
    cloudId = "",
    severityFilter,
  } = safeParams;
  const effectiveDeps = buildEffectiveDeps(deps);
  const effectiveTarget = target || entityRef || issueKey || (pageId ? `confluence:${pageId}` : "");

  const [graphSettled, findingsSettled] = await Promise.allSettled([
    fetchUnifiedTeamworkContext(
      {
        entityRef: effectiveTarget,
        cloudId,
        issueKey,
        issueId,
        pageId,
        spaceId,
      },
      effectiveDeps,
    ),
    fetchSecureFlowFindings({ target: effectiveTarget }, effectiveDeps),
  ]);

  const graphContext =
    graphSettled.status === "fulfilled" &&
    graphSettled.value &&
    typeof graphSettled.value === "object"
      ? graphSettled.value
      : {
          status: "error",
          entityRef: effectiveTarget,
          entityAri: "",
          jiraIssue: null,
          confluencePage: null,
          goals: [],
          relatedIssues: [],
          decisionDocs: [],
          deployments: [],
          contributors: [],
          storedContextNodes: [],
          diagnostics: {
            sourcesQueried: [],
            partialFailures: [
              graphSettled.status === "rejected" && graphSettled.reason instanceof Error
                ? graphSettled.reason.message
                : "Failed to query Teamwork Graph context.",
            ],
            missingScopes: [],
            retryAfterSeconds: null,
            rateLimited: false,
            usedPersistedQuery: false,
          },
        };

  const findingsResult =
    findingsSettled.status === "fulfilled" &&
    findingsSettled.value &&
    typeof findingsSettled.value === "object"
      ? findingsSettled.value
      : {
          status: "error",
          findings: [],
          total: 0,
          message:
            findingsSettled.status === "rejected" && findingsSettled.reason instanceof Error
              ? findingsSettled.reason.message
              : "Failed to query SecureFlow findings endpoint.",
        };

  const analysis = analyzeWorkContext({
    target: effectiveTarget,
    severityFilter,
    jiraIssue: graphContext.jiraIssue,
    graphContext,
    findingsResult,
  });

  return {
    target: effectiveTarget,
    teamworkGraph: graphContext,
    securityFindings: findingsResult,
    analysis,
  };
}

function buildRemediationAdf({ issueKey, summaryTitle, checklistItems, severity }) {
  const headerBadge = severity ? `[${severity}] ` : "";
  return {
    version: 1,
    type: "doc",
    content: [
      {
        type: "heading",
        attrs: { level: 3 },
        content: [{ type: "text", text: `${headerBadge}${summaryTitle}` }],
      },
      {
        type: "paragraph",
        content: [
          {
            type: "text",
            text: `SecureFlow Rovo remediation checklist generated for ${issueKey}:`,
          },
        ],
      },
      {
        type: "bulletList",
        content: checklistItems.map((item) => ({
          type: "listItem",
          content: [
            {
              type: "paragraph",
              content: [{ type: "text", text: `[ ] ${item}` }],
            },
          ],
        })),
      },
      {
        type: "paragraph",
        content: [
          {
            type: "text",
            text: "Generated by SecureFlow Security Agent using user-scoped Jira & Teamwork Graph verification.",
            marks: [{ type: "em" }],
          },
        ],
      },
    ],
  };
}

function formatActionError(err, fallbackFields) {
  const message =
    err instanceof Error ? err.message : "Unexpected error executing SecureFlow action.";
  const errorCode =
    err instanceof ValidationError
      ? "VALIDATION_ERROR"
      : err instanceof AtlassianApiError
        ? err.code
        : "INTERNAL_ERROR";

  return {
    ok: false,
    ...fallbackFields,
    error: message,
    errorCode,
    ...(err instanceof RateLimitError && err.retryAfterSeconds !== null
      ? { retryAfterSeconds: err.retryAfterSeconds, retryable: true, status: "rate_limited" }
      : {}),
  };
}

/**
 * Rovo Action 1 (`triage-security-context`, GET):
 * Correlates Jira issue context, Teamwork Graph nodes, optional SecureFlow
 * findings, Confluence runbooks, and RBAC permission status.
 */
export async function triageSecurityContext(event, deps = {}) {
  const effectiveDeps = buildEffectiveDeps(deps);
  const forgeApi = effectiveDeps.forgeApi;
  const env = effectiveDeps.env;
  const payload = extractPayload(event);
  const ctxIds = extractContextIds(event);

  const rawTarget =
    typeof payload.target === "string" && payload.target.trim() !== ""
      ? payload.target
      : ctxIds.issueKey || ctxIds.pageId || event?.context?.jira?.project?.key || "";

  let target;
  let severityFilter;
  try {
    target = normalizeRequiredString(rawTarget, "target", 200);
    severityFilter = normalizeSeverity(payload.severityFilter, "severityFilter");
  } catch (err) {
    return formatActionError(err, {
      target: String(payload.target ?? rawTarget ?? ""),
      targetType: "unknown",
      jiraKey: null,
      summary: err instanceof Error ? err.message : "Invalid input.",
      findingsCount: 0,
      highestSeverity: null,
      recommendedActions: "Provide a valid Jira key, PR reference, or repository slug.",
      permissionStatus: "unverified",
    });
  }

  const targetType = isJiraIssueKey(target) ? "jira-issue" : "repository-or-pr";
  const normalizedJiraKey =
    targetType === "jira-issue" ? target.toUpperCase() : ctxIds.issueKey || null;

  try {
    const permCheck = await checkJiraPermissions({
      issueKey: normalizedJiraKey ?? undefined,
      permissions: ["BROWSE_PROJECTS", "ADD_COMMENTS", "EDIT_ISSUES"],
      forgeApi,
    });

    const permissionStatus = permCheck.assumedFromMock
      ? "verified (session fallback)"
      : permCheck.allowed
        ? `verified (${permCheck.granted.join(", ")})`
        : `partial (${permCheck.granted.join(", ") || "none"}; missing: ${permCheck.missing.join(", ")})`;

    if (!permCheck.assumedFromMock && !permCheck.granted.includes("BROWSE_PROJECTS")) {
      return {
        ok: false,
        status: "permission_denied",
        target,
        targetType,
        jiraKey: normalizedJiraKey,
        summary: `User lacks Jira BROWSE_PROJECTS permission for ${target}.`,
        findingsCount: 0,
        highestSeverity: null,
        recommendedActions:
          "Request Jira BROWSE_PROJECTS access on the project or rerun with an authorized account.",
        permissionStatus,
        error: "Missing Jira permission: BROWSE_PROJECTS.",
        errorCode: "PERMISSION_DENIED",
      };
    }

    const combinedPromise = buildCombinedContext(
      {
        target,
        issueKey: normalizedJiraKey ?? "",
        issueId: ctxIds.issueId,
        pageId: !normalizedJiraKey ? ctxIds.pageId : "",
        spaceId: ctxIds.spaceId,
        cloudId: ctxIds.cloudId,
        severityFilter,
      },
      effectiveDeps,
    );

    const directIssuePromise = normalizedJiraKey
      ? fetchJiraIssue(normalizedJiraKey, { forgeApi })
      : searchJiraIssuesByTarget(target, { maxResults: 5, forgeApi }).catch((err) => {
          if (
            err instanceof RateLimitError ||
            (err instanceof AtlassianApiError && err.status === 403)
          ) {
            throw err;
          }
          return [];
        });

    const [combined, directIssueResult] = await Promise.all([combinedPromise, directIssuePromise]);

    const relatedIssues = (
      Array.isArray(directIssueResult)
        ? directIssueResult
        : directIssueResult
          ? [directIssueResult]
          : []
    ).filter((item) => item && typeof item === "object");
    const primaryIssue = relatedIssues[0] ?? combined.teamworkGraph.jiraIssue ?? null;

    if (normalizedJiraKey && !primaryIssue && !combined.teamworkGraph.jiraIssue) {
      return {
        ok: false,
        target,
        targetType,
        jiraKey: normalizedJiraKey,
        summary: `Jira issue ${normalizedJiraKey} was not found or is not accessible to the invoking user.`,
        findingsCount: 0,
        highestSeverity: null,
        recommendedActions: "Confirm the Jira issue key exists and that you have browse access.",
        permissionStatus,
        error: `Jira issue ${normalizedJiraKey} not found.`,
        errorCode: "NOT_FOUND",
      };
    }

    const confluenceTopic =
      typeof primaryIssue?.summary === "string" && primaryIssue.summary.trim()
        ? `${target} ${primaryIssue.summary.slice(0, 60)}`
        : target;
    let confluenceMatches = [];
    try {
      confluenceMatches = await searchConfluencePages(confluenceTopic, { limit: 3, forgeApi });
    } catch (confErr) {
      if (!(
        confErr instanceof AtlassianApiError &&
        (confErr.status === 403 || confErr.status >= 500)
      )) {
        throw confErr;
      }
      confluenceMatches = [];
    }

    const directFindings = await fetchConfiguredSecureFlowFindings(target, {
      env,
      forgeApi,
      fetchFn: effectiveDeps.fetchFn,
    });
    const combinedFindingsList =
      combined.securityFindings.findings?.length > 0
        ? combined.securityFindings.findings
        : Array.isArray(directFindings.findings)
          ? directFindings.findings
          : [];

    const minRank = severityFilter ? SEVERITY_RANK[severityFilter] : 0;
    const filteredFindings = combinedFindingsList
      .filter((finding) => finding && typeof finding === "object")
      .filter((finding) => SEVERITY_RANK[mapFindingSeverity(finding)] >= minRank);

    const jiraSeverities = relatedIssues
      .map((issue) => mapJiraPriorityToSeverity(issue.priority))
      .filter((sev) => sev && SEVERITY_RANK[sev] >= minRank);
    const highestSeverity = highestSeverityOf([
      ...filteredFindings.map((finding) => mapFindingSeverity(finding)),
      ...jiraSeverities,
    ]);
    const findingsCount =
      filteredFindings.length > 0 ? filteredFindings.length : relatedIssues.length;

    const actions = [];
    if (primaryIssue) {
      actions.push(`Review Jira ${primaryIssue.key} (${primaryIssue.status})`);
    } else {
      actions.push(`Run SecureFlow CLI scan on "${target}" to index live findings`);
    }
    if (confluenceMatches.length > 0) {
      actions.push(`Inspect Confluence doc "${confluenceMatches[0].title}"`);
    } else if (combined.teamworkGraph.decisionDocs?.length > 0) {
      actions.push(
        `Inspect Teamwork Graph decision doc "${combined.teamworkGraph.decisionDocs[0].title}"`,
      );
    } else {
      actions.push(`Call correlate-confluence-decisions for ADR/runbook guidance on "${target}"`);
    }
    if ((permCheck.assumedFromMock || permCheck.granted.includes("ADD_COMMENTS")) && primaryIssue) {
      actions.push("Preview or post remediation steps via post-remediation-checklist");
    }

    const issueSummaryText = primaryIssue
      ? `Primary Jira ${primaryIssue.key}: "${primaryIssue.summary}" [${primaryIssue.status}, priority ${primaryIssue.priority ?? "unset"}]`
      : `No Jira issues matched "${target}"`;
    const totalDocs = Math.max(
      confluenceMatches.length,
      combined.teamworkGraph.decisionDocs?.length ?? 0,
    );
    const summary = [
      issueSummaryText,
      `matched issues: ${relatedIssues.length}`,
      `Confluence docs: ${totalDocs}`,
      combined.securityFindings.status === "ok" || directFindings.configured
        ? `SecureFlow findings: ${filteredFindings.length}`
        : "SecureFlow API: optional live feed not configured",
    ].join(" | ");

    return {
      ok: true,
      target,
      targetType,
      jiraKey: primaryIssue?.key ?? normalizedJiraKey,
      severityFilter: severityFilter ?? "ALL",
      summary,
      findingsCount,
      highestSeverity,
      recommendedActions: actions.join("; "),
      permissionStatus,
      issueDetails: relatedIssues,
      confluenceMatches,
      findings: filteredFindings,
      jiraIssue: combined.teamworkGraph.jiraIssue ?? primaryIssue,
      confluencePage: combined.teamworkGraph.confluencePage,
      teamworkGraph: {
        status: combined.teamworkGraph.status,
        entityAri: combined.teamworkGraph.entityAri,
        goals: combined.teamworkGraph.goals,
        relatedIssues: combined.teamworkGraph.relatedIssues,
        decisionDocs: combined.teamworkGraph.decisionDocs,
        deployments: combined.teamworkGraph.deployments,
        contributors: combined.teamworkGraph.contributors,
        storedContextNodes: combined.teamworkGraph.storedContextNodes,
        diagnostics: combined.teamworkGraph.diagnostics,
      },
      securityFindings: {
        status:
          combined.securityFindings.status !== "unconfigured"
            ? combined.securityFindings.status
            : directFindings.configured
              ? directFindings.status || "ok"
              : "unconfigured",
        total: filteredFindings.length,
        findings: filteredFindings,
        message: combined.securityFindings.message ?? directFindings.note ?? null,
      },
      triageGuidance: {
        recommendedGate: combined.analysis.recommendedGate,
        riskLevel: combined.analysis.riskLevel,
        riskScore: combined.analysis.riskScore,
        reasons: combined.analysis.reasons,
        nextSteps: combined.analysis.nextSteps,
        metrics: combined.analysis.metrics,
      },
    };
  } catch (err) {
    return formatActionError(err, {
      target,
      targetType,
      jiraKey: normalizedJiraKey,
      summary: err instanceof Error ? err.message : "Security context triage failed.",
      findingsCount: 0,
      highestSeverity: null,
      recommendedActions: "Inspect Jira/Confluence permissions or retry after rate limits clear.",
      permissionStatus: err instanceof AtlassianApiError && err.status === 403 ? "denied" : "error",
    });
  }
}

/**
 * Rovo Action 2 (`query-teamwork-context`, GET):
 * Correlates Jira issues, Confluence pages, and Atlassian Teamwork Graph edges.
 */
export async function queryTeamworkContext(event, deps = {}) {
  const effectiveDeps = buildEffectiveDeps(deps);
  const forgeApi = effectiveDeps.forgeApi;
  const payload = extractPayload(event);
  const ctxIds = extractContextIds(event);

  const rawEntityRef =
    (typeof payload.entityRef === "string" ? payload.entityRef.trim() : "") ||
    ctxIds.issueKey ||
    (ctxIds.pageId ? String(ctxIds.pageId) : "");

  let entityRef;
  let includeGraphRelations;
  try {
    entityRef = normalizeRequiredString(rawEntityRef, "entityRef", 200);
    includeGraphRelations = normalizeOptionalBoolean(
      payload.includeGraphRelations,
      "includeGraphRelations",
      true,
    );
  } catch (err) {
    return formatActionError(err, {
      entityRef: String(payload.entityRef ?? rawEntityRef ?? ""),
      resolvedAri: null,
      jiraCount: 0,
      confluenceCount: 0,
      graphRelationsCount: 0,
      contextSummary: err instanceof Error ? err.message : "Invalid entityRef.",
    });
  }

  const issueKeyMatch = entityRef.match(/^[A-Z][A-Z0-9_]+-\d+$/i);
  const normalizedKey = issueKeyMatch ? issueKeyMatch[0].toUpperCase() : ctxIds.issueKey;

  try {
    const graphContext = await fetchUnifiedTeamworkContext(
      {
        entityRef,
        cloudId: ctxIds.cloudId,
        issueKey: normalizedKey,
        issueId: ctxIds.issueId,
        pageId: !issueKeyMatch ? ctxIds.pageId : "",
        spaceId: ctxIds.spaceId,
      },
      effectiveDeps,
    );

    if (graphContext.status === "rate_limited") {
      return {
        ok: false,
        status: "rate_limited",
        retryable: true,
        retryAfterSeconds: graphContext.diagnostics.retryAfterSeconds ?? 5,
        entityRef,
        resolvedAri: graphContext.entityAri || null,
        jiraCount: 0,
        confluenceCount: 0,
        graphRelationsCount: 0,
        contextSummary:
          graphContext.diagnostics.partialFailures[0] || "Teamwork Graph rate limit exceeded.",
        error: graphContext.diagnostics.partialFailures[0] || "Teamwork Graph rate limit exceeded.",
        errorCode: "RATE_LIMITED",
        teamworkGraph: graphContext,
      };
    }

    if (graphContext.status === "permission_denied") {
      return {
        ok: false,
        status: "permission_denied",
        missingScopes: graphContext.diagnostics.missingScopes,
        entityRef,
        resolvedAri: graphContext.entityAri || null,
        jiraCount: 0,
        confluenceCount: 0,
        graphRelationsCount: 0,
        contextSummary:
          graphContext.diagnostics.partialFailures[0] ||
          "Missing Teamwork Graph permissions for the current user.",
        error:
          graphContext.diagnostics.partialFailures[0] ||
          "Missing Teamwork Graph permissions for the current user.",
        errorCode: "PERMISSION_DENIED",
        teamworkGraph: graphContext,
      };
    }

    const resolvedAri =
      graphContext.entityAri ||
      (entityRef.startsWith("ari:")
        ? entityRef
        : graphContext.jiraIssue?.id
          ? `ari:cloud:jira::issue/${graphContext.jiraIssue.id}`
          : graphContext.confluencePage?.id
            ? `ari:cloud:confluence::page/${graphContext.confluencePage.id}`
            : null);

    const initialJiraIssues = graphContext.jiraIssue
      ? [graphContext.jiraIssue, ...(graphContext.relatedIssues ?? [])]
      : (graphContext.relatedIssues ?? []);

    let fallbackGraph = { available: graphContext.status === "ok", edges: [], note: null };
    const ranCuratedGraph =
      Array.isArray(graphContext.diagnostics?.sourcesQueried) &&
      graphContext.diagnostics.sourcesQueried.includes("teamwork_graph_curated_issue");
    if (includeGraphRelations && !ranCuratedGraph) {
      try {
        fallbackGraph = await queryTeamworkGraphRelations(entityRef, { resolvedAri, forgeApi });
      } catch (graphErr) {
        if (!(graphErr instanceof AtlassianApiError)) {
          throw graphErr;
        }
        if (initialJiraIssues.length === 0) {
          throw graphErr;
        }
        fallbackGraph = { available: false, edges: [], note: graphErr.message };
        if (graphErr instanceof RateLimitError) {
          graphContext.diagnostics.rateLimited = true;
          graphContext.diagnostics.retryAfterSeconds =
            graphContext.diagnostics.retryAfterSeconds ?? graphErr.retryAfterSeconds ?? 5;
        } else if (graphErr.status === 403) {
          graphContext.diagnostics.missingScopes.push("read:graph:issue:jira");
        }
      }
      if (!fallbackGraph.available && fallbackGraph.note) {
        graphContext.diagnostics.partialFailures = Array.from(
          new Set([...(graphContext.diagnostics.partialFailures ?? []), fallbackGraph.note]),
        );
        if (graphContext.status === "empty" || graphContext.status === "ok") {
          graphContext.status = initialJiraIssues.length > 0 ? "partial" : "error";
        }
      }
    }

    let confluencePages = [];
    try {
      confluencePages = await searchConfluencePages(entityRef, { limit: 5, forgeApi });
    } catch (confErr) {
      if (!(
        confErr instanceof AtlassianApiError &&
        (confErr.status === 403 || confErr.status >= 500)
      )) {
        throw confErr;
      }
    }

    const jiraIssues = initialJiraIssues;
    const confluenceCount = Math.max(
      confluencePages.length,
      graphContext.decisionDocs?.length ?? 0,
      graphContext.confluencePage ? 1 : 0,
    );
    const graphRelationsCount =
      (graphContext.goals?.length ?? 0) +
      (graphContext.deployments?.length ?? 0) +
      (graphContext.decisionDocs?.length ?? 0) +
      fallbackGraph.edges.length;

    const note =
      fallbackGraph.note ??
      graphContext.diagnostics?.partialFailures?.[0] ??
      (graphRelationsCount > 0 ? "live" : graphContext.status);

    return {
      ok: true,
      status: graphContext.status,
      entityRef,
      resolvedAri,
      jiraCount: jiraIssues.length,
      confluenceCount,
      graphRelationsCount,
      contextSummary: `Entity "${entityRef}" | Jira issues: ${jiraIssues.length} | Confluence pages: ${confluenceCount} | Teamwork Graph edges: ${graphRelationsCount} (${note})`,
      jiraIssues,
      confluencePages,
      teamworkGraph: graphContext,
    };
  } catch (err) {
    return formatActionError(err, {
      entityRef,
      resolvedAri: null,
      jiraCount: 0,
      confluenceCount: 0,
      graphRelationsCount: 0,
      contextSummary: err instanceof Error ? err.message : "Teamwork Graph query failed.",
    });
  }
}

/**
 * Rovo & Connector Action (`push-teamwork-context`, CREATE):
 * Pushes structured SecureFlow finding & risk verdict nodes onto Jira,
 * Confluence, or Teamwork Graph (`#2215`).
 */
export async function pushTeamworkContext(request, deps = {}) {
  const effectiveDeps = buildEffectiveDeps(deps);
  const input = extractPayload(request);
  const ctxIds = extractContextIds(request);
  const rawEntityRef =
    (typeof input.entityRef === "string" ? input.entityRef.trim() : "") ||
    ctxIds.issueKey ||
    (ctxIds.pageId ? `confluence:${ctxIds.pageId}` : "");

  let entityRef;
  let summary;
  try {
    entityRef = normalizeRequiredString(
      input.entityRef !== undefined && input.entityRef !== null ? input.entityRef : rawEntityRef,
      "entityRef",
      200,
    );
    summary = normalizeOptionalString(input.summary, "summary", 1000) ?? "";
  } catch (err) {
    return formatActionError(err, {
      entityRef: String(input.entityRef ?? rawEntityRef ?? ""),
      pushedTargets: [],
      rejectedObjects: [],
      missingScopes: [],
      rateLimited: false,
      retryAfterSeconds: null,
      errors: [err instanceof Error ? err.message : "Invalid entityRef parameter."],
    });
  }

  const issueKeyMatch = entityRef.match(/^[A-Z][A-Z0-9_]+-\d+$/i);
  const resolvedIssueKey = issueKeyMatch ? issueKeyMatch[0].toUpperCase() : ctxIds.issueKey;

  try {
    const combined = await buildCombinedContext(
      {
        target: entityRef,
        issueKey: resolvedIssueKey,
        issueId: ctxIds.issueId,
        pageId: !resolvedIssueKey ? ctxIds.pageId : "",
        spaceId: ctxIds.spaceId,
        cloudId: ctxIds.cloudId,
      },
      effectiveDeps,
    );

    const pushResult = await pushContextToTeamworkGraph(
      {
        entityRef,
        issueKey: resolvedIssueKey,
        issueId: combined.teamworkGraph.jiraIssue?.id || ctxIds.issueId,
        pageId: !resolvedIssueKey ? ctxIds.pageId : "",
        findings: combined.securityFindings.findings,
        analysis: combined.analysis,
        summary,
      },
      effectiveDeps,
    );

    return {
      ok: pushResult.ok,
      entityRef,
      pushedTargets: pushResult.pushedTargets,
      rejectedObjects: pushResult.rejectedObjects,
      missingScopes: pushResult.missingScopes,
      rateLimited: pushResult.rateLimited,
      retryAfterSeconds: pushResult.retryAfterSeconds,
      errors: pushResult.errors,
      recommendation: combined.analysis,
    };
  } catch (err) {
    return formatActionError(err, {
      entityRef,
      pushedTargets: [],
      rejectedObjects: [],
      missingScopes: [],
      rateLimited: false,
      retryAfterSeconds: null,
      errors: [err instanceof Error ? err.message : "Failed to push Teamwork Graph context."],
    });
  }
}

/**
 * Rovo Action 3 (`correlate-confluence-decisions`, GET):
 * Searches Confluence ADRs, security waivers, and incident runbooks.
 */
export async function correlateConfluenceDecisions(event, deps = {}) {
  const forgeApi = resolveForgeApi(deps);
  const payload = extractPayload(event);

  let topic;
  let spaceKey;
  let limit;
  try {
    topic = normalizeRequiredString(payload.topic, "topic", 200);
    spaceKey = normalizeSpaceKey(payload.spaceKey);
    limit = normalizeOptionalInteger(payload.limit, "limit", { min: 1, max: 10, defaultValue: 5 });
  } catch (err) {
    return formatActionError(err, {
      topic: String(payload.topic ?? ""),
      pagesFound: 0,
      topPageTitle: null,
      topPageUrl: null,
      decisionSummary: err instanceof Error ? err.message : "Invalid Confluence search parameters.",
    });
  }

  try {
    const pages = await searchConfluencePages(topic, { spaceKey, limit, forgeApi });
    const topPage = pages[0] ?? null;
    const decisionSummary =
      pages.length > 0
        ? `Found ${pages.length} Confluence page(s) matching "${topic}": ${pages
            .map((page) => page.title)
            .join(", ")}.`
        : `No accessible Confluence pages matched "${topic}"${spaceKey ? ` in space ${spaceKey}` : ""}.`;

    return {
      ok: true,
      topic,
      pagesFound: pages.length,
      topPageTitle: topPage?.title ?? null,
      topPageUrl: topPage?.url ?? null,
      decisionSummary,
      pages,
    };
  } catch (err) {
    return formatActionError(err, {
      topic,
      pagesFound: 0,
      topPageTitle: null,
      topPageUrl: null,
      decisionSummary: err instanceof Error ? err.message : "Confluence correlation failed.",
    });
  }
}

/**
 * Rovo Action 4 (`evaluate-release-readiness`, GET):
 * Aggregates triage context and Teamwork Graph links into PASS / REVIEW / BLOCKED.
 */
export async function evaluateReleaseReadiness(event, deps = {}) {
  const effectiveDeps = buildEffectiveDeps(deps);
  const payload = extractPayload(event);

  let target;
  let environment;
  let maxAllowedSeverity;
  try {
    target = normalizeRequiredString(payload.target, "target", 200);
    environment = normalizeEnvironment(payload.environment);
    maxAllowedSeverity = normalizeSeverity(
      payload.maxAllowedSeverity,
      "maxAllowedSeverity",
      environment === "production" ? "HIGH" : "CRITICAL",
    );
  } catch (err) {
    return formatActionError(err, {
      target: String(payload.target ?? ""),
      verdict: "BLOCKED",
      riskScore: 100,
      blockingFactors: err instanceof Error ? err.message : "Invalid readiness parameters.",
      evidenceSummary: "Validation error prevented readiness evaluation.",
    });
  }

  try {
    const [triage, graphContext] = await Promise.all([
      triageSecurityContext({ payload: { target } }, effectiveDeps),
      queryTeamworkContext(
        { payload: { entityRef: target, includeGraphRelations: true } },
        effectiveDeps,
      ),
    ]);

    if (!triage.ok) {
      return {
        ok: false,
        target,
        verdict: "BLOCKED",
        riskScore: 100,
        blockingFactors: triage.error ?? triage.summary,
        evidenceSummary: `Triage check failed: ${triage.summary}`,
        error: triage.error,
        errorCode: triage.errorCode,
      };
    }

    const thresholdRank = SEVERITY_RANK[maxAllowedSeverity];
    const blockers = [];
    const warnings = [];
    let riskScore = 0;

    for (const finding of triage.findings ?? []) {
      if (!finding || typeof finding !== "object") continue;
      const sev = mapFindingSeverity(finding);
      if (SEVERITY_RANK[sev] >= thresholdRank) {
        blockers.push(
          `Open ${sev} finding: ${finding.title ?? finding.ruleId ?? finding.id ?? "security finding"}`,
        );
        riskScore += sev === "CRITICAL" ? 45 : 30;
      } else {
        riskScore += sev === "MEDIUM" ? 15 : 5;
      }
    }

    for (const issue of triage.issueDetails ?? []) {
      if (!issue || typeof issue !== "object") continue;
      const doneStatuses = new Set(["done", "resolved", "closed", "verified"]);
      const isClosed = doneStatuses.has(String(issue.status ?? "").toLowerCase());
      const mappedSeverity = mapJiraPriorityToSeverity(issue.priority);
      if (!isClosed && mappedSeverity && SEVERITY_RANK[mappedSeverity] >= thresholdRank) {
        blockers.push(`Unresolved Jira ${issue.key} [${issue.status}, ${issue.priority}]`);
        riskScore += mappedSeverity === "CRITICAL" ? 40 : 25;
      } else if (!isClosed) {
        riskScore += 10;
      }
    }

    if (
      (triage.confluenceMatches?.length ?? 0) === 0 &&
      (graphContext.confluenceCount ?? 0) === 0
    ) {
      riskScore += 15;
    }

    const graphDiagnostics = graphContext.teamworkGraph?.diagnostics ?? {};
    const graphDegraded =
      !graphContext.ok ||
      ["rate_limited", "permission_denied", "partial", "error"].includes(graphContext.status) ||
      Boolean(graphDiagnostics.rateLimited) ||
      (Array.isArray(graphDiagnostics.partialFailures) &&
        graphDiagnostics.partialFailures.length > 0) ||
      (Array.isArray(graphDiagnostics.missingScopes) && graphDiagnostics.missingScopes.length > 0);
    if (graphDegraded) {
      const detail =
        graphContext.error || graphDiagnostics.partialFailures?.[0] || graphContext.contextSummary;
      warnings.push(
        `Teamwork Graph correlation incomplete (${graphContext.errorCode ?? graphContext.status ?? "ERROR"}): ${detail}`,
      );
      riskScore += 35;
    }

    if (["error", "rate_limited", "permission_denied"].includes(triage.securityFindings?.status)) {
      warnings.push(
        `SecureFlow findings visibility degraded (${triage.securityFindings.status}): ${triage.securityFindings.message || "check API token or rate limits"}`,
      );
      riskScore += 35;
    }

    const clampedScore = Math.min(100, riskScore);
    const verdict =
      blockers.length > 0 || clampedScore >= 70
        ? "BLOCKED"
        : clampedScore >= 30 || warnings.length > 0
          ? "REVIEW"
          : "PASS";
    const factorSummary = [...blockers, ...warnings];

    return {
      ok: true,
      target,
      verdict,
      riskScore: clampedScore,
      blockingFactors: factorSummary.length > 0 ? factorSummary.join(" | ") : "None",
      evidenceSummary: [
        `Environment: ${environment}`,
        `Threshold: ${maxAllowedSeverity}`,
        `Permissions: ${triage.permissionStatus}`,
        `Jira checked: ${graphContext.jiraCount}`,
        `Confluence docs: ${Math.max(triage.confluenceMatches?.length ?? 0, graphContext.confluenceCount ?? 0)}`,
        `Graph edges: ${graphContext.graphRelationsCount ?? 0}`,
      ].join(" | "),
    };
  } catch (err) {
    return formatActionError(err, {
      target,
      verdict: "BLOCKED",
      riskScore: 100,
      blockingFactors: err instanceof Error ? err.message : "Release readiness evaluation failed.",
      evidenceSummary: "Unexpected upstream failure during readiness correlation.",
    });
  }
}

/**
 * Rovo Action 5 (`post-remediation-checklist`, CREATE):
 * Verifies Jira ADD_COMMENTS permission and posts structured ADF remediation steps.
 */
export async function postRemediationChecklist(event, deps = {}) {
  const forgeApi = resolveForgeApi(deps);
  const payload = extractPayload(event);

  let issueKey;
  let summaryTitle;
  let checklistItems;
  let severity;
  let dryRun;
  try {
    issueKey = normalizeJiraKey(payload.issueKey, "issueKey");
    summaryTitle = normalizeRequiredString(payload.summaryTitle, "summaryTitle", 200);
    checklistItems = parseChecklistItems(payload.checklistItems);
    severity = normalizeSeverity(payload.severity, "severity", null);
    dryRun = normalizeOptionalBoolean(payload.dryRun, "dryRun", false);
  } catch (err) {
    return formatActionError(err, {
      issueKey: String(payload.issueKey ?? ""),
      commentId: null,
      posted: false,
      dryRun: Boolean(payload.dryRun),
      auditMessage: err instanceof Error ? err.message : "Invalid checklist parameters.",
    });
  }

  try {
    const permCheck = await checkJiraPermissions({
      issueKey,
      permissions: ["BROWSE_PROJECTS", "ADD_COMMENTS"],
      forgeApi,
    });
    if (!permCheck.allowed || permCheck.assumedFromMock) {
      return {
        ok: false,
        issueKey,
        commentId: null,
        posted: false,
        dryRun,
        auditMessage: `Permission denied on ${issueKey}. Missing Jira permission(s): ${permCheck.missing.join(", ")}.`,
        error: `Missing Jira permission(s): ${permCheck.missing.join(", ")}.`,
        errorCode: "PERMISSION_DENIED",
      };
    }

    const issue = await fetchJiraIssue(issueKey, { forgeApi });
    if (!issue) {
      return {
        ok: false,
        issueKey,
        commentId: null,
        posted: false,
        dryRun,
        auditMessage: `Jira issue ${issueKey} was not found or is not accessible.`,
        error: `Jira issue ${issueKey} not found.`,
        errorCode: "NOT_FOUND",
      };
    }

    const adfDocument = buildRemediationAdf({
      issueKey,
      summaryTitle,
      checklistItems,
      severity,
    });

    if (dryRun) {
      return {
        ok: true,
        issueKey,
        commentId: null,
        posted: false,
        dryRun: true,
        auditMessage: `Dry run validated permissions (${permCheck.granted.join(", ")}) for ${checklistItems.length} checklist item(s) on ${issueKey}.`,
        previewAdf: adfDocument,
      };
    }

    const created = await postJiraComment(issueKey, adfDocument, { forgeApi });
    return {
      ok: true,
      issueKey,
      commentId: created.id,
      posted: true,
      dryRun: false,
      auditMessage: `Posted remediation checklist (${checklistItems.length} items) to ${issueKey} as comment ${created.id ?? "created"}.`,
    };
  } catch (err) {
    return formatActionError(err, {
      issueKey,
      commentId: null,
      posted: false,
      dryRun,
      auditMessage: err instanceof Error ? err.message : "Failed to post remediation checklist.",
    });
  }
}

/**
 * Rovo Action 6 (`assign-security-followup`, UPDATE):
 * Verifies EDIT_ISSUES / ASSIGN_ISSUES permissions and updates Jira follow-up state.
 */
export async function assignSecurityFollowup(event, deps = {}) {
  const forgeApi = resolveForgeApi(deps);
  const payload = extractPayload(event);

  let issueKey;
  let assigneeAccountId;
  let priority;
  let addLabel;
  let dryRun;
  try {
    issueKey = normalizeJiraKey(payload.issueKey, "issueKey");
    assigneeAccountId = normalizeAssigneeAccountId(payload.assigneeAccountId);
    priority = normalizePriority(payload.priority);
    addLabel = normalizeLabel(payload.addLabel);
    dryRun = normalizeOptionalBoolean(payload.dryRun, "dryRun", false);

    if (!assigneeAccountId && !priority && !addLabel) {
      throw new ValidationError(
        "At least one update field (assigneeAccountId, priority, or addLabel) is required.",
      );
    }
  } catch (err) {
    return formatActionError(err, {
      issueKey: String(payload.issueKey ?? ""),
      updatedFields: "",
      assigneeAccountId: null,
      applied: false,
      auditMessage: err instanceof Error ? err.message : "Invalid follow-up update parameters.",
    });
  }

  try {
    const requiredPerms = ["BROWSE_PROJECTS", "EDIT_ISSUES"];
    if (assigneeAccountId) {
      requiredPerms.push("ASSIGN_ISSUES");
    }

    const permCheck = await checkJiraPermissions({
      issueKey,
      permissions: requiredPerms,
      forgeApi,
    });
    if (!permCheck.allowed || permCheck.assumedFromMock) {
      return {
        ok: false,
        issueKey,
        updatedFields: "",
        assigneeAccountId: null,
        applied: false,
        auditMessage: `Permission denied on ${issueKey}. Missing Jira permission(s): ${permCheck.missing.join(", ")}.`,
        error: `Missing Jira permission(s): ${permCheck.missing.join(", ")}.`,
        errorCode: "PERMISSION_DENIED",
      };
    }

    const issue = await fetchJiraIssue(issueKey, { forgeApi });
    if (!issue) {
      return {
        ok: false,
        issueKey,
        updatedFields: "",
        assigneeAccountId: null,
        applied: false,
        auditMessage: `Jira issue ${issueKey} was not found or is not accessible.`,
        error: `Jira issue ${issueKey} not found.`,
        errorCode: "NOT_FOUND",
      };
    }

    let resolvedAssignee = assigneeAccountId ?? null;
    if (resolvedAssignee === "self") {
      const currentUser = await fetchCurrentJiraUser({ forgeApi });
      resolvedAssignee = currentUser.accountId;
    }

    const updatedFieldList = [];
    if (resolvedAssignee) {
      updatedFieldList.push("assignee");
    }
    if (priority) {
      updatedFieldList.push("priority");
    }
    if (addLabel) {
      updatedFieldList.push("labels");
    }
    const updatedFields = updatedFieldList.join(", ");

    if (dryRun) {
      return {
        ok: true,
        issueKey,
        updatedFields,
        assigneeAccountId: resolvedAssignee,
        applied: false,
        auditMessage: `Dry run validated permissions (${permCheck.granted.join(", ")}) to update [${updatedFields}] on ${issueKey}.`,
      };
    }

    await updateJiraIssue(
      issueKey,
      {
        assigneeAccountId: resolvedAssignee,
        priority,
        addLabel,
      },
      { forgeApi },
    );

    return {
      ok: true,
      issueKey,
      updatedFields,
      assigneeAccountId: resolvedAssignee,
      applied: true,
      auditMessage: `Updated ${issueKey} fields [${updatedFields}] with verified Jira permissions (${permCheck.granted.join(", ")}).`,
    };
  } catch (err) {
    return formatActionError(err, {
      issueKey,
      updatedFields: "",
      assigneeAccountId: null,
      applied: false,
      auditMessage: err instanceof Error ? err.message : "Failed to update security follow-up.",
    });
  }
}
