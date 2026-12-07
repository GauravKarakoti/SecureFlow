/**
 * Atlassian Teamwork Graph service for the SecureFlow Forge app.
 *
 * Queries real organizational context via `api.asUser().requestTeamworkGraph(...)`
 * and Jira/Confluence REST endpoints (with strict user ACL enforcement), pushes
 * structured risk/finding context into Teamwork Graph / Jira / Confluence, and
 * degrades cleanly under 429 rate limits, missing scopes (401/403), or empty graphs.
 */

import forgeApi, { route } from "@forge/api";
import { kvs } from "@forge/kvs";
import { graph as defaultGraphClient } from "@forge/teamwork-graph";
import {
  getSecureFlowConfig,
  parseRetryAfterSeconds,
  trimTrailingSlashes,
} from "./secureflow-client.js";

const DEFAULT_MAX_RATE_LIMIT_RETRIES = 2;
const DEFAULT_BASE_BACKOFF_MS = 250;
const MAX_BACKOFF_MS = 2000;

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function readJsonSafe(res) {
  if (!res) {
    return { parsed: false, body: null };
  }
  if (typeof res.json === "function") {
    try {
      const body = await res.json();
      return { parsed: true, body };
    } catch {
      return { parsed: false, body: null };
    }
  }
  if (typeof res === "object") {
    return { parsed: true, body: res };
  }
  return { parsed: false, body: null };
}

/**
 * Determine the canonical Atlassian Resource Identifier (ARI) for an issue or page
 * when cloudId + numeric ID are known.
 */
export function buildEntityAri({ cloudId, entityType, entityId }) {
  if (!cloudId || !entityId) return "";
  if (entityType === "confluence-page") {
    return `ari:cloud:confluence:${cloudId}:page/${entityId}`;
  }
  if (entityType === "jira-project") {
    return `ari:cloud:jira:${cloudId}:project/${entityId}`;
  }
  return `ari:cloud:jira:${cloudId}:issue/${entityId}`;
}

/**
 * Map HTTP / GraphQL errors to likely missing Forge manifest scopes so UI and Rovo
 * users receive clear remediation guidance instead of cryptic GraphQL failures.
 */
export function inferMissingScopes(errors = [], sourceHint = "") {
  const missing = new Set();
  const combined = errors
    .map(
      (e) =>
        `${e?.message || ""} ${e?.extensions?.classification || ""} ${e?.path?.join("/") || ""}`,
    )
    .join(" ")
    .toLowerCase();

  if (combined.includes("goal")) missing.add("read:graph:goal:atlassian");
  if (combined.includes("deployment") || combined.includes("artifact")) {
    missing.add("read:graph:deployment:external");
    missing.add("read:graph:pull-request:external");
  }
  if (combined.includes("confluence") || combined.includes("page")) {
    missing.add("read:graph:page:confluence");
    missing.add("read:page:confluence");
  }
  if (combined.includes("team")) missing.add("read:graph:team:atlassian");
  if (combined.includes("jira") || combined.includes("workitem") || combined.includes("issue")) {
    missing.add("read:graph:issue:jira");
  }

  if (missing.size === 0 && sourceHint) {
    missing.add(sourceHint);
  }
  return Array.from(missing);
}

function hasPermissionError(status, errors = []) {
  if (status === 401 || status === 403) return true;
  return errors.some((e) => {
    const msg = String(e?.message || "").toLowerCase();
    const cls = String(e?.extensions?.classification || e?.extensions?.code || "").toLowerCase();
    return (
      msg.includes("not permitted") ||
      msg.includes("permission") ||
      msg.includes("unauthorized") ||
      msg.includes("forbidden") ||
      msg.includes("missing scope") ||
      cls === "forbidden" ||
      cls === "unauthorized" ||
      Number(e?.extensions?.statusCode) === 401 ||
      Number(e?.extensions?.statusCode) === 403
    );
  });
}

function hasRateLimitError(status, errors = []) {
  if (status === 429) return true;
  return errors.some((e) => {
    const msg = String(e?.message || "").toLowerCase();
    const cls = String(e?.extensions?.classification || e?.extensions?.code || "").toLowerCase();
    return (
      msg.includes("rate limit") ||
      msg.includes("too many requests") ||
      cls === "rate_limited" ||
      Number(e?.extensions?.statusCode) === 429
    );
  });
}

function hasNonNullGraphValue(value) {
  if (value === null || value === undefined) return false;
  if (typeof value !== "object") return true;
  if (Array.isArray(value)) return value.length > 0;
  return Object.values(value).some((entry) => hasNonNullGraphValue(entry));
}

/**
 * Execute an Atlassian request with bounded exponential backoff on 429 responses.
 */
async function executeWithRetry(
  callFn,
  {
    maxRetries = DEFAULT_MAX_RATE_LIMIT_RETRIES,
    baseBackoffMs = DEFAULT_BASE_BACKOFF_MS,
    sleep = defaultSleep,
  } = {},
) {
  const safeMaxRetries = Math.max(
    0,
    Math.floor(Number.isFinite(Number(maxRetries)) ? Number(maxRetries) : 0),
  );
  let attempt = 0;
  let lastRateLimitRetryAfter = null;

  while (attempt <= safeMaxRetries) {
    const response = await callFn();
    if (response?.status !== 429) {
      return response;
    }

    const retryHeader = response.headers?.get?.("retry-after");
    lastRateLimitRetryAfter = parseRetryAfterSeconds(retryHeader) ?? Math.ceil((attempt + 1) * 2);

    if (attempt === safeMaxRetries) {
      return {
        ok: false,
        status: 429,
        retryAfterSeconds: lastRateLimitRetryAfter,
        headers: response.headers,
        text: async () => "Rate limit exceeded (HTTP 429).",
        json: async () => ({
          errors: [{ message: "Rate limit exceeded", extensions: { statusCode: 429 } }],
        }),
      };
    }

    const waitMs = Math.min(MAX_BACKOFF_MS, baseBackoffMs * Math.pow(2, attempt));
    await sleep(waitMs);
    attempt += 1;
  }

  return null;
}

/**
 * Invoke Teamwork Graph GraphQL API as the authenticated user (`api.asUser().requestTeamworkGraph`).
 * Gracefully translates missing user invocation context (e.g. anonymous webtrigger calls),
 * HTTP 429 rate limits, and 401/403 permission failures into typed results.
 */
export async function executeTeamworkGraphQuery(
  query,
  variables,
  { api = forgeApi, sleep = defaultSleep, maxRetries = DEFAULT_MAX_RATE_LIMIT_RETRIES } = {},
) {
  let userClient;
  try {
    userClient = api.asUser();
  } catch (err) {
    return {
      ok: false,
      kind: "permission_denied",
      missingScopes: ["asUser_context"],
      error:
        err instanceof Error
          ? `Teamwork Graph queries require an authenticated Atlassian user context: ${err.message}`
          : "Teamwork Graph queries require an authenticated Atlassian user context.",
    };
  }

  if (typeof userClient?.requestTeamworkGraph !== "function") {
    return {
      ok: false,
      kind: "error",
      error: "Teamwork Graph client method requestTeamworkGraph is unavailable on asUser().",
    };
  }

  try {
    const res = await executeWithRetry(() => userClient.requestTeamworkGraph(query, variables), {
      sleep,
      maxRetries,
    });

    if (res?.status === 429) {
      return {
        ok: false,
        kind: "rate_limited",
        retryAfterSeconds: res.retryAfterSeconds ?? 5,
        error: "Atlassian Teamwork Graph API rate limit reached (429).",
      };
    }

    let body = {};
    let parsedJson = true;
    if (res && typeof res.json === "function") {
      try {
        body = await res.json();
      } catch {
        body = {};
        parsedJson = false;
      }
    } else if (res && typeof res === "object") {
      body = res;
    }

    if (!parsedJson || !body || typeof body !== "object" || Array.isArray(body)) {
      return {
        ok: false,
        kind: "error",
        error: "Teamwork Graph returned malformed or empty JSON response.",
      };
    }

    const errors = Array.isArray(body?.errors) ? body.errors : [];
    const hasUsableData = Boolean(
      body?.data &&
      typeof body.data === "object" &&
      (errors.length === 0 || hasNonNullGraphValue(body.data)),
    );

    if (res?.ok !== false && hasUsableData) {
      return {
        ok: true,
        partial: errors.length > 0,
        data: body.data,
        errors,
        rateLimited: hasRateLimitError(res?.status, errors),
        missingScopes: hasPermissionError(res?.status, errors)
          ? inferMissingScopes(errors, "read:graph:issue:jira")
          : [],
      };
    }

    if (hasRateLimitError(res?.status, errors)) {
      return {
        ok: false,
        kind: "rate_limited",
        retryAfterSeconds: parseRetryAfterSeconds(res?.headers?.get?.("retry-after")) ?? 5,
        error: errors[0]?.message || "Teamwork Graph rate limit exceeded.",
      };
    }

    if (hasPermissionError(res?.status, errors)) {
      return {
        ok: false,
        kind: "permission_denied",
        missingScopes: inferMissingScopes(errors, "read:graph:issue:jira"),
        errors,
        error:
          errors[0]?.message || `Teamwork Graph authorization denied (HTTP ${res?.status ?? 403}).`,
      };
    }

    if (res?.ok === false) {
      return {
        ok: false,
        kind: "error",
        errors,
        error: errors[0]?.message || `Teamwork Graph request failed (HTTP ${res?.status ?? 500}).`,
      };
    }

    return {
      ok: true,
      data: body?.data ?? null,
      errors,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const lower = msg.toLowerCase();
    if (lower.includes("429") || lower.includes("rate limit")) {
      return { ok: false, kind: "rate_limited", retryAfterSeconds: 5, error: msg };
    }
    if (
      lower.includes("auth") ||
      lower.includes("token") ||
      lower.includes("context") ||
      lower.includes("permission") ||
      lower.includes("403") ||
      lower.includes("401")
    ) {
      return {
        ok: false,
        kind: "permission_denied",
        missingScopes: inferMissingScopes([{ message: msg }], "asUser_context"),
        error: msg,
      };
    }
    return { ok: false, kind: "error", error: msg };
  }
}

const ISSUE_GRAPH_CURATED_QUERY = `
  query SecureFlowIssueGraphContext($issueAri: ID!) {
    graphStore {
      jiraWorkItemGoals(id: $issueAri, first: 10) {
        edges {
          node {
            id
            ... on AtlassianGoal {
              ari
              name
              state {
                label
              }
              url
            }
          }
        }
      }
      jiraWorkItemDevelopmentArtifacts(id: $issueAri, first: 15) {
        edges {
          node {
            __typename
            id
            ... on ExternalPullRequest {
              id
              name
              url
              reviewStatus
            }
            ... on ExternalDeployment {
              id
              name
              url
              state
              environment
            }
            ... on ExternalCommit {
              id
              name
              url
            }
          }
        }
      }
    }
  }
`;

const SPACE_TEAMS_CURATED_QUERY = `
  query SecureFlowSpaceTeams($spaceAri: ID!) {
    graphStore {
      atlassianTeamsBySpace(id: $spaceAri, first: 10) {
        edges {
          node {
            id
            displayName
            url
          }
        }
      }
    }
  }
`;

const PERSISTED_CUSTOM_QUERY = `
  query SecureFlowPersistedContext($queryKey: String!, $params: CypherRequestParams) {
    graphStore {
      customQuery(queryKey: $queryKey, params: $params, first: 25) {
        edges {
          node {
            columns {
              key
              value {
                __typename
                ... on CypherQueryResultNode {
                  id
                  data {
                    __typename
                    ... on JiraWorkItem {
                      ari
                      key
                      summary
                      status
                    }
                    ... on ConfluencePage {
                      ari
                      title
                      url
                    }
                    ... on AtlassianGoal {
                      ari
                      name
                      url
                    }
                    ... on ExternalDeployment {
                      id
                      name
                      url
                      state
                      environment
                    }
                    ... on ExternalPullRequest {
                      id
                      name
                      url
                      reviewStatus
                    }
                    ... on AtlassianUser {
                      accountId
                      name
                    }
                  }
                }
                ... on CypherQueryResultListNode {
                  nodes {
                    id
                    data {
                      __typename
                      ... on JiraWorkItem {
                        ari
                        key
                        summary
                        status
                      }
                      ... on ConfluencePage {
                        ari
                        title
                        url
                      }
                      ... on AtlassianGoal {
                        ari
                        name
                        url
                      }
                      ... on ExternalDeployment {
                        id
                        name
                        url
                        state
                        environment
                      }
                      ... on ExternalPullRequest {
                        id
                        name
                        url
                        reviewStatus
                      }
                      ... on AtlassianUser {
                        accountId
                        name
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
`;

function dedupeByKey(items, keyFn) {
  const seen = new Set();
  const out = [];
  for (const item of items) {
    const k = keyFn(item);
    if (!k || seen.has(k)) continue;
    seen.add(k);
    out.push(item);
  }
  return out;
}

/**
 * Normalize nodes extracted from Teamwork Graph `customQuery` rows into typed collections.
 */
export function normalizePersistedQueryData(customQueryConnection, collections) {
  const edges = customQueryConnection?.edges;
  if (!Array.isArray(edges)) return;

  for (const edge of edges) {
    const columns = edge?.node?.columns;
    if (!Array.isArray(columns)) continue;

    for (const col of columns) {
      if (!col || typeof col !== "object") continue;
      const value = col?.value;
      const items = [];
      if (value?.data) items.push({ id: value.id, data: value.data });
      if (Array.isArray(value?.nodes)) {
        for (const n of value.nodes) {
          if (n?.data) items.push(n);
        }
      }

      for (const entry of items) {
        const d = entry?.data;
        if (!d || typeof d !== "object") continue;
        switch (d.__typename) {
          case "JiraWorkItem":
            collections.relatedIssues.push({
              id: d.ari || entry.id,
              key: d.key || entry.id,
              summary: d.summary || "",
              status: d.status || "Unknown",
              relationship: col.key || "Connected in Teamwork Graph",
              source: "teamwork_graph",
            });
            break;
          case "ConfluencePage":
            collections.decisionDocs.push({
              id: d.ari || entry.id,
              title: d.title || "Confluence Page",
              url: d.url || "",
              source: "teamwork_graph",
            });
            break;
          case "AtlassianGoal":
            collections.goals.push({
              id: d.ari || entry.id,
              name: d.name || "Goal",
              status: d.state?.label || "Active",
              url: d.url || "",
              source: "teamwork_graph",
            });
            break;
          case "ExternalDeployment":
            collections.deployments.push({
              id: d.id || entry.id,
              name: d.name || "Deployment",
              state: d.state || "unknown",
              environment: d.environment || "unmapped",
              url: d.url || "",
              source: "teamwork_graph",
            });
            break;
          case "ExternalPullRequest":
            collections.deployments.push({
              id: d.id || entry.id,
              name: d.name || "Pull Request",
              state: d.reviewStatus || "open",
              environment: "scm-pr",
              url: d.url || "",
              source: "teamwork_graph",
            });
            break;
          case "AtlassianUser":
            collections.contributors.push({
              id: d.accountId || entry.id,
              accountId: d.accountId || "",
              displayName: d.name || d.accountId || "Contributor",
              role: col.key || "Contributor",
              source: "teamwork_graph",
            });
            break;
          default:
            break;
        }
      }
    }
  }
}

/**
 * Hydrate linked Jira issues, remote Confluence/PR links, assignee/reporter, and
 * stored SecureFlow context property via Jira REST API `.asUser()`.
 */
async function fetchJiraIssueEnrichment(
  issueKey,
  collections,
  diagnostics,
  { api = forgeApi, sleep = defaultSleep } = {},
) {
  let userClient;
  try {
    userClient = api.asUser();
  } catch {
    return null;
  }

  let issueRecord = null;
  let issueRes = null;
  try {
    issueRes = await executeWithRetry(
      () =>
        userClient.requestJira(
          route`/rest/api/3/issue/${issueKey}?fields=summary,status,priority,issuetype,labels,updated,issuelinks,assignee,reporter,project`,
        ),
      { sleep },
    );
  } catch (err) {
    diagnostics.partialFailures.push(
      err instanceof Error
        ? `Jira issue lookup failed: ${err.message}`
        : "Jira issue lookup failed.",
    );
    return null;
  }

  if (issueRes?.status === 429) {
    diagnostics.rateLimited = true;
    diagnostics.retryAfterSeconds = issueRes.retryAfterSeconds ?? 5;
    diagnostics.partialFailures.push("Jira issue lookup rate-limited (429).");
    return null;
  }
  if (issueRes?.status === 401 || issueRes?.status === 403) {
    diagnostics.missingScopes.push("read:jira-work");
    diagnostics.partialFailures.push("Missing Jira read permission (401/403) for issue lookup.");
    return null;
  }

  if (issueRes?.ok) {
    diagnostics.sourcesQueried.push("jira_rest_issue");
    const { parsed, body: data } = await readJsonSafe(issueRes);
    if (!parsed || !data || typeof data !== "object" || Array.isArray(data)) {
      diagnostics.partialFailures.push(
        `Jira issue ${issueKey} returned malformed or empty JSON payload.`,
      );
      return null;
    }

    issueRecord = {
      id: data.id ?? null,
      key: data.key || issueKey,
      self: data.self ?? null,
      summary: data.fields?.summary ?? "",
      status: data.fields?.status?.name ?? "Unknown",
      priority: data.fields?.priority?.name ?? "Unspecified",
      issueType: data.fields?.issuetype?.name ?? "Issue",
      labels: Array.isArray(data.fields?.labels) ? data.fields.labels : [],
      projectId: data.fields?.project?.id ?? "",
      projectKey: data.fields?.project?.key ?? "",
      updated: data.fields?.updated ?? null,
    };

    const links = Array.isArray(data.fields?.issuelinks) ? data.fields.issuelinks : [];
    for (const link of links) {
      if (!link || typeof link !== "object") continue;
      if (link.inwardIssue && typeof link.inwardIssue === "object") {
        collections.relatedIssues.push({
          id: link.inwardIssue.id || link.inwardIssue.key,
          key: link.inwardIssue.key,
          summary: link.inwardIssue.fields?.summary || "",
          status: link.inwardIssue.fields?.status?.name || "Unknown",
          priority: link.inwardIssue.fields?.priority?.name || "",
          relationship: link.type?.inward || "Linked to",
          source: "jira_issuelink",
        });
      }
      if (link.outwardIssue && typeof link.outwardIssue === "object") {
        collections.relatedIssues.push({
          id: link.outwardIssue.id || link.outwardIssue.key,
          key: link.outwardIssue.key,
          summary: link.outwardIssue.fields?.summary || "",
          status: link.outwardIssue.fields?.status?.name || "Unknown",
          priority: link.outwardIssue.fields?.priority?.name || "",
          relationship: link.type?.outward || "Relates to",
          source: "jira_issuelink",
        });
      }
    }

    if (data.fields?.assignee && typeof data.fields.assignee === "object") {
      collections.contributors.push({
        id: data.fields.assignee.accountId || data.fields.assignee.displayName,
        accountId: data.fields.assignee.accountId || "",
        displayName: data.fields.assignee.displayName || "Assignee",
        role: "Assignee",
        source: "jira_rest",
      });
    }
    if (data.fields?.reporter && typeof data.fields.reporter === "object") {
      collections.contributors.push({
        id: data.fields.reporter.accountId || data.fields.reporter.displayName,
        accountId: data.fields.reporter.accountId || "",
        displayName: data.fields.reporter.displayName || "Reporter",
        role: "Reporter",
        source: "jira_rest",
      });
    }
  } else if (issueRes) {
    diagnostics.partialFailures.push(
      `Jira issue lookup returned HTTP ${issueRes.status ?? "error"} for ${issueKey}.`,
    );
  } else {
    diagnostics.partialFailures.push(`Jira issue lookup returned empty response for ${issueKey}.`);
  }

  // Fetch Jira Remote Links (Confluence decision pages, PRs, SecureFlow links)
  let remoteRes = null;
  try {
    remoteRes = await executeWithRetry(
      () => userClient.requestJira(route`/rest/api/3/issue/${issueKey}/remotelink`),
      { sleep },
    );
  } catch (err) {
    diagnostics.partialFailures.push(
      err instanceof Error
        ? `Jira remote links lookup failed: ${err.message}`
        : "Jira remote links lookup failed.",
    );
  }

  if (remoteRes?.ok) {
    diagnostics.sourcesQueried.push("jira_remotelinks");
    const { parsed, body: remoteLinks } = await readJsonSafe(remoteRes);
    if (!parsed) {
      diagnostics.partialFailures.push(
        `Jira remote links for ${issueKey} returned malformed JSON.`,
      );
    } else if (Array.isArray(remoteLinks)) {
      for (const rl of remoteLinks) {
        if (!rl || typeof rl !== "object") continue;
        const title = rl.object?.title || rl.application?.name || "Remote Link";
        const url = rl.object?.url || "";
        const appType = String(rl.application?.type || "").toLowerCase();
        if (appType.includes("confluence") || url.includes("/wiki/")) {
          collections.decisionDocs.push({
            id: String(rl.id || url),
            title,
            url,
            status: rl.object?.status?.resolved ? "Resolved" : "Linked",
            source: "jira_remotelink",
          });
        } else if (
          url.includes("/pull/") ||
          appType.includes("github") ||
          appType.includes("bitbucket")
        ) {
          collections.deployments.push({
            id: String(rl.id || url),
            name: title,
            state: rl.object?.status?.resolved ? "merged" : "linked",
            environment: "scm",
            url,
            source: "jira_remotelink",
          });
        } else if (
          title.toLowerCase().includes("secureflow") ||
          rl.globalId?.startsWith("secureflow-")
        ) {
          collections.storedContextNodes.push({
            id: rl.globalId || String(rl.id),
            title,
            url,
            summary: rl.object?.summary || "",
            source: "jira_remotelink",
          });
        }
      }
    }
  } else if (remoteRes?.status === 429) {
    diagnostics.rateLimited = true;
    diagnostics.retryAfterSeconds =
      diagnostics.retryAfterSeconds ?? remoteRes.retryAfterSeconds ?? 5;
    diagnostics.partialFailures.push("Jira remote links lookup rate-limited (429).");
  } else if (remoteRes?.status === 401 || remoteRes?.status === 403) {
    diagnostics.missingScopes.push("read:issue.remote-link:jira");
    diagnostics.partialFailures.push(
      "Missing remote link permission (read:issue.remote-link:jira).",
    );
  } else if (remoteRes && remoteRes.status !== 404) {
    diagnostics.partialFailures.push(
      `Jira remote links lookup returned HTTP ${remoteRes.status ?? "error"}.`,
    );
  }

  // Fetch any pushed SecureFlow risk context property attached to this issue.
  let propRes = null;
  try {
    propRes = await executeWithRetry(
      () =>
        userClient.requestJira(route`/rest/api/3/issue/${issueKey}/properties/secureflow-context`),
      { sleep },
    );
  } catch (err) {
    diagnostics.partialFailures.push(
      err instanceof Error
        ? `Jira context property lookup failed: ${err.message}`
        : "Jira context property lookup failed.",
    );
  }

  if (propRes?.ok) {
    const { parsed, body: propData } = await readJsonSafe(propRes);
    if (!parsed) {
      diagnostics.partialFailures.push(
        `Jira context property for ${issueKey} returned malformed JSON.`,
      );
    } else if (propData?.value && typeof propData.value === "object") {
      collections.storedContextNodes.push({
        id: `secureflow-prop-${issueKey}`,
        title: propData.value.title || `SecureFlow Context for ${issueKey}`,
        summary: propData.value.summary || "",
        recommendedGate: propData.value.recommendedGate || "",
        riskScore: propData.value.riskScore ?? null,
        pushedAt: propData.value.pushedAt || null,
        source: "jira_issue_property",
      });
    }
  } else if (propRes?.status === 429) {
    diagnostics.rateLimited = true;
    diagnostics.retryAfterSeconds = diagnostics.retryAfterSeconds ?? propRes.retryAfterSeconds ?? 5;
    diagnostics.partialFailures.push("Jira issue property lookup rate-limited (429).");
  }

  return issueRecord;
}

/**
 * Hydrate Confluence page metadata, labels, author, and linked Jira issues from ADF/storage.
 */
async function fetchConfluencePageEnrichment(
  pageId,
  collections,
  diagnostics,
  { api = forgeApi, sleep = defaultSleep } = {},
) {
  let userClient;
  try {
    userClient = api.asUser();
  } catch {
    return null;
  }

  let pageRes = null;
  try {
    pageRes = await executeWithRetry(
      () => userClient.requestConfluence(route`/wiki/api/v2/pages/${pageId}?body-format=storage`),
      { sleep },
    );
  } catch (err) {
    diagnostics.partialFailures.push(
      err instanceof Error
        ? `Confluence page lookup failed: ${err.message}`
        : "Confluence page lookup failed.",
    );
    return null;
  }

  if (pageRes?.status === 429) {
    diagnostics.rateLimited = true;
    diagnostics.retryAfterSeconds = pageRes.retryAfterSeconds ?? 5;
    diagnostics.partialFailures.push("Confluence page lookup rate-limited (429).");
    return null;
  }
  if (pageRes?.status === 401 || pageRes?.status === 403) {
    diagnostics.missingScopes.push("read:confluence-content.summary");
    diagnostics.partialFailures.push("Missing Confluence content read permission (401/403).");
    return null;
  }
  if (!pageRes?.ok) {
    diagnostics.partialFailures.push(
      `Confluence page lookup returned HTTP ${pageRes?.status ?? "error"} for page ${pageId}.`,
    );
    return null;
  }

  diagnostics.sourcesQueried.push("confluence_page_v2");
  const { parsed, body: page } = await readJsonSafe(pageRes);
  if (!parsed || !page || typeof page !== "object" || Array.isArray(page)) {
    diagnostics.partialFailures.push(
      `Confluence page ${pageId} returned malformed or empty JSON payload.`,
    );
    return null;
  }

  collections.decisionDocs.push({
    id: String(page.id || pageId),
    title: page.title || `Confluence Page ${pageId}`,
    status: page.status || "current",
    url: page._links?.webui || "",
    source: "confluence_current_page",
  });

  if (page.authorId) {
    collections.contributors.push({
      id: page.authorId,
      accountId: page.authorId,
      displayName: `Author (${page.authorId})`,
      role: "Page Author",
      source: "confluence_rest",
    });
  }

  // Extract referenced Jira issue keys from page title + storage body so
  // Confluence decision docs immediately surface connected Jira work.
  const textToScan = `${page.title || ""} ${page.body?.storage?.value || ""}`;
  const jiraKeys = Array.from(
    new Set(textToScan.match(/\b[A-Z][A-Z0-9_]{1,9}-\d+\b/g) || []),
  ).slice(0, 8);
  for (const key of jiraKeys) {
    collections.relatedIssues.push({
      id: key,
      key,
      summary: `Referenced in "${page.title || `Page ${pageId}`}"`,
      status: "Referenced",
      relationship: "Mentioned in decision doc",
      source: "confluence_reference",
    });
  }

  return {
    id: String(page.id || pageId),
    title: page.title || "",
    spaceId: page.spaceId ? String(page.spaceId) : "",
    referencedIssueKeys: jiraKeys,
  };
}

/**
 * Fetch and unify organizational context across Atlassian Teamwork Graph, Jira,
 * and Confluence for an issue, Confluence page, or generic entity reference.
 */
export async function fetchUnifiedTeamworkContext(
  params = {},
  {
    api = forgeApi,
    kvsClient = kvs,
    sleep = defaultSleep,
    env = /** @type {Record<string, string | undefined>} */ (process.env),
  } = {},
) {
  const safeParams = params && typeof params === "object" ? params : {};
  const {
    entityRef = "",
    cloudId = "",
    issueKey = "",
    issueId = "",
    pageId = "",
    spaceId = "",
  } = safeParams;
  const safeEnv = env && typeof env === "object" ? env : {};
  const cleanEntityRef = String(entityRef ?? "").trim();

  const collections = {
    goals: [],
    relatedIssues: [],
    decisionDocs: [],
    deployments: [],
    contributors: [],
    storedContextNodes: [],
  };
  const diagnostics = {
    sourcesQueried: [],
    partialFailures: [],
    missingScopes: [],
    retryAfterSeconds: null,
    rateLimited: false,
    usedPersistedQuery: false,
  };

  let resolvedIssueKey = issueKey || "";
  if (!resolvedIssueKey && /^[A-Z][A-Z0-9_]+-\d+$/i.test(cleanEntityRef)) {
    resolvedIssueKey = cleanEntityRef.toUpperCase();
  }

  let resolvedIssue = null;
  if (resolvedIssueKey) {
    resolvedIssue = await fetchJiraIssueEnrichment(resolvedIssueKey, collections, diagnostics, {
      api,
      sleep,
    });
  }

  let resolvedPage = null;
  if (pageId) {
    resolvedPage = await fetchConfluencePageEnrichment(pageId, collections, diagnostics, {
      api,
      sleep,
    });
    // Hydrate top referenced Jira issues from Confluence doc if present
    const firstKey = resolvedPage?.referencedIssueKeys?.[0];
    if (firstKey) {
      await fetchJiraIssueEnrichment(firstKey, collections, diagnostics, { api, sleep });
    }
  }

  const numericIssueId = issueId || resolvedIssue?.id || "";
  const effectiveSpaceId = spaceId || resolvedPage?.spaceId || "";
  const effectiveCloudId = cloudId || String(safeEnv.ATLASSIAN_CLOUD_ID || "").trim();

  const entityAri = pageId
    ? buildEntityAri({ cloudId: effectiveCloudId, entityType: "confluence-page", entityId: pageId })
    : numericIssueId
      ? buildEntityAri({
          cloudId: effectiveCloudId,
          entityType: "jira-issue",
          entityId: numericIssueId,
        })
      : cleanEntityRef.startsWith("ari:")
        ? cleanEntityRef
        : "";

  const config = await getSecureFlowConfig({ kvsClient, env: safeEnv });

  // 1. Curated Teamwork Graph query on issue ARI (goals + deployments/PR artifacts)
  if (entityAri && (numericIssueId || String(entityAri).includes(":issue/"))) {
    diagnostics.sourcesQueried.push("teamwork_graph_curated_issue");
    const graphRes = await executeTeamworkGraphQuery(
      ISSUE_GRAPH_CURATED_QUERY,
      { issueAri: entityAri },
      { api, sleep },
    );

    if (graphRes.ok) {
      const goalEdges = graphRes.data?.graphStore?.jiraWorkItemGoals?.edges;
      if (Array.isArray(goalEdges)) {
        for (const edge of goalEdges) {
          const n = edge?.node;
          if (!n || typeof n !== "object") continue;
          collections.goals.push({
            id: n.ari || n.id,
            name: n.name || "Atlassian Goal",
            status: n.state?.label || "Active",
            url: n.url || "",
            source: "teamwork_graph",
          });
        }
      }

      const devEdges = graphRes.data?.graphStore?.jiraWorkItemDevelopmentArtifacts?.edges;
      if (Array.isArray(devEdges)) {
        for (const edge of devEdges) {
          const n = edge?.node;
          if (!n || typeof n !== "object") continue;
          collections.deployments.push({
            id: n.id,
            name: n.name || n.__typename || "Artifact",
            state: n.state || n.reviewStatus || "linked",
            environment:
              n.environment || (n.__typename === "ExternalPullRequest" ? "scm-pr" : "build"),
            url: n.url || "",
            source: "teamwork_graph",
          });
        }
      }

      if (graphRes.partial) {
        if (graphRes.rateLimited) {
          diagnostics.rateLimited = true;
        }
        if (graphRes.missingScopes?.length > 0) {
          diagnostics.missingScopes.push(...graphRes.missingScopes);
        }
        const errMsgs = (graphRes.errors || []).map((e) => e?.message).filter(Boolean);
        if (errMsgs.length > 0) {
          diagnostics.partialFailures.push(errMsgs.join("; "));
        }
      }
    } else if (graphRes.kind === "rate_limited") {
      diagnostics.rateLimited = true;
      diagnostics.retryAfterSeconds = graphRes.retryAfterSeconds;
      diagnostics.partialFailures.push(graphRes.error);
    } else if (graphRes.kind === "permission_denied") {
      diagnostics.missingScopes.push(...(graphRes.missingScopes || []));
      diagnostics.partialFailures.push(graphRes.error);
    } else if (graphRes.error) {
      diagnostics.partialFailures.push(graphRes.error);
    }
  }

  // 2. Curated Teamwork Graph query for Confluence Space owning teams
  if (effectiveCloudId && effectiveSpaceId) {
    const spaceAri = `ari:cloud:confluence:${effectiveCloudId}:space/${effectiveSpaceId}`;
    diagnostics.sourcesQueried.push("teamwork_graph_space_teams");
    const teamRes = await executeTeamworkGraphQuery(
      SPACE_TEAMS_CURATED_QUERY,
      { spaceAri },
      { api, sleep },
    );
    if (teamRes.ok) {
      const teamEdges = teamRes.data?.graphStore?.atlassianTeamsBySpace?.edges;
      if (Array.isArray(teamEdges)) {
        for (const edge of teamEdges) {
          const t = edge?.node;
          if (!t || typeof t !== "object") continue;
          collections.contributors.push({
            id: t.id,
            displayName: t.displayName || "Team",
            url: t.url || "",
            role: "Space Team",
            source: "teamwork_graph",
          });
        }
      }
      if (teamRes.partial && teamRes.missingScopes?.length > 0) {
        diagnostics.missingScopes.push(...teamRes.missingScopes);
        diagnostics.partialFailures.push(
          ...(teamRes.errors || []).map((e) => e?.message).filter(Boolean),
        );
      }
    } else if (teamRes.kind === "rate_limited") {
      diagnostics.rateLimited = true;
      diagnostics.retryAfterSeconds = diagnostics.retryAfterSeconds ?? teamRes.retryAfterSeconds;
      diagnostics.partialFailures.push(teamRes.error);
    } else if (teamRes.kind === "permission_denied") {
      diagnostics.missingScopes.push(...(teamRes.missingScopes || []));
      diagnostics.partialFailures.push(teamRes.error);
    } else if (teamRes.error) {
      diagnostics.partialFailures.push(teamRes.error);
    }
  }

  // 3. Optional persisted Cypher query (`customQuery`) when configured with queryKey
  if (config.queryKey && (entityAri || entityRef)) {
    diagnostics.sourcesQueried.push("teamwork_graph_persisted_custom_query");
    diagnostics.usedPersistedQuery = true;
    const customRes = await executeTeamworkGraphQuery(
      PERSISTED_CUSTOM_QUERY,
      {
        queryKey: config.queryKey,
        params: {
          entityAri: entityAri || entityRef,
          entityRef: String(entityRef || resolvedIssueKey || pageId),
        },
      },
      { api, sleep },
    );

    if (customRes.ok) {
      normalizePersistedQueryData(customRes.data?.graphStore?.customQuery, collections);
      if (customRes.partial && customRes.missingScopes?.length > 0) {
        diagnostics.missingScopes.push(...customRes.missingScopes);
        diagnostics.partialFailures.push(
          ...(customRes.errors || []).map((e) => e?.message).filter(Boolean),
        );
      }
    } else if (customRes.kind === "rate_limited") {
      diagnostics.rateLimited = true;
      diagnostics.retryAfterSeconds = diagnostics.retryAfterSeconds ?? customRes.retryAfterSeconds;
      diagnostics.partialFailures.push(customRes.error);
    } else if (customRes.kind === "permission_denied") {
      diagnostics.missingScopes.push(...(customRes.missingScopes || []));
      diagnostics.partialFailures.push(customRes.error);
    } else if (customRes.error) {
      diagnostics.partialFailures.push(customRes.error);
    }
  }

  const goals = dedupeByKey(collections.goals, (g) => g.id || g.name);
  const relatedIssues = dedupeByKey(collections.relatedIssues, (i) => `${i.key}:${i.relationship}`);
  const decisionDocs = dedupeByKey(collections.decisionDocs, (d) => d.id || d.url || d.title);
  const deployments = dedupeByKey(collections.deployments, (d) => d.id || d.name);
  const contributors = dedupeByKey(collections.contributors, (c) => `${c.id}:${c.role}`);
  const storedContextNodes = dedupeByKey(collections.storedContextNodes, (n) => n.id);
  diagnostics.missingScopes = Array.from(new Set(diagnostics.missingScopes.filter(Boolean)));
  diagnostics.partialFailures = Array.from(new Set(diagnostics.partialFailures.filter(Boolean)));

  const totalNodes =
    goals.length +
    relatedIssues.length +
    decisionDocs.length +
    deployments.length +
    contributors.length +
    storedContextNodes.length;

  let status = "ok";
  if (diagnostics.rateLimited && totalNodes === 0) {
    status = "rate_limited";
  } else if (diagnostics.missingScopes.length > 0 && totalNodes === 0) {
    status = "permission_denied";
  } else if (diagnostics.partialFailures.length > 0) {
    status = totalNodes > 0 ? "partial" : "error";
  } else if (totalNodes === 0) {
    status = "empty";
  }

  return {
    status,
    entityRef: entityRef || resolvedIssueKey || (pageId ? `page:${pageId}` : ""),
    entityAri,
    jiraIssue: resolvedIssue,
    confluencePage: resolvedPage,
    goals,
    relatedIssues,
    decisionDocs,
    deployments,
    contributors,
    storedContextNodes,
    diagnostics,
  };
}

/**
 * Map a SecureFlow finding + target entity into a valid `@forge/teamwork-graph`
 * Remote Link object (`atlassian:remote-link`) + relationship edge payload.
 */
export function buildTeamworkGraphFindingObjects({
  entityRef,
  issueId = "",
  finding,
  analysis,
  secureFlowUrl = "https://secure-flow-six.vercel.app",
}) {
  const now = new Date().toISOString();
  const seq = Date.now();
  const findingId = finding?.id || `summary-${entityRef}`;
  const severity = String(finding?.severity || analysis?.riskLevel || "MEDIUM").toUpperCase();

  let appearance = "in_progress";
  if (severity === "CRITICAL" || severity === "HIGH") appearance = "removed";
  else if (severity === "LOW" || analysis?.recommendedGate === "CLEAR_TO_PROCEED") {
    appearance = "success";
  }

  const parsedDate = finding?.createdAt ? new Date(finding.createdAt) : null;
  const createdAt =
    parsedDate && !Number.isNaN(parsedDate.getTime()) ? parsedDate.toISOString() : now;

  const remoteLinkObj = {
    schemaVersion: "2.0",
    id: `secureflow-finding-${findingId}`,
    updateSequenceNumber: seq,
    displayName: finding
      ? `[SecureFlow ${severity}] ${finding.type || "FINDING"}: ${finding.fileLocation || finding.id || entityRef}`
      : `[SecureFlow ${analysis?.recommendedGate || "REVIEW"}] Risk Assessment for ${entityRef}`,
    description:
      finding?.explanation || analysis?.reasons?.join(" ") || "SecureFlow security context",
    url: `${trimTrailingSlashes(secureFlowUrl)}/dashboard/findings`,
    createdAt,
    lastUpdatedAt: now,
    permissions: {
      accessControls: [{ principals: [{ type: "ATLASSIAN_WORKSPACE" }] }],
    },
    ...(issueId
      ? {
          associations: {
            updateSequenceNumber: seq,
            lastUpdatedAt: now,
            set: [{ associationType: "issueIdOrKeys", values: [issueId] }],
          },
        }
      : {}),
    "atlassian:remote-link": {
      type: "security",
      category: "Security Finding",
      status: {
        appearance,
        label: severity,
      },
      attributeMap: {
        gate: analysis?.recommendedGate || "REQUIRE_REVIEW",
        riskScore: String(analysis?.riskScore ?? 0),
        target: entityRef,
      },
    },
  };

  return remoteLinkObj;
}

/**
 * Push structured SecureFlow security/risk context into Atlassian Teamwork Graph
 * (`@forge/teamwork-graph` `setObjects` when a `graph:connector` connectionId exists)
 * AND directly onto Jira Issue Properties/Remote Links or Confluence Content Properties
 * so workflows surface findings across views immediately.
 */
export async function pushContextToTeamworkGraph(
  {
    entityRef = "",
    issueKey = "",
    issueId = "",
    pageId = "",
    findings = [],
    analysis = {},
    summary = "",
  } = {},
  {
    api = forgeApi,
    kvsClient = kvs,
    graphClient = defaultGraphClient,
    sleep = defaultSleep,
    env = /** @type {Record<string, string | undefined>} */ (process.env),
  } = {},
) {
  const safeFindings = Array.isArray(findings)
    ? findings.filter((item) => item && typeof item === "object")
    : [];
  const safeAnalysis = analysis && typeof analysis === "object" ? analysis : {};
  const config = await getSecureFlowConfig({ kvsClient, env });
  const targetUrl = config.baseUrl || "https://secure-flow-six.vercel.app";
  const outcomes = {
    ok: false,
    pushedTargets: [],
    rejectedObjects: [],
    missingScopes: [],
    rateLimited: false,
    retryAfterSeconds: null,
    errors: [],
  };

  // 1. Push external objects & relationships to Teamwork Graph Connector SDK when connected
  if (config.connectionId) {
    if (typeof graphClient?.setObjects !== "function") {
      outcomes.errors.push("Teamwork Graph connector client setObjects is unavailable.");
    } else {
      const items = safeFindings.length > 0 ? safeFindings.slice(0, 20) : [null];
      const objects = items.map((finding) =>
        buildTeamworkGraphFindingObjects({
          entityRef: entityRef || issueKey || pageId,
          issueId: issueId || issueKey,
          finding,
          analysis: safeAnalysis,
          secureFlowUrl: targetUrl,
        }),
      );

      try {
        const bulkRes = await graphClient.setObjects({
          connectionId: config.connectionId,
          objects,
        });

        if (bulkRes?.success) {
          const rejected = Array.isArray(bulkRes.results?.rejected) ? bulkRes.results.rejected : [];
          outcomes.rejectedObjects.push(...rejected);
          outcomes.pushedTargets.push("teamwork_graph_connector");
        } else if (bulkRes?.error) {
          const errStr = String(bulkRes.error);
          const lower = errStr.toLowerCase();
          if (lower.includes("rate limit") || errStr.includes("429")) {
            outcomes.rateLimited = true;
          }
          if (
            lower.includes("permission") ||
            lower.includes("forbidden") ||
            errStr.includes("403")
          ) {
            outcomes.missingScopes.push("write:graph:external");
          }
          outcomes.errors.push(errStr);
        } else {
          outcomes.errors.push(
            "Teamwork Graph connector setObjects returned an unsuccessful response.",
          );
        }
      } catch (err) {
        outcomes.errors.push(
          err instanceof Error
            ? `Teamwork Graph connector push failed: ${err.message}`
            : "Teamwork Graph connector push failed.",
        );
      }
    }
  }

  // 2. Persist structured finding/risk context on Jira Issue (`remotelink` + `property`)
  if (issueKey) {
    let userClient;
    try {
      userClient = api.asUser();
    } catch {
      outcomes.missingScopes.push("asUser_context");
      outcomes.errors.push("Jira user context unavailable to persist issue context.");
      userClient = null;
    }

    if (userClient) {
      try {
        const propRes = await executeWithRetry(
          () =>
            userClient.requestJira(
              route`/rest/api/3/issue/${issueKey}/properties/secureflow-context`,
              {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  title: `SecureFlow Risk Gate: ${safeAnalysis.recommendedGate || "REQUIRE_REVIEW"}`,
                  recommendedGate: safeAnalysis.recommendedGate || "REQUIRE_REVIEW",
                  riskScore: safeAnalysis.riskScore ?? 0,
                  findingsCount: safeFindings.length,
                  summary:
                    summary ||
                    (Array.isArray(safeAnalysis.reasons) && safeAnalysis.reasons.length
                      ? safeAnalysis.reasons.join(" | ")
                      : "Verified via SecureFlow"),
                  pushedAt: new Date().toISOString(),
                }),
              },
            ),
          { sleep },
        );

        if (propRes?.ok) {
          outcomes.pushedTargets.push("jira_issue_property");
        } else if (propRes?.status === 429) {
          outcomes.rateLimited = true;
          outcomes.retryAfterSeconds = propRes.retryAfterSeconds ?? 5;
          outcomes.errors.push("Jira issue property update rate-limited (429).");
        } else if (propRes?.status === 401 || propRes?.status === 403) {
          outcomes.missingScopes.push("write:issue.property:jira");
          outcomes.errors.push("Missing write:issue.property:jira scope to attach risk property.");
        } else {
          outcomes.errors.push(
            `Jira issue property update failed (HTTP ${propRes?.status ?? "error"}).`,
          );
        }
      } catch (err) {
        outcomes.errors.push(
          err instanceof Error
            ? `Jira issue property update threw: ${err.message}`
            : "Jira issue property update failed.",
        );
      }

      try {
        const linkRes = await executeWithRetry(
          () =>
            userClient.requestJira(route`/rest/api/3/issue/${issueKey}/remotelink`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                globalId: `secureflow-context-${issueKey}`,
                application: {
                  type: "com.secureflow.appsec",
                  name: "SecureFlow",
                },
                relationship: "Security Context",
                object: {
                  url: `${targetUrl}/dashboard/findings`,
                  title: `SecureFlow: ${safeAnalysis.recommendedGate || "Security Context"} (${safeFindings.length} finding(s))`,
                  summary:
                    summary ||
                    (Array.isArray(safeAnalysis.reasons)
                      ? safeAnalysis.reasons.slice(0, 2).join(" ")
                      : "") ||
                    "Connected risk context via SecureFlow",
                  status: {
                    resolved: safeAnalysis.recommendedGate === "CLEAR_TO_PROCEED",
                  },
                },
              }),
            }),
          { sleep },
        );

        if (linkRes?.ok) {
          outcomes.pushedTargets.push("jira_remote_link");
        } else if (linkRes?.status === 429) {
          outcomes.rateLimited = true;
          outcomes.retryAfterSeconds = outcomes.retryAfterSeconds ?? linkRes.retryAfterSeconds ?? 5;
          outcomes.errors.push("Jira remote link update rate-limited (429).");
        } else if (linkRes?.status === 401 || linkRes?.status === 403) {
          outcomes.missingScopes.push("write:issue.remote-link:jira");
          outcomes.errors.push("Missing write:issue.remote-link:jira scope to create remote link.");
        } else {
          outcomes.errors.push(
            `Jira remote link creation failed (HTTP ${linkRes?.status ?? "error"}).`,
          );
        }
      } catch (err) {
        outcomes.errors.push(
          err instanceof Error
            ? `Jira remote link creation threw: ${err.message}`
            : "Jira remote link creation failed.",
        );
      }
    }
  }

  // 3. Persist context summary property on Confluence page if in Confluence context
  if (pageId) {
    let userClient;
    try {
      userClient = api.asUser();
    } catch {
      outcomes.missingScopes.push("asUser_context");
      outcomes.errors.push("Confluence user context unavailable to persist page property.");
      userClient = null;
    }
    if (userClient) {
      try {
        const confRes = await executeWithRetry(
          () =>
            userClient.requestConfluence(route`/wiki/api/v2/pages/${pageId}/properties`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                key: `secureflow-context-${Date.now()}`,
                value: {
                  recommendedGate: safeAnalysis.recommendedGate || "REQUIRE_REVIEW",
                  riskScore: safeAnalysis.riskScore ?? 0,
                  findingsCount: safeFindings.length,
                  summary:
                    summary ||
                    (Array.isArray(safeAnalysis.reasons)
                      ? safeAnalysis.reasons.slice(0, 2).join(" ")
                      : "") ||
                    "Connected SecureFlow context",
                  pushedAt: new Date().toISOString(),
                },
              }),
            }),
          { sleep },
        );
        if (confRes?.ok) {
          outcomes.pushedTargets.push("confluence_page_property");
        } else if (confRes?.status === 429) {
          outcomes.rateLimited = true;
          outcomes.retryAfterSeconds = outcomes.retryAfterSeconds ?? confRes.retryAfterSeconds ?? 5;
          outcomes.errors.push("Confluence page property update rate-limited (429).");
        } else if (confRes?.status === 401 || confRes?.status === 403) {
          outcomes.missingScopes.push("write:confluence-props");
          outcomes.errors.push("Missing write:confluence-props scope to persist page context.");
        } else {
          outcomes.errors.push(
            `Confluence page property update failed (HTTP ${confRes?.status ?? "error"}).`,
          );
        }
      } catch (err) {
        outcomes.errors.push(
          err instanceof Error
            ? `Confluence page property update threw: ${err.message}`
            : "Confluence page property update failed.",
        );
      }
    }
  }

  outcomes.missingScopes = Array.from(new Set(outcomes.missingScopes));
  outcomes.ok = outcomes.pushedTargets.length > 0 && outcomes.errors.length === 0;
  return outcomes;
}
