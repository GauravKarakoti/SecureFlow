/**
 * User-scoped Atlassian Forge API client for Jira, Confluence, Teamwork Graph,
 * and optional external SecureFlow scan findings.
 *
 * Every Atlassian call runs via `api.asUser()` so the invoking user's Jira,
 * Confluence, and Teamwork Graph ACLs are strictly respected.
 */

import api, { route } from "@forge/api";
import { parseRetryAfterSeconds as parseRetryAfterHeader } from "./secureflow-client.js";
import { escapeQueryLiteral, trimTrailingSlashes } from "./validation.js";

export class AtlassianApiError extends Error {
  constructor(
    message,
    { status = 500, code = "ATLASSIAN_API_ERROR", retryAfterSeconds = null } = {},
  ) {
    super(message);
    this.name = "AtlassianApiError";
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export class PermissionDeniedError extends AtlassianApiError {
  constructor(message) {
    super(message, { status: 403, code: "PERMISSION_DENIED" });
    this.name = "PermissionDeniedError";
  }
}

export class RateLimitError extends AtlassianApiError {
  constructor(message, retryAfterSeconds = null) {
    super(message, { status: 429, code: "RATE_LIMITED", retryAfterSeconds });
    this.name = "RateLimitError";
  }
}

function parseRetryAfterSeconds(response) {
  try {
    const raw = response?.headers?.get?.("retry-after");
    return parseRetryAfterHeader(raw);
  } catch {
    return null;
  }
}

async function readResponseTextSafely(response) {
  try {
    if (typeof response?.text === "function") {
      return await response.text();
    }
  } catch {
    // Ignore body read failures when constructing error context.
  }
  return "";
}

async function readResponseJsonSafely(response) {
  if (!response) {
    return null;
  }
  try {
    if (typeof response.json === "function") {
      return await response.json();
    }
  } catch {
    // Return null so callers can handle malformed JSON without crashing.
  }
  return null;
}

/**
 * Inspects an Atlassian REST or GraphQL HTTP response and translates
 * authorization, rate-limit, and not-found statuses consistently.
 */
export async function assertAtlassianResponse(response, label, { allowNotFound = false } = {}) {
  if (!response) {
    throw new AtlassianApiError(`No response received from Atlassian while ${label}.`, {
      status: 502,
      code: "EMPTY_RESPONSE",
    });
  }

  if (response.status === 404 && allowNotFound) {
    return null;
  }

  if (response.status === 401 || response.status === 403) {
    throw new PermissionDeniedError(
      `Access denied while ${label} (HTTP ${response.status}). Verify Atlassian product permissions and Forge OAuth scopes.`,
    );
  }

  if (response.status === 429) {
    const retryAfterSeconds = parseRetryAfterSeconds(response);
    const suffix = retryAfterSeconds !== null ? ` Retry after ${retryAfterSeconds}s.` : "";
    throw new RateLimitError(
      `Rate limited by Atlassian while ${label} (HTTP 429).${suffix}`,
      retryAfterSeconds,
    );
  }

  if (!response.ok) {
    const details = await readResponseTextSafely(response);
    const snippet = details ? ` Details: ${details.slice(0, 200)}` : "";
    throw new AtlassianApiError(
      `Failed while ${label} (HTTP ${response.status} ${response.statusText ?? ""}).${snippet}`.trim(),
      { status: response.status, code: "UPSTREAM_HTTP_ERROR" },
    );
  }

  return response;
}

/**
 * Resolves the active `@forge/api` client from `{ forgeApi, api }` dependencies
 * so callers from both `#2215` (`deps.api`) and `#2216` (`deps.forgeApi`) work uniformly.
 */
export function resolveForgeApi(deps = {}) {
  return deps.forgeApi ?? deps.api ?? api;
}

/**
 * Resolves the `asUser()` client cleanly while translating missing user context
 * into a structured PermissionDeniedError.
 */
function getUserClient(forgeApi = api) {
  try {
    if (typeof forgeApi?.asUser === "function") {
      return forgeApi.asUser();
    }
  } catch (err) {
    throw new PermissionDeniedError(
      err instanceof Error ? err.message : "User identity is required for Forge execution.",
    );
  }
  throw new PermissionDeniedError(
    "Forge user context is unavailable; user-scoped execution is required.",
  );
}

function getJiraUserClient(forgeApi = api) {
  const userApi = getUserClient(forgeApi);
  if (typeof userApi?.requestJira !== "function") {
    throw new AtlassianApiError("Jira REST client requestJira is unavailable on asUser().", {
      status: 503,
      code: "JIRA_UNAVAILABLE",
    });
  }
  return userApi;
}

function getConfluenceUserClient(forgeApi = api) {
  const userApi = getUserClient(forgeApi);
  if (typeof userApi?.requestConfluence !== "function") {
    throw new AtlassianApiError(
      "Confluence REST client requestConfluence is unavailable on asUser().",
      {
        status: 503,
        code: "CONFLUENCE_UNAVAILABLE",
      },
    );
  }
  return userApi;
}

/**
 * Verifies user permissions against Jira `/rest/api/3/mypermissions`.
 *
 * Returns `assumedFromMock: true` when a test stub returns HTTP 200 without a
 * `permissions` map so read-only calls do not break simplified Jira mocks, while
 * write actions still fail closed unless explicit `havePermission === true` exists.
 */
export async function checkJiraPermissions({ issueKey, permissions, forgeApi = api }) {
  const userApi = getJiraUserClient(forgeApi);
  const permParam = permissions.join(",");
  const targetRoute = issueKey
    ? route`/rest/api/3/mypermissions?issueKey=${issueKey}&permissions=${permParam}`
    : route`/rest/api/3/mypermissions?permissions=${permParam}`;

  const response = await userApi.requestJira(targetRoute, {
    headers: { Accept: "application/json" },
  });
  await assertAtlassianResponse(response, `checking Jira permissions (${permParam})`);

  const body = await readResponseJsonSafely(response);
  if (
    !body ||
    typeof body.permissions !== "object" ||
    body.permissions === null ||
    Array.isArray(body.permissions)
  ) {
    return {
      allowed: false,
      assumedFromMock: true,
      granted: [],
      missing: [...permissions],
    };
  }

  const permissionMap = body.permissions;
  const granted = [];
  const missing = [];

  for (const permissionKey of permissions) {
    if (permissionMap[permissionKey]?.havePermission === true) {
      granted.push(permissionKey);
    } else {
      missing.push(permissionKey);
    }
  }

  return {
    allowed: missing.length === 0,
    assumedFromMock: false,
    granted,
    missing,
  };
}

/**
 * Fetches a single Jira issue using user-scoped REST v3 API.
 */
export async function fetchJiraIssue(issueKey, { forgeApi = api } = {}) {
  const userApi = getJiraUserClient(forgeApi);
  const response = await userApi.requestJira(
    route`/rest/api/3/issue/${issueKey}?fields=summary,status,priority,assignee,labels,issuelinks,updated`,
    { headers: { Accept: "application/json" } },
  );
  const verified = await assertAtlassianResponse(response, `fetching Jira issue ${issueKey}`, {
    allowNotFound: true,
  });
  if (!verified) {
    return null;
  }
  const issue = await readResponseJsonSafely(verified);
  if (!issue || typeof issue !== "object" || Array.isArray(issue)) {
    return null;
  }

  return {
    id: issue.id ?? null,
    key: issue.key ?? issueKey,
    summary: issue.fields?.summary ?? "",
    status: issue.fields?.status?.name ?? "Unknown",
    priority: issue.fields?.priority?.name ?? null,
    assignee: issue.fields?.assignee?.displayName ?? null,
    assigneeAccountId: issue.fields?.assignee?.accountId ?? null,
    labels: Array.isArray(issue.fields?.labels)
      ? issue.fields.labels.filter((l) => typeof l === "string")
      : [],
    linkedIssueKeys: Array.isArray(issue.fields?.issuelinks)
      ? issue.fields.issuelinks
          .map((link) => link?.inwardIssue?.key ?? link?.outwardIssue?.key)
          .filter((key) => typeof key === "string" && key.trim().length > 0)
      : [],
    updated: issue.fields?.updated ?? null,
  };
}

/**
 * Searches Jira issues by target string using user-scoped JQL search.
 * Supports `/rest/api/3/search/jql` with automatic fallback to `/rest/api/3/search`.
 */
export async function searchJiraIssuesByTarget(target, { maxResults = 5, forgeApi = api } = {}) {
  const userApi = getJiraUserClient(forgeApi);
  const escaped = escapeQueryLiteral(target);
  const jql = `text ~ "${escaped}" ORDER BY updated DESC`;
  const fields = "summary,status,priority,assignee,labels,updated";

  let response = await userApi.requestJira(
    route`/rest/api/3/search/jql?jql=${jql}&maxResults=${maxResults}&fields=${fields}`,
    { headers: { Accept: "application/json" } },
  );

  if (response?.status === 404 || response?.status === 410) {
    response = await userApi.requestJira(
      route`/rest/api/3/search?jql=${jql}&maxResults=${maxResults}&fields=${fields}`,
      { headers: { Accept: "application/json" } },
    );
  }

  await assertAtlassianResponse(response, `searching Jira issues for "${target}"`);
  const payload = await readResponseJsonSafely(response);
  const issues = Array.isArray(payload?.issues)
    ? payload.issues.filter((issue) => issue && typeof issue === "object")
    : [];

  return issues.map((issue) => ({
    id: issue.id ?? null,
    key: issue.key ?? "UNKNOWN",
    summary: issue.fields?.summary ?? "",
    status: issue.fields?.status?.name ?? "Unknown",
    priority: issue.fields?.priority?.name ?? null,
    assignee: issue.fields?.assignee?.displayName ?? null,
    labels: Array.isArray(issue.fields?.labels)
      ? issue.fields.labels.filter((l) => typeof l === "string")
      : [],
    updated: issue.fields?.updated ?? null,
  }));
}

/**
 * Resolves the invoking user's Jira accountId and displayName.
 */
export async function fetchCurrentJiraUser({ forgeApi = api } = {}) {
  const userApi = getJiraUserClient(forgeApi);
  const response = await userApi.requestJira(route`/rest/api/3/myself`, {
    headers: { Accept: "application/json" },
  });
  await assertAtlassianResponse(response, "resolving current Jira user");
  const profile = await readResponseJsonSafely(response);
  if (typeof profile?.accountId !== "string" || !profile.accountId.trim()) {
    throw new AtlassianApiError("Jira /myself response did not contain an accountId.", {
      status: 502,
      code: "MISSING_ACCOUNT_ID",
    });
  }
  return {
    accountId: profile.accountId.trim(),
    displayName: profile.displayName ?? profile.accountId.trim(),
  };
}

/**
 * Posts a Jira REST v3 Atlassian Document Format (ADF) comment on an issue.
 */
export async function postJiraComment(issueKey, adfDocument, { forgeApi = api } = {}) {
  const userApi = getJiraUserClient(forgeApi);
  const response = await userApi.requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ body: adfDocument }),
  });

  await assertAtlassianResponse(response, `posting remediation checklist comment on ${issueKey}`);
  const created = await readResponseJsonSafely(response);
  return {
    id: created?.id ? String(created.id) : null,
    created: created?.created ?? null,
  };
}

/**
 * Applies user-scoped Jira issue updates (assignee, priority, additive label).
 */
export async function updateJiraIssue(
  issueKey,
  { assigneeAccountId, priority, addLabel },
  { forgeApi = api } = {},
) {
  const userApi = getJiraUserClient(forgeApi);
  const body = {};

  if (assigneeAccountId) {
    body.fields = {
      ...(body.fields ?? {}),
      assignee: { accountId: assigneeAccountId },
    };
  }
  if (priority) {
    body.fields = {
      ...(body.fields ?? {}),
      priority: { name: priority },
    };
  }
  if (addLabel) {
    body.update = {
      labels: [{ add: addLabel }],
    };
  }

  const response = await userApi.requestJira(route`/rest/api/3/issue/${issueKey}`, {
    method: "PUT",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });

  await assertAtlassianResponse(response, `updating Jira issue ${issueKey}`);
  return { updated: true };
}

/**
 * Searches accessible Confluence content (pages/blogposts) using CQL.
 */
export async function searchConfluencePages(topic, { spaceKey, limit = 5, forgeApi = api } = {}) {
  const userApi = getConfluenceUserClient(forgeApi);
  const escapedTopic = escapeQueryLiteral(topic);
  const clauses = [`type IN (page, blogpost)`, `text ~ "${escapedTopic}"`];
  if (spaceKey) {
    clauses.push(`space = "${escapeQueryLiteral(spaceKey)}"`);
  }
  const cql = clauses.join(" AND ");

  const response = await userApi.requestConfluence(
    route`/wiki/rest/api/content/search?cql=${cql}&limit=${limit}`,
    { headers: { Accept: "application/json" } },
  );
  await assertAtlassianResponse(response, `searching Confluence decisions for "${topic}"`);

  const payload = await readResponseJsonSafely(response);
  const results = Array.isArray(payload?.results)
    ? payload.results.filter((item) => item && typeof item === "object")
    : [];
  const baseUrl = trimTrailingSlashes(payload?._links?.base ?? "");

  return results.map((item) => {
    const webui = item?._links?.webui ?? "";
    const url = webui
      ? baseUrl
        ? `${baseUrl}${webui.startsWith("/") ? webui : `/${webui}`}`
        : webui
      : null;

    return {
      id: item?.id ? String(item.id) : null,
      title: item?.title ?? "Untitled Confluence Page",
      type: item?.type ?? "page",
      spaceKey: item?.space?.key ?? item?._expandable?.space ?? null,
      url,
      excerpt: typeof item?.excerpt === "string" ? item.excerpt.trim() : "",
    };
  });
}

const TEAMWORK_GRAPH_SEARCH_QUERY = `
  query SecureFlowTeamworkContext($query: String!, $first: Int!) {
    graphStore {
      query(query: $query, first: $first) {
        edges {
          node {
            id
            data {
              __typename
              ... on JiraIssue {
                key
                summary
                status {
                  name
                }
              }
              ... on ConfluencePage {
                id
                title
                links {
                  webui
                }
              }
            }
          }
        }
      }
    }
  }
`;

/**
 * Queries Atlassian Teamwork Graph via `requestTeamworkGraph` (with fallback
 * to `requestGraph`). Degrades gracefully if Teamwork Graph is unavailable on
 * a site so Jira/Confluence correlation still returns useful results.
 */
export async function queryTeamworkGraphRelations(
  entityRef,
  { resolvedAri = null, forgeApi = api } = {},
) {
  const userApi = getUserClient(forgeApi);
  const escapedRef = escapeQueryLiteral(resolvedAri || entityRef);
  const cypherOrFilter = resolvedAri
    ? `SELECT * FROM WORK_ITEM WHERE id = '${escapedRef}'`
    : escapedRef;

  const variables = { query: cypherOrFilter, first: 10 };

  let response;
  let apiUsed = "none";

  try {
    if (typeof userApi.requestTeamworkGraph === "function") {
      apiUsed = "requestTeamworkGraph";
      response = await userApi.requestTeamworkGraph(
        TEAMWORK_GRAPH_SEARCH_QUERY,
        variables,
        "SecureFlowTeamworkContext",
      );
    } else if (typeof userApi.requestGraph === "function") {
      apiUsed = "requestGraph";
      response = await userApi.requestGraph(TEAMWORK_GRAPH_SEARCH_QUERY, variables);
    } else {
      return {
        available: false,
        apiUsed,
        edges: [],
        note: "Teamwork Graph client method is not available in this runtime.",
      };
    }

    if (response?.status === 401 || response?.status === 403) {
      throw new PermissionDeniedError(
        `Teamwork Graph permission denied (HTTP ${response.status}). Ensure graph read scopes and Teamwork Graph access are granted.`,
      );
    }
    if (response?.status === 429) {
      throw new RateLimitError(
        "Rate limited by Teamwork Graph (HTTP 429).",
        parseRetryAfterSeconds(response),
      );
    }
    if (!response?.ok) {
      return {
        available: false,
        apiUsed,
        edges: [],
        note: `Teamwork Graph returned HTTP ${response?.status ?? "error"}; falling back to direct Jira/Confluence correlation.`,
      };
    }

    const payload = await readResponseJsonSafely(response);
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return {
        available: false,
        apiUsed,
        edges: [],
        note: "Teamwork Graph returned malformed or empty JSON payload; falling back to direct Jira/Confluence correlation.",
      };
    }

    if (Array.isArray(payload?.errors) && payload.errors.length > 0 && !payload?.data) {
      return {
        available: false,
        apiUsed,
        edges: [],
        note: payload.errors
          .map((err) => err?.message)
          .filter(Boolean)
          .join("; "),
      };
    }

    const rawEdges = payload?.data?.graphStore?.query?.edges ?? [];
    const edges = Array.isArray(rawEdges)
      ? rawEdges
          .map((edge) => {
            const node = edge?.node && typeof edge.node === "object" ? edge.node : {};
            const data = node.data && typeof node.data === "object" ? node.data : {};
            return {
              id: node.id ?? null,
              type: data.__typename ?? "GraphNode",
              key: data.key ?? null,
              title: data.summary ?? data.title ?? null,
              status: data.status?.name ?? null,
            };
          })
          .filter((item) => item.id || item.key || item.title)
      : [];

    const partialGraphErrors = Array.isArray(payload?.errors)
      ? payload.errors
          .map((err) => err?.message)
          .filter(Boolean)
          .join("; ")
      : "";

    return {
      available: true,
      apiUsed,
      edges,
      note:
        partialGraphErrors ||
        (edges.length === 0 ? "Teamwork Graph query succeeded with zero matching edges." : null),
    };
  } catch (err) {
    if (err instanceof AtlassianApiError) {
      throw err;
    }
    return {
      available: false,
      apiUsed,
      edges: [],
      note: err instanceof Error ? err.message : "Teamwork Graph query failed gracefully.",
    };
  }
}

/**
 * Fetches live SecureFlow scan findings ONLY when SECUREFLOW_API_URL is
 * explicitly configured in the Forge environment. Returns empty metadata when
 * unconfigured so handlers never fabricate synthetic findings.
 *
 * @param {string} target
 * @param {{
 *   env?: Record<string, string | undefined>;
 *   forgeApi?: unknown;
 *   fetchFn?: typeof fetch;
 * }} [deps]
 */
export async function fetchConfiguredSecureFlowFindings(
  target,
  { env = process.env, forgeApi = api, fetchFn = undefined } = {},
) {
  const baseUrl = trimTrailingSlashes(env?.SECUREFLOW_API_URL ?? "");
  if (!baseUrl) {
    return {
      configured: false,
      status: "unconfigured",
      findings: [],
      note: "SECUREFLOW_API_URL is not configured.",
    };
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(baseUrl);
  } catch {
    return {
      configured: false,
      status: "unconfigured",
      findings: [],
      note: "SECUREFLOW_API_URL is not a valid URL.",
    };
  }
  if (
    parsedUrl.protocol !== "https:" &&
    parsedUrl.hostname !== "localhost" &&
    parsedUrl.hostname !== "127.0.0.1"
  ) {
    return {
      configured: false,
      status: "unconfigured",
      findings: [],
      note: "SECUREFLOW_API_URL must use HTTPS outside localhost.",
    };
  }

  const endpoint = `${baseUrl}/api/findings?target=${encodeURIComponent(target)}`;
  const headers = { Accept: "application/json" };
  if (env?.SECUREFLOW_API_TOKEN) {
    headers.Authorization = `Bearer ${env.SECUREFLOW_API_TOKEN}`;
  }

  try {
    const fetcher =
      typeof fetchFn === "function"
        ? fetchFn
        : typeof forgeApi?.fetch === "function"
          ? forgeApi.fetch
          : fetch;
    const response = await fetcher(endpoint, { method: "GET", headers });
    if (!response) {
      return {
        configured: true,
        status: "error",
        findings: [],
        note: "Empty or missing response from SecureFlow API.",
      };
    }
    if (response.status === 429) {
      const retryAfterSeconds = parseRetryAfterSeconds(response) ?? 30;
      return {
        configured: true,
        status: "rate_limited",
        retryAfterSeconds,
        findings: [],
        note: `SecureFlow API rate limited (HTTP 429). Retry after ${retryAfterSeconds}s.`,
      };
    }
    if (response.status === 401 || response.status === 403) {
      return {
        configured: true,
        status: "permission_denied",
        findings: [],
        note: `SecureFlow API rejected credentials (HTTP ${response.status}).`,
      };
    }
    if (!response.ok) {
      return {
        configured: true,
        status: "error",
        findings: [],
        note: `SecureFlow API returned HTTP ${response.status ?? "error"}.`,
      };
    }
    const data = await readResponseJsonSafely(response);
    const rawList = Array.isArray(data)
      ? data
      : data && typeof data === "object" && Array.isArray(data.findings)
        ? data.findings
        : null;
    if (!rawList) {
      return {
        configured: true,
        status: "error",
        findings: [],
        note: "SecureFlow API returned malformed JSON or missing findings array.",
      };
    }
    const list = rawList.filter((item) => item && typeof item === "object");
    return {
      configured: true,
      status: list.length > 0 ? "ok" : "empty",
      findings: list,
      note: null,
    };
  } catch (err) {
    return {
      configured: true,
      status: "error",
      findings: [],
      note: err instanceof Error ? err.message : "Failed to reach SecureFlow API.",
    };
  }
}
