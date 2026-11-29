import crypto from "node:crypto";
import { maskSecrets } from "@/lib/armor/secret-masking";
import { validateOutboundWebhookUrl } from "@/lib/webhooks/outbound-security";

export interface TeamworkGraphGoal {
  id: string;
  name: string;
  status: string;
  url?: string;
  source: string;
}

export interface TeamworkGraphIssue {
  id: string;
  key: string;
  summary: string;
  status: string;
  priority?: string;
  relationship: string;
  source: string;
}

export interface TeamworkGraphDecisionDoc {
  id: string;
  title: string;
  status?: string;
  url?: string;
  source: string;
}

export interface TeamworkGraphDeployment {
  id: string;
  name: string;
  state: string;
  environment: string;
  url?: string;
  source: string;
}

export interface TeamworkGraphContributor {
  id: string;
  accountId?: string;
  displayName: string;
  role: string;
  url?: string;
  source: string;
}

export interface TeamworkGraphDiagnostics {
  sourcesQueried: string[];
  partialFailures: string[];
  missingScopes: string[];
  retryAfterSeconds: number | null;
  rateLimited: boolean;
  usedPersistedQuery: boolean;
}

export interface TeamworkGraphContext {
  status:
    "ok" | "partial" | "empty" | "unconfigured" | "rate_limited" | "permission_denied" | "error";
  entityRef: string;
  entityAri: string;
  goals: TeamworkGraphGoal[];
  relatedIssues: TeamworkGraphIssue[];
  decisionDocs: TeamworkGraphDecisionDoc[];
  deployments: TeamworkGraphDeployment[];
  contributors: TeamworkGraphContributor[];
  diagnostics: TeamworkGraphDiagnostics;
}

export interface SecurityFindingSummary {
  id: string;
  type: string;
  severity: string;
  fileLocation: string;
  lineStart?: number | null;
  lineEnd?: number | null;
  explanation?: string | null;
  remediation?: string | null;
  issueUrl?: string | null;
  repositoryFullName?: string | null;
  createdAt?: Date | string;
}

export interface TeamworkGraphRiskEvaluation {
  effectiveGate: "BLOCK" | "REVIEW" | "PASS";
  riskScore: number;
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  reasons: string[];
  recommendedActions: string[];
  activeBlockers: TeamworkGraphIssue[];
  failedDeployments: TeamworkGraphDeployment[];
  decisionDocs: TeamworkGraphDecisionDoc[];
  goals: TeamworkGraphGoal[];
  recommendedReviewers: TeamworkGraphContributor[];
}

export interface TeamworkGraphConfig {
  configured: boolean;
  graphqlUrl: string;
  siteUrl: string;
  cloudId: string;
  queryKey: string;
  authHeader: string | null;
  ingestUrl: string;
  ingestToken: string;
}

export interface TeamworkGraphDeps {
  fetchFn?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  env?: Record<string, string | undefined>;
  resolveDns?: boolean;
  maxRetries?: number;
  baseBackoffMs?: number;
}

export interface TeamworkGraphSyncNode {
  schemaVersion: string;
  id: string;
  updateSequenceNumber: number;
  displayName: string;
  description: string;
  url: string;
  createdAt: string;
  lastUpdatedAt: string;
  permissions: {
    accessControls: Array<{ principals: Array<{ type: "ATLASSIAN_WORKSPACE" }> }>;
  };
  "atlassian:remote-link": {
    type: "security";
    category: string;
    status: {
      appearance: "removed" | "in_progress" | "success";
      label: string;
    };
    attributeMap: Record<string, string>;
  };
}

export interface TeamworkGraphRelationshipEdge {
  from: { type: string; value: Record<string, string> };
  to: { type: string; value: Record<string, string> };
  type: string;
  updateSequenceNumber: number;
  updatedAt: string;
}

export interface TeamworkGraphSyncPayload {
  entityRef: string;
  recommendedGate: string;
  riskScore: number;
  objects: TeamworkGraphSyncNode[];
  relationships: TeamworkGraphRelationshipEdge[];
}

export interface TeamworkGraphPushResult {
  ok: boolean;
  status: "pushed" | "partial" | "unconfigured" | "rate_limited" | "permission_denied" | "error";
  pushedCount: number;
  rejected: Array<{ id?: string; reason?: string }>;
  retryAfterSeconds?: number | null;
  missingScopes?: string[];
  error?: string;
}

const DEFAULT_BASE_BACKOFF_MS = 200;
const MAX_BACKOFF_MS = 2000;

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function parseRetryAfter(headerValue: string | null | undefined): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  const numeric = Number(trimmed);
  if (Number.isFinite(numeric) && numeric >= 0) {
    return Math.ceil(numeric);
  }
  const timestamp = Date.parse(trimmed);
  if (!Number.isNaN(timestamp)) {
    const diffMs = timestamp - Date.now();
    return diffMs > 0 ? Math.ceil(diffMs / 1000) : 1;
  }
  return null;
}

function normalizeSiteUrl(rawSiteUrl: string): string {
  const trimmed = rawSiteUrl.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return `https://${trimmed}`;
}

/**
 * Resolve Atlassian Teamwork Graph configuration exclusively from environment settings.
 */
export function resolveTeamworkGraphConfig(
  env: Record<string, string | undefined> = process.env,
): TeamworkGraphConfig {
  const siteUrl = normalizeSiteUrl(env.ATLASSIAN_SITE_URL || "");
  const explicitGraphqlUrl = (env.ATLASSIAN_TWG_GRAPHQL_URL || "").trim();
  const graphqlUrl = explicitGraphqlUrl || (siteUrl ? `${siteUrl}/gateway/api/graphql/twg` : "");
  const cloudId = (env.ATLASSIAN_CLOUD_ID || "").trim();
  const queryKey = (env.ATLASSIAN_TWG_QUERY_KEY || "").trim();

  const oauthToken = (env.ATLASSIAN_OAUTH_ACCESS_TOKEN || "").trim();
  const apiEmail = (env.ATLASSIAN_API_EMAIL || "").trim();
  const apiToken = (env.ATLASSIAN_API_TOKEN || "").trim();

  let authHeader: string | null = null;
  if (oauthToken) {
    authHeader = `Bearer ${oauthToken}`;
  } else if (apiEmail && apiToken) {
    const basic = Buffer.from(`${apiEmail}:${apiToken}`, "utf8").toString("base64");
    authHeader = `Basic ${basic}`;
  }

  const ingestUrl = (env.SECUREFLOW_FORGE_INGEST_URL || "").trim();
  const ingestToken = (env.SECUREFLOW_FORGE_INGEST_TOKEN || "").trim();

  return {
    configured: Boolean(graphqlUrl && authHeader),
    graphqlUrl,
    siteUrl,
    cloudId,
    queryKey,
    authHeader,
    ingestUrl,
    ingestToken,
  };
}

interface GraphQlErrorItem {
  message?: string;
  path?: Array<string | number>;
  extensions?: {
    classification?: string;
    code?: string;
    statusCode?: number;
  };
}

function classifyGraphErrors(errors: GraphQlErrorItem[], fallbackScope: string): string[] {
  const missing = new Set<string>();
  const text = errors
    .map(
      (e) => `${e.message || ""} ${e.extensions?.classification || ""} ${(e.path || []).join("/")}`,
    )
    .join(" ")
    .toLowerCase();

  if (text.includes("goal")) missing.add("read:graph:goal:atlassian");
  if (text.includes("deployment") || text.includes("artifact")) {
    missing.add("read:graph:deployment:external");
    missing.add("read:graph:pull-request:external");
  }
  if (text.includes("confluence") || text.includes("page")) {
    missing.add("read:graph:page:confluence");
  }
  if (text.includes("issue") || text.includes("jira")) {
    missing.add("read:graph:issue:jira");
  }
  if (missing.size === 0 && fallbackScope) {
    missing.add(fallbackScope);
  }
  return Array.from(missing);
}

async function fetchWithRateLimitRetry(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  {
    maxRetries = 2,
    baseBackoffMs = DEFAULT_BASE_BACKOFF_MS,
    sleep = defaultSleep,
  }: { maxRetries?: number; baseBackoffMs?: number; sleep?: (ms: number) => Promise<void> } = {},
): Promise<Response> {
  let attempt = 0;
  while (true) {
    const response = await fetchFn(url, init);
    if (response.status !== 429 || attempt >= maxRetries) {
      return response;
    }
    const retryAfter = parseRetryAfter(response.headers.get("retry-after"));
    const waitMs = Math.min(
      MAX_BACKOFF_MS,
      retryAfter !== null ? retryAfter * 1000 : baseBackoffMs * Math.pow(2, attempt),
    );
    await sleep(waitMs);
    attempt += 1;
  }
}

const CURATED_ISSUE_GRAPH_QUERY = `
  query SecureFlowServerIssueContext($issueAri: ID!) {
    graphStore {
      jiraWorkItemGoals(id: $issueAri, first: 10) {
        edges {
          node {
            id
            ... on AtlassianGoal {
              ari
              name
              state { label }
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
          }
        }
      }
    }
  }
`;

const PERSISTED_CUSTOM_QUERY = `
  query SecureFlowServerPersistedContext($queryKey: String!, $params: CypherRequestParams) {
    graphStore {
      customQuery(queryKey: $queryKey, params: $params, first: 25) {
        edges {
          node {
            columns {
              key
              value {
                ... on CypherQueryResultNode {
                  id
                  data {
                    __typename
                    ... on JiraWorkItem { ari key summary status }
                    ... on ConfluencePage { ari title url }
                    ... on AtlassianGoal { ari name url }
                    ... on ExternalDeployment { id name url state environment }
                    ... on ExternalPullRequest { id name url reviewStatus }
                    ... on AtlassianUser { accountId name }
                  }
                }
                ... on CypherQueryResultListNode {
                  nodes {
                    id
                    data {
                      __typename
                      ... on JiraWorkItem { ari key summary status }
                      ... on ConfluencePage { ari title url }
                      ... on AtlassianGoal { ari name url }
                      ... on ExternalDeployment { id name url state environment }
                      ... on ExternalPullRequest { id name url reviewStatus }
                      ... on AtlassianUser { accountId name }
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

interface RawCustomColumn {
  key?: string;
  value?: {
    id?: string;
    data?: Record<string, unknown>;
    nodes?: Array<{ id?: string; data?: Record<string, unknown> }>;
  };
}

function collectPersistedNodes(
  edges: Array<{ node?: { columns?: RawCustomColumn[] } }> | undefined,
  goals: TeamworkGraphGoal[],
  relatedIssues: TeamworkGraphIssue[],
  decisionDocs: TeamworkGraphDecisionDoc[],
  deployments: TeamworkGraphDeployment[],
  contributors: TeamworkGraphContributor[],
) {
  if (!Array.isArray(edges)) return;
  for (const edge of edges) {
    const columns = edge.node?.columns;
    if (!Array.isArray(columns)) continue;
    for (const col of columns) {
      const val = col.value;
      const items: Array<{ id?: string; data: Record<string, unknown> }> = [];
      if (val?.data) items.push({ id: val.id, data: val.data });
      if (Array.isArray(val?.nodes)) {
        for (const n of val.nodes) {
          if (n.data) items.push({ id: n.id, data: n.data });
        }
      }
      for (const entry of items) {
        const d = entry.data;
        const typeName = String(d.__typename || "");
        if (typeName === "JiraWorkItem") {
          relatedIssues.push({
            id: String(d.ari || entry.id || ""),
            key: String(d.key || entry.id || ""),
            summary: String(d.summary || ""),
            status: String(d.status || "Unknown"),
            relationship: col.key || "Teamwork Graph Edge",
            source: "teamwork_graph",
          });
        } else if (typeName === "ConfluencePage") {
          decisionDocs.push({
            id: String(d.ari || entry.id || ""),
            title: String(d.title || "Confluence Decision Doc"),
            url: typeof d.url === "string" ? d.url : undefined,
            source: "teamwork_graph",
          });
        } else if (typeName === "AtlassianGoal") {
          goals.push({
            id: String(d.ari || entry.id || ""),
            name: String(d.name || "Goal"),
            status: "Active",
            url: typeof d.url === "string" ? d.url : undefined,
            source: "teamwork_graph",
          });
        } else if (typeName === "ExternalDeployment") {
          deployments.push({
            id: String(d.id || entry.id || ""),
            name: String(d.name || "Deployment"),
            state: String(d.state || "unknown"),
            environment: String(d.environment || "unmapped"),
            url: typeof d.url === "string" ? d.url : undefined,
            source: "teamwork_graph",
          });
        } else if (typeName === "ExternalPullRequest") {
          deployments.push({
            id: String(d.id || entry.id || ""),
            name: String(d.name || "Pull Request"),
            state: String(d.reviewStatus || "open"),
            environment: "scm-pr",
            url: typeof d.url === "string" ? d.url : undefined,
            source: "teamwork_graph",
          });
        } else if (typeName === "AtlassianUser") {
          contributors.push({
            id: String(d.accountId || entry.id || ""),
            accountId: typeof d.accountId === "string" ? d.accountId : undefined,
            displayName: String(d.name || d.accountId || "Contributor"),
            role: col.key || "Contributor",
            source: "teamwork_graph",
          });
        }
      }
    }
  }
}

/**
 * Fetch real organizational context from Atlassian Teamwork Graph + Jira REST.
 * Returns explicit typed states for unconfigured, rate-limited, missing permissions, and empty graphs.
 */
export async function fetchTeamworkGraphContext(
  {
    entityRef = "",
    issueKey = "",
    issueId = "",
    entityAri = "",
    pageId = "",
  }: {
    entityRef?: string;
    issueKey?: string;
    issueId?: string;
    entityAri?: string;
    pageId?: string;
  },
  deps: TeamworkGraphDeps = {},
): Promise<TeamworkGraphContext> {
  const env = deps.env ?? process.env;
  const fetchFn = deps.fetchFn ?? globalThis.fetch;
  const config = resolveTeamworkGraphConfig(env);

  const diagnostics: TeamworkGraphDiagnostics = {
    sourcesQueried: [],
    partialFailures: [],
    missingScopes: [],
    retryAfterSeconds: null,
    rateLimited: false,
    usedPersistedQuery: false,
  };

  const goals: TeamworkGraphGoal[] = [];
  const relatedIssues: TeamworkGraphIssue[] = [];
  const decisionDocs: TeamworkGraphDecisionDoc[] = [];
  const deployments: TeamworkGraphDeployment[] = [];
  const contributors: TeamworkGraphContributor[] = [];

  if (!config.configured) {
    return {
      status: "unconfigured",
      entityRef: entityRef || issueKey || pageId,
      entityAri,
      goals,
      relatedIssues,
      decisionDocs,
      deployments,
      contributors,
      diagnostics,
    };
  }

  const urlCheck = await validateOutboundWebhookUrl(config.graphqlUrl, {
    resolveDns: deps.resolveDns ?? false,
  });
  if (!urlCheck.ok) {
    diagnostics.partialFailures.push(urlCheck.error || "Invalid Teamwork Graph URL.");
    return {
      status: "error",
      entityRef: entityRef || issueKey || pageId,
      entityAri,
      goals,
      relatedIssues,
      decisionDocs,
      deployments,
      contributors,
      diagnostics,
    };
  }

  let resolvedIssueId = issueId;
  if (issueKey && config.siteUrl) {
    const jiraUrl = `${config.siteUrl}/rest/api/3/issue/${encodeURIComponent(issueKey)}?fields=summary,status,priority,issuelinks,assignee`;
    diagnostics.sourcesQueried.push("jira_rest_issue");
    try {
      const jiraRes = await fetchWithRateLimitRetry(
        fetchFn,
        jiraUrl,
        {
          method: "GET",
          headers: {
            Authorization: config.authHeader!,
            Accept: "application/json",
          },
        },
        deps,
      );

      if (jiraRes.status === 429) {
        diagnostics.rateLimited = true;
        diagnostics.retryAfterSeconds = parseRetryAfter(jiraRes.headers.get("retry-after")) ?? 5;
        diagnostics.partialFailures.push("Jira issue lookup rate-limited (429).");
      } else if (jiraRes.status === 401 || jiraRes.status === 403) {
        diagnostics.missingScopes.push("read:jira-work");
        diagnostics.partialFailures.push("Jira authorization denied (401/403).");
      } else if (jiraRes.ok) {
        const issueData = (await jiraRes.json()) as {
          id?: string;
          fields?: {
            issuelinks?: Array<{
              type?: { inward?: string; outward?: string };
              inwardIssue?: {
                id?: string;
                key: string;
                fields?: {
                  summary?: string;
                  status?: { name?: string };
                  priority?: { name?: string };
                };
              };
              outwardIssue?: {
                id?: string;
                key: string;
                fields?: {
                  summary?: string;
                  status?: { name?: string };
                  priority?: { name?: string };
                };
              };
            }>;
            assignee?: { accountId?: string; displayName?: string };
          };
        };
        if (!resolvedIssueId && issueData.id) resolvedIssueId = issueData.id;
        for (const link of issueData.fields?.issuelinks ?? []) {
          if (link.inwardIssue) {
            relatedIssues.push({
              id: link.inwardIssue.id || link.inwardIssue.key,
              key: link.inwardIssue.key,
              summary: link.inwardIssue.fields?.summary || "",
              status: link.inwardIssue.fields?.status?.name || "Unknown",
              priority: link.inwardIssue.fields?.priority?.name,
              relationship: link.type?.inward || "Linked",
              source: "jira_rest",
            });
          }
          if (link.outwardIssue) {
            relatedIssues.push({
              id: link.outwardIssue.id || link.outwardIssue.key,
              key: link.outwardIssue.key,
              summary: link.outwardIssue.fields?.summary || "",
              status: link.outwardIssue.fields?.status?.name || "Unknown",
              priority: link.outwardIssue.fields?.priority?.name,
              relationship: link.type?.outward || "Relates to",
              source: "jira_rest",
            });
          }
        }
        if (issueData.fields?.assignee) {
          contributors.push({
            id: issueData.fields.assignee.accountId || "assignee",
            accountId: issueData.fields.assignee.accountId,
            displayName: issueData.fields.assignee.displayName || "Assignee",
            role: "Assignee",
            source: "jira_rest",
          });
        }
      }
    } catch (err) {
      diagnostics.partialFailures.push(
        err instanceof Error ? err.message : "Jira enrichment request failed.",
      );
    }
  }

  const resolvedAri =
    entityAri ||
    (config.cloudId && pageId
      ? `ari:cloud:confluence:${config.cloudId}:page/${pageId}`
      : config.cloudId && resolvedIssueId
        ? `ari:cloud:jira:${config.cloudId}:issue/${resolvedIssueId}`
        : "");

  if (resolvedAri) {
    diagnostics.sourcesQueried.push("teamwork_graph_curated");
    try {
      const gqlRes = await fetchWithRateLimitRetry(
        fetchFn,
        config.graphqlUrl,
        {
          method: "POST",
          headers: {
            Authorization: config.authHeader!,
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify({
            query: CURATED_ISSUE_GRAPH_QUERY,
            variables: { issueAri: resolvedAri },
          }),
        },
        deps,
      );

      if (gqlRes.status === 429) {
        diagnostics.rateLimited = true;
        diagnostics.retryAfterSeconds =
          diagnostics.retryAfterSeconds ?? parseRetryAfter(gqlRes.headers.get("retry-after")) ?? 5;
        diagnostics.partialFailures.push("Teamwork Graph GraphQL endpoint rate-limited (429).");
      } else if (gqlRes.status === 401 || gqlRes.status === 403) {
        diagnostics.missingScopes.push("read:graph:issue:jira");
        diagnostics.partialFailures.push("Teamwork Graph permission denied (401/403).");
      } else {
        const body = (await gqlRes.json()) as {
          data?: {
            graphStore?: {
              jiraWorkItemGoals?: {
                edges?: Array<{
                  node?: {
                    id?: string;
                    ari?: string;
                    name?: string;
                    url?: string;
                    state?: { label?: string };
                  };
                }>;
              };
              jiraWorkItemDevelopmentArtifacts?: {
                edges?: Array<{
                  node?: {
                    __typename?: string;
                    id?: string;
                    name?: string;
                    url?: string;
                    state?: string;
                    environment?: string;
                    reviewStatus?: string;
                  };
                }>;
              };
            };
          };
          errors?: GraphQlErrorItem[];
        };

        if (Array.isArray(body.errors) && body.errors.length > 0) {
          const scopeHints = classifyGraphErrors(body.errors, "read:graph:issue:jira");
          diagnostics.missingScopes.push(...scopeHints);
          diagnostics.partialFailures.push(body.errors.map((e) => e.message).join("; "));
        }

        for (const edge of body.data?.graphStore?.jiraWorkItemGoals?.edges ?? []) {
          if (!edge.node) continue;
          goals.push({
            id: edge.node.ari || edge.node.id || "goal",
            name: edge.node.name || "Atlassian Goal",
            status: edge.node.state?.label || "Active",
            url: edge.node.url,
            source: "teamwork_graph",
          });
        }

        for (const edge of body.data?.graphStore?.jiraWorkItemDevelopmentArtifacts?.edges ?? []) {
          if (!edge.node) continue;
          deployments.push({
            id: edge.node.id || "artifact",
            name: edge.node.name || edge.node.__typename || "Artifact",
            state: edge.node.state || edge.node.reviewStatus || "linked",
            environment:
              edge.node.environment ||
              (edge.node.__typename === "ExternalPullRequest" ? "scm-pr" : "deployment"),
            url: edge.node.url,
            source: "teamwork_graph",
          });
        }
      }
    } catch (err) {
      diagnostics.partialFailures.push(
        err instanceof Error ? err.message : "Teamwork Graph request failed.",
      );
    }
  }

  if (config.queryKey && (resolvedAri || entityRef || issueKey)) {
    diagnostics.sourcesQueried.push("teamwork_graph_persisted_custom_query");
    diagnostics.usedPersistedQuery = true;
    try {
      const customRes = await fetchWithRateLimitRetry(
        fetchFn,
        config.graphqlUrl,
        {
          method: "POST",
          headers: {
            Authorization: config.authHeader!,
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify({
            query: PERSISTED_CUSTOM_QUERY,
            variables: {
              queryKey: config.queryKey,
              params: {
                entityAri: resolvedAri || entityRef,
                entityRef: entityRef || issueKey || pageId,
              },
            },
          }),
        },
        deps,
      );

      if (customRes.status === 429) {
        diagnostics.rateLimited = true;
        diagnostics.retryAfterSeconds =
          diagnostics.retryAfterSeconds ??
          parseRetryAfter(customRes.headers.get("retry-after")) ??
          5;
        diagnostics.partialFailures.push("Persisted Teamwork Graph query rate-limited (429).");
      } else if (customRes.ok) {
        const body = (await customRes.json()) as {
          data?: {
            graphStore?: {
              customQuery?: { edges?: Array<{ node?: { columns?: RawCustomColumn[] } }> };
            };
          };
          errors?: GraphQlErrorItem[];
        };
        if (Array.isArray(body.errors) && body.errors.length > 0) {
          diagnostics.missingScopes.push(
            ...classifyGraphErrors(body.errors, "read:graph:issue:jira"),
          );
          diagnostics.partialFailures.push(body.errors.map((e) => e.message).join("; "));
        }
        collectPersistedNodes(
          body.data?.graphStore?.customQuery?.edges,
          goals,
          relatedIssues,
          decisionDocs,
          deployments,
          contributors,
        );
      }
    } catch (err) {
      diagnostics.partialFailures.push(
        err instanceof Error ? err.message : "Persisted Teamwork Graph query failed.",
      );
    }
  }

  diagnostics.missingScopes = Array.from(new Set(diagnostics.missingScopes));
  const totalCount =
    goals.length +
    relatedIssues.length +
    decisionDocs.length +
    deployments.length +
    contributors.length;

  let status: TeamworkGraphContext["status"] = "ok";
  if (diagnostics.rateLimited && totalCount === 0) {
    status = "rate_limited";
  } else if (diagnostics.missingScopes.length > 0 && totalCount === 0) {
    status = "permission_denied";
  } else if (diagnostics.partialFailures.length > 0) {
    status = totalCount > 0 ? "partial" : "error";
  } else if (totalCount === 0) {
    status = "empty";
  }

  return {
    status,
    entityRef: entityRef || issueKey || pageId,
    entityAri: resolvedAri,
    goals,
    relatedIssues,
    decisionDocs,
    deployments,
    contributors,
    diagnostics,
  };
}

function isClosedJiraStatus(status: string): boolean {
  return ["done", "closed", "resolved", "completed", "cancelled", "canceled"].includes(
    status.trim().toLowerCase(),
  );
}

/**
 * Evaluate PR / deployment readiness using BOTH SecureFlow findings and fetched Teamwork Graph context.
 */
export function evaluateTeamworkGraphRisk({
  target,
  graphContext,
  findings,
}: {
  target: string;
  graphContext: TeamworkGraphContext;
  findings: SecurityFindingSummary[];
}): TeamworkGraphRiskEvaluation {
  const activeBlockers = graphContext.relatedIssues.filter((issue) => {
    const rel = issue.relationship.toLowerCase();
    return !isClosedJiraStatus(issue.status) && (rel.includes("block") || rel.includes("depends"));
  });

  const failedDeployments = graphContext.deployments.filter((d) =>
    ["failed", "error", "rolled_back", "rolled back", "aborted"].includes(
      d.state.trim().toLowerCase(),
    ),
  );

  const criticalCount = findings.filter((f) => f.severity.toUpperCase() === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity.toUpperCase() === "HIGH").length;

  let riskScore = 0;
  const reasons: string[] = [];
  const recommendedActions: string[] = [];

  if (criticalCount > 0) {
    riskScore += Math.min(60, criticalCount * 35);
    reasons.push(`${criticalCount} CRITICAL SecureFlow finding(s) detected for "${target}".`);
    recommendedActions.push("Fix CRITICAL findings in SecureFlow before promoting changes.");
  }

  if (highCount > 0) {
    riskScore += Math.min(35, highCount * 20);
    reasons.push(`${highCount} HIGH severity finding(s) detected for "${target}".`);
    recommendedActions.push("Triage or remediate open HIGH severity findings.");
  }

  if (failedDeployments.length > 0) {
    riskScore += Math.min(30, failedDeployments.length * 20);
    const names = failedDeployments
      .map((d) => `${d.name} (${d.environment}: ${d.state})`)
      .join(", ");
    reasons.push(`Teamwork Graph reports failed/rolled-back recent deployment(s): ${names}.`);
    recommendedActions.push(`Inspect deployment instability (${names}) before rolling forward.`);
  }

  if (activeBlockers.length > 0) {
    riskScore += Math.min(25, activeBlockers.length * 15);
    const keys = activeBlockers.map((b) => `${b.key} (${b.status})`).join(", ");
    reasons.push(`Open Jira blocker dependency in Teamwork Graph: ${keys}.`);
    recommendedActions.push(`Clear linked blocker issue(s): ${keys}.`);
  }

  if (
    graphContext.decisionDocs.length === 0 &&
    (riskScore >= 25 || graphContext.deployments.length > 0)
  ) {
    riskScore += 10;
    reasons.push("No Confluence architecture/decision document is linked in Teamwork Graph.");
    recommendedActions.push("Attach a Confluence decision record before final approval.");
  }

  riskScore = Math.min(100, riskScore);

  let effectiveGate: "BLOCK" | "REVIEW" | "PASS" = "PASS";
  if (
    criticalCount > 0 ||
    (highCount > 0 && (failedDeployments.length > 0 || activeBlockers.length > 0))
  ) {
    effectiveGate = "BLOCK";
  } else if (
    highCount > 0 ||
    failedDeployments.length > 0 ||
    activeBlockers.length > 0 ||
    riskScore >= 15 ||
    graphContext.status === "rate_limited" ||
    graphContext.status === "permission_denied"
  ) {
    effectiveGate = "REVIEW";
  }

  let riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" = "LOW";
  if (riskScore >= 70) riskLevel = "CRITICAL";
  else if (riskScore >= 40) riskLevel = "HIGH";
  else if (riskScore >= 15) riskLevel = "MEDIUM";

  return {
    effectiveGate,
    riskScore,
    riskLevel,
    reasons,
    recommendedActions,
    activeBlockers,
    failedDeployments,
    decisionDocs: graphContext.decisionDocs,
    goals: graphContext.goals,
    recommendedReviewers: graphContext.contributors,
  };
}

/**
 * Construct structured Teamwork Graph objects & typed relationship edges
 * from SecureFlow findings and evaluations, scrubbing any secrets first.
 */
export function buildTeamworkGraphSyncPayload({
  entityRef,
  issueKey,
  findings,
  evaluation,
  baseUrl = "https://secure-flow-six.vercel.app",
}: {
  entityRef: string;
  issueKey?: string;
  findings: SecurityFindingSummary[];
  evaluation: TeamworkGraphRiskEvaluation;
  baseUrl?: string;
}): TeamworkGraphSyncPayload {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const seq = Date.now();
  const now = new Date(seq).toISOString();

  const items = findings.length > 0 ? findings.slice(0, 25) : [];
  const objects: TeamworkGraphSyncNode[] = items.map((f) => {
    const severity = f.severity.toUpperCase();
    const appearance =
      severity === "CRITICAL" || severity === "HIGH"
        ? "removed"
        : severity === "LOW"
          ? "success"
          : "in_progress";
    const safeDesc = maskSecrets(
      f.explanation || f.remediation || `${f.type} finding at ${f.fileLocation}`,
    );

    return {
      schemaVersion: "2.0",
      id: `secureflow-finding-${f.id}`,
      updateSequenceNumber: seq,
      displayName: `[SecureFlow ${severity}] ${f.type}: ${f.fileLocation}`,
      description: safeDesc,
      url: `${cleanBase}/dashboard/findings/${encodeURIComponent(f.id)}`,
      createdAt: f.createdAt ? new Date(f.createdAt).toISOString() : now,
      lastUpdatedAt: now,
      permissions: {
        accessControls: [{ principals: [{ type: "ATLASSIAN_WORKSPACE" }] }],
      },
      "atlassian:remote-link": {
        type: "security",
        category: "Security Finding",
        status: {
          appearance,
          label: severity,
        },
        attributeMap: {
          repository: f.repositoryFullName || entityRef,
          recommendedGate: evaluation.effectiveGate,
          riskScore: String(evaluation.riskScore),
        },
      },
    };
  });

  if (objects.length === 0) {
    objects.push({
      schemaVersion: "2.0",
      id: `secureflow-summary-${entityRef}`,
      updateSequenceNumber: seq,
      displayName: `[SecureFlow ${evaluation.effectiveGate}] Context Summary for ${entityRef}`,
      description: maskSecrets(
        evaluation.reasons.join(" | ") || `Verified context for ${entityRef}`,
      ),
      url: `${cleanBase}/dashboard/findings`,
      createdAt: now,
      lastUpdatedAt: now,
      permissions: {
        accessControls: [{ principals: [{ type: "ATLASSIAN_WORKSPACE" }] }],
      },
      "atlassian:remote-link": {
        type: "security",
        category: "Release Gate Summary",
        status: {
          appearance:
            evaluation.effectiveGate === "BLOCK"
              ? "removed"
              : evaluation.effectiveGate === "PASS"
                ? "success"
                : "in_progress",
          label: evaluation.effectiveGate,
        },
        attributeMap: {
          target: entityRef,
          riskScore: String(evaluation.riskScore),
        },
      },
    });
  }

  const relationships: TeamworkGraphRelationshipEdge[] = issueKey
    ? objects.map((obj) => ({
        from: { type: "atlassian:remote-link", value: { externalId: obj.id } },
        to: { type: "atlassian:work-item", value: { issueId: issueKey } },
        type: "FINDING_IMPACTS_WORK_ITEM",
        updateSequenceNumber: seq,
        updatedAt: now,
      }))
    : [];

  return {
    entityRef,
    recommendedGate: evaluation.effectiveGate,
    riskScore: evaluation.riskScore,
    objects,
    relationships,
  };
}

/**
 * Dispatch structured Teamwork Graph objects & relationships to a configured
 * Forge ingestion endpoint (`SECUREFLOW_FORGE_INGEST_URL`) with SSRF validation,
 * HMAC signature header, and rate-limit/permission handling.
 */
export async function pushTeamworkGraphContext(
  payload: TeamworkGraphSyncPayload,
  deps: TeamworkGraphDeps = {},
): Promise<TeamworkGraphPushResult> {
  const env = deps.env ?? process.env;
  const fetchFn = deps.fetchFn ?? globalThis.fetch;
  const config = resolveTeamworkGraphConfig(env);

  if (!config.ingestUrl) {
    return {
      ok: false,
      status: "unconfigured",
      pushedCount: 0,
      rejected: [],
      error:
        "SECUREFLOW_FORGE_INGEST_URL is not configured; payload built cleanly but no ingestion target was specified.",
    };
  }

  const urlCheck = await validateOutboundWebhookUrl(config.ingestUrl, {
    resolveDns: deps.resolveDns ?? false,
  });
  if (!urlCheck.ok) {
    return {
      ok: false,
      status: "error",
      pushedCount: 0,
      rejected: [],
      error: urlCheck.error || "Invalid ingestion endpoint URL.",
    };
  }

  const serializedBody = JSON.stringify(payload);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (config.ingestToken) {
    const hmac = crypto
      .createHmac("sha256", config.ingestToken)
      .update(serializedBody)
      .digest("hex");
    headers.Authorization = `Bearer ${config.ingestToken}`;
    headers["X-SecureFlow-Signature"] = `sha256=${hmac}`;
  }

  try {
    const res = await fetchWithRateLimitRetry(
      fetchFn,
      config.ingestUrl,
      { method: "POST", headers, body: serializedBody },
      deps,
    );

    if (res.status === 429) {
      return {
        ok: false,
        status: "rate_limited",
        pushedCount: 0,
        rejected: [],
        retryAfterSeconds: parseRetryAfter(res.headers.get("retry-after")) ?? 10,
        error: "Target Teamwork Graph ingest endpoint rate limit exceeded (429).",
      };
    }

    if (res.status === 401 || res.status === 403) {
      return {
        ok: false,
        status: "permission_denied",
        pushedCount: 0,
        rejected: [],
        missingScopes: ["write:object:jira"],
        error: "Teamwork Graph ingestion endpoint rejected credentials (401/403).",
      };
    }

    if (!res.ok) {
      return {
        ok: false,
        status: "error",
        pushedCount: 0,
        rejected: [],
        error: `Teamwork Graph ingestion returned HTTP ${res.status}.`,
      };
    }

    const resData = (await res.json().catch(() => ({}))) as {
      rejected?: Array<{ id?: string; reason?: string }>;
    };
    const rejected = Array.isArray(resData.rejected) ? resData.rejected : [];
    const pushedCount = Math.max(0, payload.objects.length - rejected.length);

    return {
      ok: rejected.length === 0,
      status: rejected.length > 0 ? "partial" : "pushed",
      pushedCount,
      rejected,
    };
  } catch (err) {
    return {
      ok: false,
      status: "error",
      pushedCount: 0,
      rejected: [],
      error:
        err instanceof Error ? err.message : "Failed to push context to Teamwork Graph endpoint.",
    };
  }
}
