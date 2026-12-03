import fs from "node:fs";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { validate as validateForgeManifest } from "@forge/manifest";
import {
  MCP_TOOLS,
  assignSecurityFollowup,
  connectorLifecycle,
  correlateConfluenceDecisions,
  createPanelResolver,
  evaluateReleaseReadiness,
  handleMcpRequest,
  postRemediationChecklist,
  pushTeamworkContext,
  queryTeamworkContext,
  triageSecurityContext,
} from "../forge/SecureFlow/src/index.js";

const FORGE_DIR = path.resolve(process.cwd(), "forge/SecureFlow");
const MANIFEST_PATH = path.join(FORGE_DIR, "manifest.yml");

interface MockResponseInit {
  ok?: boolean;
  status: number;
  statusText?: string;
  headers?: Record<string, string>;
  body?: unknown;
}

function makeHttpResponse({
  ok,
  status,
  statusText = "",
  headers = {},
  body = {},
}: MockResponseInit) {
  const normalizedHeaders = new Map(
    Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value]),
  );
  return {
    ok: ok ?? (status >= 200 && status < 300),
    status,
    statusText,
    headers: {
      get: (name: string) => normalizedHeaders.get(name.toLowerCase()) ?? null,
    },
    json: async () => body,
    text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
  };
}

function toRouteString(routeObj: unknown): string {
  if (typeof routeObj === "string") {
    return routeObj;
  }
  if (routeObj && typeof routeObj === "object" && "value" in routeObj) {
    return String((routeObj as { value: unknown }).value);
  }
  return String(routeObj ?? "");
}

interface MockForgeOptions {
  permissions?: Record<string, boolean>;
  jiraIssueStatus?: number;
  jiraIssue?: {
    id: string;
    key: string;
    summary: string;
    status: string;
    priority: string;
    labels?: string[];
  };
  searchIssues?: Array<{
    id: string;
    key: string;
    summary: string;
    status: string;
    priority: string;
  }>;
  confluenceStatus?: number;
  confluencePages?: Array<{
    id: string;
    title: string;
    webui: string;
    spaceKey?: string;
    excerpt?: string;
  }>;
  graphMode?: "teamworkGraph" | "requestGraph" | "error" | "denied";
  graphEdges?: Array<{
    id: string;
    type: string;
    key?: string;
    title: string;
    status?: string;
  }>;
  currentUserAccountId?: string;
  rateLimitOnJira?: boolean;
  externalFindings?: Array<{ id: string; severity: string; title: string }>;
}

function createMockForgeEnvironment(options: MockForgeOptions = {}) {
  const {
    permissions = {
      BROWSE_PROJECTS: true,
      ADD_COMMENTS: true,
      EDIT_ISSUES: true,
      ASSIGN_ISSUES: true,
    },
    jiraIssueStatus = 200,
    jiraIssue = {
      id: "10042",
      key: "SEC-42",
      summary: "Critical SQL injection risk in auth webhook handler",
      status: "In Progress",
      priority: "Highest",
      labels: ["security"],
    },
    searchIssues = [
      {
        id: "10042",
        key: "SEC-42",
        summary: "Critical SQL injection risk in auth webhook handler",
        status: "In Progress",
        priority: "Highest",
      },
    ],
    confluenceStatus = 200,
    confluencePages = [
      {
        id: "9001",
        title: "ADR-019 Parameterized Query Policy & Waiver Rules",
        webui: "/spaces/SEC/pages/9001",
        spaceKey: "SEC",
        excerpt: "All SQL queries in auth handlers must use parameterized statements.",
      },
    ],
    graphMode = "teamworkGraph",
    graphEdges = [
      {
        id: "ari:cloud:jira::issue/10042",
        type: "JiraIssue",
        key: "SEC-42",
        title: "Critical SQL injection risk in auth webhook handler",
        status: "In Progress",
      },
      {
        id: "ari:cloud:confluence::page/9001",
        type: "ConfluencePage",
        title: "ADR-019 Parameterized Query Policy & Waiver Rules",
      },
    ],
    currentUserAccountId = "user-account-777",
    rateLimitOnJira = false,
    externalFindings = [],
  } = options;

  const jiraCalls: Array<{ url: string; method: string; body?: unknown }> = [];
  const confluenceCalls: string[] = [];
  const graphCalls: string[] = [];

  const requestJira = vi.fn(
    async (routeObj: unknown, init: { method?: string; body?: string } = {}) => {
      const url = toRouteString(routeObj);
      const method = init.method ?? "GET";
      const parsedBody = init.body ? JSON.parse(init.body) : undefined;
      jiraCalls.push({ url, method, body: parsedBody });

      if (rateLimitOnJira) {
        return makeHttpResponse({
          status: 429,
          headers: { "retry-after": "15" },
          body: { errorMessages: ["Rate limit exceeded"] },
        });
      }

      if (url.startsWith("/rest/api/3/mypermissions")) {
        const responsePerms: Record<string, { havePermission: boolean }> = {};
        for (const [key, value] of Object.entries(permissions)) {
          responsePerms[key] = { havePermission: value };
        }
        return makeHttpResponse({ status: 200, body: { permissions: responsePerms } });
      }

      if (url === "/rest/api/3/myself") {
        return makeHttpResponse({
          status: 200,
          body: { accountId: currentUserAccountId, displayName: "Security Reviewer" },
        });
      }

      if (url.includes("/comment") && method === "POST") {
        return makeHttpResponse({
          status: 201,
          body: { id: "55123", created: "2026-11-30T10:00:00.000Z" },
        });
      }

      if (url.startsWith("/rest/api/3/issue/") && method === "PUT") {
        return makeHttpResponse({ status: 204, body: {} });
      }

      if (url.startsWith("/rest/api/3/issue/")) {
        if (jiraIssueStatus !== 200) {
          return makeHttpResponse({
            status: jiraIssueStatus,
            body: { errorMessages: ["Issue error"] },
          });
        }
        return makeHttpResponse({
          status: 200,
          body: {
            id: jiraIssue.id,
            key: jiraIssue.key,
            fields: {
              summary: jiraIssue.summary,
              status: { name: jiraIssue.status },
              priority: { name: jiraIssue.priority },
              assignee: { displayName: "Alice Sec", accountId: "acc-alice" },
              labels: jiraIssue.labels ?? [],
              issuelinks: [{ outwardIssue: { key: "SEC-99" } }],
              updated: "2026-11-30T09:00:00.000Z",
            },
          },
        });
      }

      if (url.startsWith("/rest/api/3/search")) {
        return makeHttpResponse({
          status: 200,
          body: {
            issues: searchIssues.map((item) => ({
              id: item.id,
              key: item.key,
              fields: {
                summary: item.summary,
                status: { name: item.status },
                priority: { name: item.priority },
                assignee: null,
                labels: ["security"],
                updated: "2026-11-30T09:00:00.000Z",
              },
            })),
          },
        });
      }

      return makeHttpResponse({ status: 404, body: {} });
    },
  );

  const requestConfluence = vi.fn(async (routeObj: unknown) => {
    const url = toRouteString(routeObj);
    confluenceCalls.push(url);
    if (confluenceStatus !== 200) {
      return makeHttpResponse({ status: confluenceStatus, body: { message: "Confluence error" } });
    }
    return makeHttpResponse({
      status: 200,
      body: {
        _links: { base: "https://example.atlassian.net/wiki" },
        results: confluencePages.map((page) => ({
          id: page.id,
          title: page.title,
          type: "page",
          space: { key: page.spaceKey ?? "SEC" },
          excerpt: page.excerpt ?? "",
          _links: { webui: page.webui },
        })),
      },
    });
  });

  const buildGraphResponse = () => {
    if (graphMode === "denied") {
      return makeHttpResponse({ status: 403, body: { errors: [{ message: "Forbidden" }] } });
    }
    if (graphMode === "error") {
      return makeHttpResponse({
        status: 500,
        body: { errors: [{ message: "Graph unavailable" }] },
      });
    }
    return makeHttpResponse({
      status: 200,
      body: {
        data: {
          graphStore: {
            query: {
              edges: graphEdges.map((edge) => ({
                node: {
                  id: edge.id,
                  data: {
                    __typename: edge.type,
                    key: edge.key,
                    summary: edge.type === "JiraIssue" ? edge.title : undefined,
                    title: edge.type !== "JiraIssue" ? edge.title : undefined,
                    status: edge.status ? { name: edge.status } : undefined,
                  },
                },
              })),
            },
          },
        },
      },
    });
  };

  const userClient: Record<string, unknown> = {
    requestJira,
    requestConfluence,
  };

  if (graphMode !== "requestGraph") {
    userClient.requestTeamworkGraph = vi.fn(async (query: string) => {
      graphCalls.push(query);
      return buildGraphResponse();
    });
  } else {
    userClient.requestGraph = vi.fn(async (query: string) => {
      graphCalls.push(query);
      return buildGraphResponse();
    });
  }

  const fetchMock = vi.fn(async () =>
    makeHttpResponse({
      status: 200,
      body: { findings: externalFindings },
    }),
  );

  const forgeApi = {
    asUser: () => userClient,
    fetch: fetchMock,
  };

  const env =
    externalFindings.length > 0
      ? { SECUREFLOW_API_URL: "https://secureflow.example.test", SECUREFLOW_API_TOKEN: "tok-test" }
      : {};

  return { forgeApi, env, jiraCalls, confluenceCalls, graphCalls };
}

type ManifestAction = {
  key: string;
  actionVerb: string;
  inputs?: Record<string, unknown>;
  outputs?: Record<string, { type: string; nullable: boolean }>;
  outputContext?: { entityName: string; outputType: string; outputDomain: string };
  function: string;
};

async function loadManifestActions(): Promise<Map<string, ManifestAction>> {
  const validation = await validateForgeManifest(false, MANIFEST_PATH);
  const actions = (
    validation.manifestObject?.yamlContent as { modules?: { action?: ManifestAction[] } }
  )?.modules?.action;
  return new Map((actions ?? []).map((item) => [item.key, item]));
}

function assertMatchesManifestOutputs(
  actionMap: Map<string, ManifestAction>,
  actionKey: string,
  result: Record<string, unknown>,
) {
  const spec = actionMap.get(actionKey);
  expect(spec?.outputs).toBeDefined();
  for (const [field, def] of Object.entries(spec?.outputs ?? {})) {
    const value = result[field];
    if (value === null) {
      expect(def.nullable, `${actionKey}.outputs.${field} must allow null`).toBe(true);
      continue;
    }
    expect(value, `${actionKey}.outputs.${field} missing`).not.toBeUndefined();
    if (def.type === "boolean") {
      expect(typeof value, `${actionKey}.${field}`).toBe("boolean");
    } else if (def.type === "integer") {
      expect(Number.isInteger(value), `${actionKey}.${field}`).toBe(true);
    } else if (def.type === "number") {
      expect(typeof value, `${actionKey}.${field}`).toBe("number");
    } else {
      expect(typeof value, `${actionKey}.${field}`).toBe("string");
    }
  }
}

describe("Forge Rovo Assignable Agent (#2216)", () => {
  it("validates forge/SecureFlow/manifest.yml and Rovo SKILL.md definitions cleanly", async () => {
    const result = await validateForgeManifest(false, MANIFEST_PATH);
    expect(result.errors).toEqual([]);
    expect(result.success).toBe(true);

    const yaml = result.manifestObject?.yamlContent as {
      modules?: {
        "rovo:agent"?: Array<{ key: string; skills?: string[]; actions?: string[] }>;
        "rovo:skill"?: Array<{
          key: string;
          source: { dir: string };
          dependencies?: { tools?: string[] };
        }>;
        action?: Array<{
          key: string;
          actionVerb: string;
          inputs?: Record<string, unknown>;
          outputs?: Record<string, unknown>;
          outputContext?: { entityName: string; outputType: string; outputDomain: string };
          function: string;
        }>;
        "rovo:mcp"?: Array<{ key: string; tools: string[] }>;
        "jira:issuePanel"?: Array<{ key: string }>;
        "confluence:contentBylineItem"?: Array<{ key: string }>;
        function?: Array<{ key: string; handler: string }>;
      };
      permissions?: {
        scopes?: string[];
        external?: { fetch?: { backend?: Array<{ address: string }> } };
      };
    };

    const agent = yaml.modules?.["rovo:agent"]?.[0];
    expect(agent?.key).toBe("secureflow-security-agent");
    expect(agent?.skills).toEqual([
      "security-context-triage",
      "teamwork-risk-assessment",
      "remediation-handoff",
    ]);

    expect(yaml.modules?.["jira:issuePanel"]?.[0]?.key).toBe("secureflow-issue-context-panel");
    expect(yaml.modules?.["confluence:contentBylineItem"]?.[0]?.key).toBe(
      "secureflow-confluence-byline",
    );

    const actions = yaml.modules?.action ?? [];
    expect(actions.length).toBe(7);
    const rovoOutputActions = actions.filter((item) => item.key !== "push-teamwork-context");
    expect(rovoOutputActions.length).toBe(6);
    for (const action of rovoOutputActions) {
      expect(action.inputs).toBeDefined();
      expect(action.outputs).toBeDefined();
      expect(action.outputContext?.outputDomain).toBe("security");
      expect(agent?.actions).toContain(action.key);
    }
    expect(agent?.actions).toContain("push-teamwork-context");

    expect(yaml.permissions?.scopes).toEqual(
      expect.arrayContaining([
        "read:jira-work",
        "write:jira-work",
        "read:jira-user",
        "read:issue.remote-link:jira",
        "write:issue.remote-link:jira",
        "read:graph:goal:atlassian",
        "read:graph:team:atlassian",
        "read:graph:repository:external",
        "read:page:confluence",
        "write:page:confluence",
      ]),
    );
    expect(yaml.permissions?.external?.fetch?.backend).toEqual([
      { address: "https://secure-flow-six.vercel.app" },
    ]);

    const skillKeys = yaml.modules?.["rovo:skill"] ?? [];
    for (const skill of skillKeys) {
      const skillMd = path.join(FORGE_DIR, skill.source.dir, "SKILL.md");
      expect(fs.existsSync(skillMd)).toBe(true);
    }

    const mcpTools = yaml.modules?.["rovo:mcp"]?.[0]?.tools ?? [];
    expect(mcpTools).toEqual(MCP_TOOLS.map((tool) => tool.name));
    for (const action of actions) {
      expect(mcpTools).toContain(action.key);
    }
  });

  it("enforces strict input validation across Rovo actions", async () => {
    const { forgeApi } = createMockForgeEnvironment();

    const emptyTriage = await triageSecurityContext({ payload: { target: "   " } }, { forgeApi });
    expect(emptyTriage.ok).toBe(false);
    expect(emptyTriage.errorCode).toBe("VALIDATION_ERROR");

    const badSeverity = await triageSecurityContext(
      { payload: { target: "SEC-42", severityFilter: "EXTREME" } },
      { forgeApi },
    );
    expect(badSeverity.ok).toBe(false);
    expect(badSeverity.errorCode).toBe("VALIDATION_ERROR");

    const badIssueKey = await postRemediationChecklist(
      {
        payload: {
          issueKey: "invalid-key",
          summaryTitle: "Checklist",
          checklistItems: "Patch SQL query",
        },
      },
      { forgeApi },
    );
    expect(badIssueKey.ok).toBe(false);
    expect(badIssueKey.posted).toBe(false);
    expect(badIssueKey.errorCode).toBe("VALIDATION_ERROR");

    const emptyUpdate = await assignSecurityFollowup(
      { payload: { issueKey: "SEC-42" } },
      { forgeApi },
    );
    expect(emptyUpdate.ok).toBe(false);
    expect(emptyUpdate.applied).toBe(false);
    expect(emptyUpdate.errorCode).toBe("VALIDATION_ERROR");
  });

  it("enforces Jira RBAC permissions and never mutates when permissions are denied", async () => {
    const { forgeApi, jiraCalls } = createMockForgeEnvironment({
      permissions: {
        BROWSE_PROJECTS: true,
        ADD_COMMENTS: false,
        EDIT_ISSUES: true,
        ASSIGN_ISSUES: false,
      },
    });

    const commentResult = await postRemediationChecklist(
      {
        payload: {
          issueKey: "SEC-42",
          summaryTitle: "Remediation",
          checklistItems: "Use parameterized SQL\nAdd regression test",
        },
      },
      { forgeApi },
    );
    expect(commentResult.ok).toBe(false);
    expect(commentResult.posted).toBe(false);
    expect(commentResult.errorCode).toBe("PERMISSION_DENIED");
    expect(commentResult.auditMessage).toContain("ADD_COMMENTS");
    expect(jiraCalls.some((call) => call.method === "POST")).toBe(false);

    const assignResult = await assignSecurityFollowup(
      {
        payload: {
          issueKey: "SEC-42",
          assigneeAccountId: "self",
          priority: "High",
        },
      },
      { forgeApi },
    );
    expect(assignResult.ok).toBe(false);
    expect(assignResult.applied).toBe(false);
    expect(assignResult.errorCode).toBe("PERMISSION_DENIED");
    expect(assignResult.auditMessage).toContain("ASSIGN_ISSUES");
    expect(jiraCalls.some((call) => call.method === "PUT")).toBe(false);
  });

  it("handles Jira 429 rate limits and Confluence 403 graceful degradation", async () => {
    const rateLimited = createMockForgeEnvironment({ rateLimitOnJira: true });
    const triageRateLimited = await triageSecurityContext(
      { payload: { target: "SEC-42" } },
      { forgeApi: rateLimited.forgeApi },
    );
    expect(triageRateLimited.ok).toBe(false);
    expect(triageRateLimited.errorCode).toBe("RATE_LIMITED");
    expect(triageRateLimited.error).toContain("15s");

    const restrictedConfluence = createMockForgeEnvironment({ confluenceStatus: 403 });
    const triagePartial = await triageSecurityContext(
      { payload: { target: "SEC-42" } },
      { forgeApi: restrictedConfluence.forgeApi },
    );
    expect(triagePartial.ok).toBe(true);
    expect(triagePartial.jiraKey).toBe("SEC-42");
    expect(triagePartial.confluenceMatches).toEqual([]);
  });

  it("supports Teamwork Graph requestGraph fallback and graceful non-fatal errors", async () => {
    const graphFallback = createMockForgeEnvironment({ graphMode: "requestGraph" });
    const resFallback = await queryTeamworkContext(
      { payload: { entityRef: "SEC-42" } },
      { forgeApi: graphFallback.forgeApi },
    );
    expect(resFallback.ok).toBe(true);
    expect(resFallback.resolvedAri).toBe("ari:cloud:jira::issue/10042");
    expect(resFallback.graphRelationsCount).toBe(2);

    const graphError = createMockForgeEnvironment({ graphMode: "error" });
    const resDegraded = await queryTeamworkContext(
      { payload: { entityRef: "SEC-42" } },
      { forgeApi: graphError.forgeApi },
    );
    expect(resDegraded.ok).toBe(true);
    expect(resDegraded.jiraCount).toBe(2);
    expect(resDegraded.graphRelationsCount).toBe(0);
    expect(resDegraded.contextSummary).toContain("HTTP 500");
  });

  it("executes multi-step Rovo workflow 1: triage -> Confluence ADRs -> release readiness gate", async () => {
    const mock = createMockForgeEnvironment({
      externalFindings: [
        { id: "F-101", severity: "CRITICAL", title: "Unsanitized SQL query in webhook handler" },
        { id: "F-102", severity: "LOW", title: "Verbose debug banner" },
      ],
    });

    const step1 = await triageSecurityContext(
      { payload: { target: "SEC-42", severityFilter: "HIGH" } },
      { forgeApi: mock.forgeApi, env: mock.env },
    );
    expect(step1.ok).toBe(true);
    expect(step1.jiraKey).toBe("SEC-42");
    expect(step1.highestSeverity).toBe("CRITICAL");
    expect(step1.findingsCount).toBe(1);

    const step2 = await correlateConfluenceDecisions(
      { payload: { topic: "SQL injection webhook", spaceKey: "SEC", limit: 3 } },
      { forgeApi: mock.forgeApi },
    );
    expect(step2.ok).toBe(true);
    expect(step2.pagesFound).toBe(1);
    expect(step2.topPageUrl).toBe("https://example.atlassian.net/wiki/spaces/SEC/pages/9001");

    const step3 = await evaluateReleaseReadiness(
      { payload: { target: "SEC-42", environment: "production", maxAllowedSeverity: "HIGH" } },
      { forgeApi: mock.forgeApi, env: mock.env },
    );
    expect(step3.ok).toBe(true);
    expect(step3.verdict).toBe("BLOCKED");
    expect(step3.riskScore).toBeGreaterThanOrEqual(70);
    expect(step3.blockingFactors).toContain("SEC-42");
  });

  it("executes multi-step Rovo workflow 2: preview checklist -> post ADF comment -> assign to self", async () => {
    const mock = createMockForgeEnvironment({
      jiraIssue: {
        id: "10042",
        key: "SEC-42",
        summary: "Rotate exposed staging webhook secret",
        status: "Open",
        priority: "Low",
      },
      confluencePages: [
        {
          id: "9002",
          title: "Webhook Secret Rotation Runbook",
          webui: "/spaces/SEC/pages/9002",
        },
      ],
    });

    const triage = await triageSecurityContext(
      { payload: { target: "SEC-42" } },
      { forgeApi: mock.forgeApi, env: mock.env },
    );
    expect(triage.ok).toBe(true);

    const dryRunComment = await postRemediationChecklist(
      {
        payload: {
          issueKey: triage.jiraKey ?? "SEC-42",
          summaryTitle: "Secret Rotation Checklist",
          checklistItems: "- Revoke compromised token\n- Verify webhook HMAC rotation",
          severity: "HIGH",
          dryRun: true,
        },
      },
      { forgeApi: mock.forgeApi },
    );
    expect(dryRunComment.ok).toBe(true);
    expect(dryRunComment.dryRun).toBe(true);
    expect(dryRunComment.posted).toBe(false);
    expect(mock.jiraCalls.some((call) => call.method === "POST")).toBe(false);

    const postedComment = await postRemediationChecklist(
      {
        payload: {
          issueKey: "SEC-42",
          summaryTitle: "Secret Rotation Checklist",
          checklistItems: "Revoke compromised token; Verify webhook HMAC rotation",
          severity: "HIGH",
          dryRun: false,
        },
      },
      { forgeApi: mock.forgeApi },
    );
    expect(postedComment.ok).toBe(true);
    expect(postedComment.posted).toBe(true);
    expect(postedComment.commentId).toBe("55123");

    const postCall = mock.jiraCalls.find((call) => call.method === "POST");
    expect(postCall?.url).toBe("/rest/api/3/issue/SEC-42/comment");
    expect(postCall?.body).toMatchObject({
      body: { version: 1, type: "doc" },
    });

    const followup = await assignSecurityFollowup(
      {
        payload: {
          issueKey: "SEC-42",
          assigneeAccountId: "self",
          priority: "high",
          addLabel: "security-triaged",
        },
      },
      { forgeApi: mock.forgeApi },
    );
    expect(followup.ok).toBe(true);
    expect(followup.applied).toBe(true);
    expect(followup.assigneeAccountId).toBe("user-account-777");
    expect(followup.updatedFields).toBe("assignee, priority, labels");

    const putCall = mock.jiraCalls.find((call) => call.method === "PUT");
    expect(putCall?.url).toBe("/rest/api/3/issue/SEC-42");
    expect(putCall?.body).toEqual({
      fields: {
        assignee: { accountId: "user-account-777" },
        priority: { name: "High" },
      },
      update: {
        labels: [{ add: "security-triaged" }],
      },
    });
  });

  it("returns PASS readiness verdict when low-risk issue is resolved and Confluence runbook exists", async () => {
    const cleanMock = createMockForgeEnvironment({
      jiraIssue: {
        id: "10088",
        key: "SEC-88",
        summary: "Reviewed dependency bump for docs build",
        status: "Done",
        priority: "Low",
      },
    });

    const readiness = await evaluateReleaseReadiness(
      { payload: { target: "SEC-88", environment: "staging" } },
      { forgeApi: cleanMock.forgeApi },
    );
    expect(readiness.ok).toBe(true);
    expect(readiness.verdict).toBe("PASS");
    expect(readiness.riskScore).toBe(0);
    expect(readiness.blockingFactors).toBe("None");
  });

  it("exposes all 7 actions over MCP JSON-RPC 2.0 and validates arguments", async () => {
    const mock = createMockForgeEnvironment();

    const listRes = await handleMcpRequest(
      {
        method: "POST",
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      },
      { forgeApi: mock.forgeApi },
    );
    expect(listRes.statusCode).toBe(200);
    const listBody = JSON.parse(listRes.body);
    expect(listBody.result.tools).toHaveLength(7);
    expect(listBody.result.tools.map((t: { name: string }) => t.name)).toContain(
      "push-teamwork-context",
    );

    const invalidTypeRes = await handleMcpRequest(
      {
        method: "POST",
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "post-remediation-checklist",
            arguments: {
              issueKey: "SEC-42",
              summaryTitle: "Checklist",
              checklistItems: "Patch issue",
              dryRun: "not-a-bool",
            },
          },
        }),
      },
      { forgeApi: mock.forgeApi },
    );
    const invalidTypeBody = JSON.parse(invalidTypeRes.body);
    expect(invalidTypeBody.error?.code).toBe(-32602);

    const callRes = await handleMcpRequest(
      {
        method: "POST",
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "correlate-confluence-decisions",
            arguments: { topic: "SQL injection", limit: 2 },
          },
        }),
      },
      { forgeApi: mock.forgeApi },
    );
    const callBody = JSON.parse(callRes.body);
    expect(callBody.result.isError).toBe(false);
    const toolJson = JSON.parse(callBody.result.content[0].text);
    expect(toolJson.pagesFound).toBe(1);

    const methodNotAllowed = await handleMcpRequest({ method: "GET", body: "" });
    expect(methodNotAllowed.statusCode).toBe(405);
  });

  it("returns values matching manifest.yml outputs and outputContext schemas for every action", async () => {
    const actionMap = await loadManifestActions();
    const mock = createMockForgeEnvironment({
      externalFindings: [{ id: "F-1", severity: "HIGH", title: "Header missing" }],
    });

    const res1 = await triageSecurityContext(
      { payload: { target: "SEC-42" } },
      { forgeApi: mock.forgeApi, env: mock.env },
    );
    assertMatchesManifestOutputs(actionMap, "triage-security-context", res1);

    const res2 = await queryTeamworkContext(
      { payload: { entityRef: "SEC-42" } },
      { forgeApi: mock.forgeApi },
    );
    assertMatchesManifestOutputs(actionMap, "query-teamwork-context", res2);

    const res3 = await correlateConfluenceDecisions(
      { payload: { topic: "Parameterized Query" } },
      { forgeApi: mock.forgeApi },
    );
    assertMatchesManifestOutputs(actionMap, "correlate-confluence-decisions", res3);

    const res4 = await evaluateReleaseReadiness(
      { payload: { target: "SEC-42", environment: "production" } },
      { forgeApi: mock.forgeApi, env: mock.env },
    );
    assertMatchesManifestOutputs(actionMap, "evaluate-release-readiness", res4);

    const res5 = await postRemediationChecklist(
      {
        payload: {
          issueKey: "SEC-42",
          summaryTitle: "Checklist",
          checklistItems: "Step 1",
          dryRun: true,
        },
      },
      { forgeApi: mock.forgeApi },
    );
    assertMatchesManifestOutputs(actionMap, "post-remediation-checklist", res5);

    const res6 = await assignSecurityFollowup(
      {
        payload: {
          issueKey: "SEC-42",
          assigneeAccountId: "self",
          dryRun: true,
        },
      },
      { forgeApi: mock.forgeApi },
    );
    assertMatchesManifestOutputs(actionMap, "assign-security-followup", res6);
  });

  it("preserves #2215 pushTeamworkContext, connectorLifecycle, and createPanelResolver exports", async () => {
    const mock = createMockForgeEnvironment();
    const kvsStore = new Map<string, unknown>();
    const kvsSecrets = new Map<string, string>();
    const kvsClient = {
      get: async (key: string) => kvsStore.get(key),
      set: async (key: string, val: unknown) => {
        kvsStore.set(key, val);
      },
      getSecret: async (key: string) => kvsSecrets.get(key),
      setSecret: async (key: string, val: string) => {
        kvsSecrets.set(key, val);
      },
    };
    const setObjects = vi.fn(async () => ({
      success: true,
      results: { accepted: [{ entityId: { id: "secureflow-finding-1" } }], rejected: [] },
    }));

    const lifecycle = await connectorLifecycle(
      { connectionId: "conn-rovo-1", eventType: "CONNECTED" },
      { kvsClient: kvsClient as never },
    );
    expect(lifecycle).toEqual({ ok: true, connected: true, connectionId: "conn-rovo-1" });

    const pushed = await pushTeamworkContext(
      { payload: { entityRef: "SEC-42", summary: "Rovo verified" }, context: { cloudId: "c1" } },
      {
        api: mock.forgeApi as never,
        kvsClient: kvsClient as never,
        graphClient: { setObjects } as never,
        env: {},
      },
    );
    expect(pushed.ok).toBe(true);
    expect(typeof createPanelResolver).toBe("function");
  });
});
