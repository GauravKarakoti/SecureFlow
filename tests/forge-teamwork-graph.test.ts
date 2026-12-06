import { describe, it, expect, vi, beforeEach } from "vitest";
import path from "node:path";

// Mock Forge runtime packages BEFORE importing forge/SecureFlow/src/*.js so Vitest
// exercises the real vanilla JS Forge modules deterministically in Node.
const { mockKvsStore, mockKvsSecrets } = vi.hoisted(() => ({
  mockKvsStore: new Map<string, unknown>(),
  mockKvsSecrets: new Map<string, string>(),
}));

vi.mock("@forge/api", () => {
  const defaultRes = () => ({
    ok: false,
    status: 500,
    headers: new Headers(),
    json: async () => ({}),
    text: async () => "",
  });
  const apiObj = {
    asUser: () => ({
      requestJira: vi.fn(async () => defaultRes()),
      requestConfluence: vi.fn(async () => defaultRes()),
      requestTeamworkGraph: vi.fn(async () => defaultRes()),
    }),
    asApp: () => ({
      requestJira: vi.fn(async () => defaultRes()),
      requestGraph: vi.fn(async () => defaultRes()),
    }),
  };
  return {
    default: apiObj,
    route: (strings: TemplateStringsArray, ...vals: unknown[]) =>
      strings.reduce((acc, str, i) => acc + str + (vals[i] ?? ""), ""),
  };
});

vi.mock("@forge/kvs", () => ({
  kvs: {
    get: vi.fn(async (key: string) => mockKvsStore.get(key)),
    set: vi.fn(async (key: string, val: unknown) => {
      mockKvsStore.set(key, val);
    }),
    getSecret: vi.fn(async (key: string) => mockKvsSecrets.get(key)),
    setSecret: vi.fn(async (key: string, val: string) => {
      mockKvsSecrets.set(key, val);
    }),
  },
}));

vi.mock("@forge/teamwork-graph", () => {
  const graphClient = {
    setObjects: vi.fn(async () => ({ success: true, results: { accepted: [], rejected: [] } })),
    setRelationships: vi.fn(async () => ({ success: true, results: {} })),
  };
  return {
    default: graphClient,
    graph: graphClient,
    teamworkgraph: graphClient,
  };
});

vi.mock("@forge/resolver", () => ({
  default: class MockResolver {
    private defs = new Map<string, (req: unknown) => unknown>();
    define(key: string, fn: (req: unknown) => unknown) {
      this.defs.set(key, fn);
      return this;
    }
    getDefinitions() {
      return async (req: {
        call?: { functionKey?: string; payload?: unknown };
        context?: unknown;
      }) => {
        const key = req?.call?.functionKey || "";
        const handler = this.defs.get(key);
        if (!handler) throw new Error(`Unknown resolver function: ${key}`);
        return handler({ payload: req?.call?.payload, context: req?.context });
      };
    }
  },
}));

import { validate as validateForgeManifest } from "@forge/manifest";
import { analyzeWorkContext } from "../forge/SecureFlow/src/context-analyzer.js";
import {
  fetchSecureFlowFindings,
  getSecureFlowConfig,
  saveSecureFlowConfig,
} from "../forge/SecureFlow/src/secureflow-client.js";
import {
  fetchUnifiedTeamworkContext,
  pushContextToTeamworkGraph,
  buildEntityAri,
} from "../forge/SecureFlow/src/teamwork-graph.js";
import {
  triageSecurityContext,
  queryTeamworkContext,
  pushTeamworkContext,
  createPanelResolver,
  connectorLifecycle,
  handleMcpRequest,
} from "../forge/SecureFlow/src/index.js";

function makeJsonResponse(status: number, body: unknown, headers: Record<string, string> = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers(headers),
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

describe("Forge SecureFlow Teamwork Graph integration (#2215)", () => {
  beforeEach(() => {
    mockKvsStore.clear();
    mockKvsSecrets.clear();
  });

  it("validates forge/SecureFlow/manifest.yml with Jira, Confluence, Connector, and Teamwork Graph scopes", async () => {
    const manifestPath = path.resolve(process.cwd(), "forge/SecureFlow/manifest.yml");
    const result = await validateForgeManifest(false, manifestPath);
    expect(result.errors).toEqual([]);
    expect(result.success).toBe(true);

    const typed = result.manifestObject?.typedContent as
      | {
          modules?: Record<string, Array<{ key?: string }>>;
          permissions?: { scopes?: string[] };
        }
      | undefined;
    expect(typed?.modules?.["jira:issuePanel"]?.[0]?.key).toBe("secureflow-issue-context-panel");
    expect(typed?.modules?.["confluence:contentBylineItem"]?.[0]?.key).toBe(
      "secureflow-confluence-byline",
    );
    expect(typed?.modules?.["rovo:agent"]?.[0]?.key).toBe("secureflow-security-agent");
    expect(typed?.modules?.["rovo:mcp"]?.[0]?.key).toBe("secureflow-mcp-server");
    expect(typed?.permissions?.scopes).toEqual(
      expect.arrayContaining([
        "read:graph:issue:jira",
        "read:graph:page:confluence",
        "read:graph:goal:atlassian",
        "read:graph:deployment:external",
        "write:object:jira",
      ]),
    );
  });

  it("fetches curated + persisted Teamwork Graph data alongside Jira and Confluence links", async () => {
    const requestTeamworkGraph = vi.fn(async (query: string) => {
      if (query.includes("SecureFlowIssueGraphContext")) {
        return makeJsonResponse(200, {
          data: {
            graphStore: {
              jiraWorkItemGoals: {
                edges: [
                  {
                    node: {
                      id: "goal-1",
                      ari: "ari:cloud:townsquare:cloud-1:goal/1",
                      name: "Zero Critical Production Exposures",
                      state: { label: "At risk" },
                      url: "https://site.atlassian.net/goal/1",
                    },
                  },
                ],
              },
              jiraWorkItemDevelopmentArtifacts: {
                edges: [
                  {
                    node: {
                      __typename: "ExternalDeployment",
                      id: "dep-99",
                      name: "prod-release-v42",
                      state: "failed",
                      environment: "production",
                      url: "https://github.com/org/repo/deployments/99",
                    },
                  },
                ],
              },
            },
          },
        });
      }
      if (query.includes("SecureFlowPersistedContext")) {
        return makeJsonResponse(200, {
          data: {
            graphStore: {
              customQuery: {
                edges: [
                  {
                    node: {
                      columns: [
                        {
                          key: "decisionDoc",
                          value: {
                            id: "page-1",
                            data: {
                              __typename: "ConfluencePage",
                              ari: "ari:cloud:confluence:cloud-1:page/555",
                              title: "ADR-014 Token Signing Hardening",
                              url: "https://site.atlassian.net/wiki/pages/555",
                            },
                          },
                        },
                      ],
                    },
                  },
                ],
              },
            },
          },
        });
      }
      return makeJsonResponse(200, { data: {} });
    });

    const requestJira = vi.fn(async (url: string) => {
      if (url.includes("/remotelink")) {
        return makeJsonResponse(200, []);
      }
      if (url.includes("/properties/secureflow-context")) {
        return makeJsonResponse(404, {});
      }
      return makeJsonResponse(200, {
        id: "10042",
        key: "SEC-42",
        fields: {
          summary: "Upgrade payment webhook verifier",
          status: { name: "In Progress" },
          priority: { name: "Highest" },
          issuetype: { name: "Story" },
          labels: ["security"],
          assignee: { accountId: "acc-1", displayName: "Ada Lovelace" },
          issuelinks: [
            {
              type: { inward: "is blocked by", outward: "blocks" },
              inwardIssue: {
                id: "10010",
                key: "SEC-10",
                fields: { summary: "Rotate webhook secret", status: { name: "Open" } },
              },
            },
          ],
        },
      });
    });

    const mockApi = { asUser: () => ({ requestTeamworkGraph, requestJira }) };
    const kvsMock = {
      get: vi.fn(async () => ({ queryKey: "sec-custom-q" })),
      getSecret: vi.fn(async () => null),
    };

    const result = await fetchUnifiedTeamworkContext(
      { entityRef: "SEC-42", cloudId: "cloud-1" },
      { api: mockApi as never, kvsClient: kvsMock as never, env: {} },
    );

    expect(result.status).toBe("ok");
    expect(result.entityAri).toBe(
      buildEntityAri({ cloudId: "cloud-1", entityType: "jira-issue", entityId: "10042" }),
    );
    expect(result.goals).toHaveLength(1);
    expect(result.deployments).toHaveLength(1);
    expect(result.decisionDocs[0].title).toContain("ADR-014");
    expect(result.relatedIssues[0].key).toBe("SEC-10");
    expect(result.contributors[0].displayName).toBe("Ada Lovelace");
    expect(result.diagnostics.usedPersistedQuery).toBe(true);
  });

  it("handles 429 rate limits with retry and reports rate_limited when exhausted", async () => {
    let calls = 0;
    const sleep = vi.fn(async () => {});
    const requestTeamworkGraph = vi.fn(async () => {
      calls += 1;
      if (calls === 1) {
        return makeJsonResponse(429, {}, { "retry-after": "1" });
      }
      return makeJsonResponse(200, {
        data: {
          graphStore: {
            jiraWorkItemGoals: { edges: [] },
            jiraWorkItemDevelopmentArtifacts: {
              edges: [
                {
                  node: {
                    __typename: "ExternalDeployment",
                    id: "d1",
                    name: "deploy-1",
                    state: "successful",
                  },
                },
              ],
            },
          },
        },
      });
    });

    const mockApi = {
      asUser: () => ({
        requestTeamworkGraph,
        requestJira: vi.fn(async () =>
          makeJsonResponse(200, { id: "10", key: "SEC-1", fields: {} }),
        ),
      }),
    };

    const recovered = await fetchUnifiedTeamworkContext(
      { entityRef: "SEC-1", issueKey: "SEC-1", issueId: "10", cloudId: "c1" },
      { api: mockApi as never, sleep, env: {} },
    );
    expect(recovered.status).toBe("ok");
    expect(sleep).toHaveBeenCalledTimes(1);

    const alwaysLimitedApi = {
      asUser: () => ({
        requestTeamworkGraph: vi.fn(async () => makeJsonResponse(429, {}, { "retry-after": "12" })),
        requestJira: vi.fn(async () => makeJsonResponse(429, {}, { "retry-after": "12" })),
      }),
    };
    const exhausted = await queryTeamworkContext(
      { payload: { entityRef: "SEC-1" }, context: { cloudId: "c1" } },
      { api: alwaysLimitedApi as never, sleep, env: {} },
    );
    expect(exhausted.ok).toBe(false);
    expect(exhausted.status).toBe("rate_limited");
    expect(exhausted.retryAfterSeconds).toBe(12);
  });

  it("handles missing permissions and partial scope degradation gracefully", async () => {
    const noUserApi = {
      asUser: () => {
        throw new Error("No user identity bound for webtrigger invocation");
      },
    };
    const denied = await queryTeamworkContext(
      { payload: { entityRef: "ari:cloud:jira:c1:issue/9" } },
      { api: noUserApi as never, env: {} },
    );
    expect(denied.ok).toBe(false);
    expect(denied.status).toBe("permission_denied");
    expect(denied.missingScopes).toContain("asUser_context");

    const partialApi = {
      asUser: () => ({
        requestJira: vi.fn(async () =>
          makeJsonResponse(200, {
            id: "100",
            key: "SEC-9",
            fields: {
              summary: "Partial context check",
              status: { name: "Open" },
              issuelinks: [
                {
                  type: { inward: "is blocked by" },
                  inwardIssue: { id: "101", key: "SEC-8", fields: { status: { name: "Open" } } },
                },
              ],
            },
          }),
        ),
        requestTeamworkGraph: vi.fn(async () =>
          makeJsonResponse(200, {
            data: null,
            errors: [
              {
                message: "User is not permitted to query goal graph",
                extensions: { classification: "FORBIDDEN", statusCode: 403 },
                path: ["graphStore", "jiraWorkItemGoals"],
              },
            ],
          }),
        ),
      }),
    };

    const partial = await queryTeamworkContext(
      { payload: { entityRef: "SEC-9" }, context: { cloudId: "c1" } },
      { api: partialApi as never, env: {} as NodeJS.ProcessEnv },
    );
    expect(partial.ok).toBe(true);
    expect(partial.status).toBe("partial");
    expect(partial.teamworkGraph?.relatedIssues).toHaveLength(1);
    expect(partial.teamworkGraph?.diagnostics.missingScopes).toContain("read:graph:goal:atlassian");
  });

  it("reports empty graph state cleanly without fabricating mock nodes", async () => {
    const emptyApi = {
      asUser: () => ({
        requestJira: vi.fn(async () =>
          makeJsonResponse(200, { id: "50", key: "SEC-50", fields: { summary: "Clean ticket" } }),
        ),
        requestTeamworkGraph: vi.fn(async () =>
          makeJsonResponse(200, {
            data: {
              graphStore: {
                jiraWorkItemGoals: { edges: [] },
                jiraWorkItemDevelopmentArtifacts: { edges: [] },
              },
            },
          }),
        ),
      }),
    };

    const res = await queryTeamworkContext(
      { payload: { entityRef: "SEC-50" }, context: { cloudId: "c1" } },
      { api: emptyApi as never, env: {} as NodeJS.ProcessEnv },
    );
    expect(res.ok).toBe(true);
    expect(res.status).toBe("empty");
    expect(res.teamworkGraph?.goals).toEqual([]);
    expect(res.teamworkGraph?.deployments).toEqual([]);
  });

  it("visibly changes triage recommendations based on fetched Teamwork Graph data and findings", async () => {
    const mockFetch = vi.fn(async () =>
      makeJsonResponse(200, {
        total: 1,
        findings: [
          {
            id: "f-high-1",
            type: "SECRET",
            severity: "HIGH",
            fileLocation: "src/auth.ts",
            repositoryFullName: "org/app",
          },
        ],
      }),
    );

    await saveSecureFlowConfig({
      baseUrl: "https://secure-flow-six.vercel.app",
      apiToken: "sft_test",
    });

    const riskyApi = {
      asUser: () => ({
        requestJira: vi.fn(async () =>
          makeJsonResponse(200, {
            id: "77",
            key: "SEC-77",
            fields: {
              summary: "Auth release",
              priority: { name: "High" },
              issuelinks: [
                {
                  type: { inward: "is blocked by" },
                  inwardIssue: {
                    id: "78",
                    key: "SEC-78",
                    fields: { status: { name: "In Progress" } },
                  },
                },
              ],
            },
          }),
        ),
        requestTeamworkGraph: vi.fn(async () =>
          makeJsonResponse(200, {
            data: {
              graphStore: {
                jiraWorkItemGoals: { edges: [] },
                jiraWorkItemDevelopmentArtifacts: {
                  edges: [
                    {
                      node: {
                        __typename: "ExternalDeployment",
                        id: "dep-fail",
                        name: "auth-prod-deploy",
                        state: "failed",
                        environment: "production",
                      },
                    },
                  ],
                },
              },
            },
          }),
        ),
      }),
    };

    const triage = await triageSecurityContext(
      { payload: { target: "SEC-77" }, context: { cloudId: "c1" } },
      { api: riskyApi as never, fetchFn: mockFetch as never, env: {} },
    );

    expect(triage.ok).toBe(true);
    expect(triage.triageGuidance?.recommendedGate).toBe("BLOCK_AND_REMEDIATE");
    expect(triage.triageGuidance?.riskScore).toBeGreaterThanOrEqual(60);
    expect(triage.triageGuidance?.reasons.join(" ")).toContain("auth-prod-deploy");
    expect(triage.triageGuidance?.reasons.join(" ")).toContain("SEC-78");

    const cleanVerdict = analyzeWorkContext({
      target: "SEC-79",
      graphContext: {
        status: "empty",
        goals: [],
        relatedIssues: [],
        decisionDocs: [],
        deployments: [],
        contributors: [],
      },
      findingsResult: { status: "empty", findings: [] },
    });
    expect(cleanVerdict.recommendedGate).toBe("CLEAR_TO_PROCEED");
    expect(cleanVerdict.riskScore).toBe(0);
  });

  it("pushes structured context to Teamwork Graph connector + Jira/Confluence and exposes panel/MCP actions", async () => {
    const lifecycleRes = await connectorLifecycle({
      connectionId: "conn-1234",
      eventType: "CONNECTED",
    });
    expect(lifecycleRes.connected).toBe(true);

    const cfg = await getSecureFlowConfig({ env: {} });
    expect(cfg.connectionId).toBe("conn-1234");

    const setObjects = vi.fn(async () => ({
      success: true,
      results: { accepted: [{ entityId: { id: "secureflow-finding-f1" } }], rejected: [] },
    }));

    const jiraPushApi = {
      asUser: () => ({
        requestJira: vi.fn(async () =>
          makeJsonResponse(200, { id: "88", key: "SEC-88", fields: {} }),
        ),
        requestConfluence: vi.fn(async () => makeJsonResponse(200, { id: "991", title: "ADR" })),
        requestTeamworkGraph: vi.fn(async () =>
          makeJsonResponse(200, { data: { graphStore: {} } }),
        ),
      }),
    };

    const pushRes = await pushTeamworkContext(
      { payload: { entityRef: "SEC-88", summary: "Risk attached" }, context: { cloudId: "c1" } },
      {
        api: jiraPushApi as never,
        graphClient: { setObjects } as never,
        fetchFn: vi.fn(async () => makeJsonResponse(404, {})) as never,
        env: {},
      },
    );

    expect(pushRes.ok).toBe(true);
    expect(pushRes.pushedTargets).toEqual(
      expect.arrayContaining([
        "teamwork_graph_connector",
        "jira_issue_property",
        "jira_remote_link",
      ]),
    );
    expect(setObjects).toHaveBeenCalledTimes(1);

    const resolver = createPanelResolver({ api: jiraPushApi as never });
    const confRes = (await resolver({
      call: { functionKey: "getConfluenceContext" },
      context: { cloudId: "c1", extension: { content: { id: "991" }, space: { id: "55" } } },
    })) as { teamworkGraph: { decisionDocs: unknown[] } };
    expect(confRes.teamworkGraph.decisionDocs.length).toBeGreaterThanOrEqual(1);

    const rejectInvalidUrl = await resolver({
      call: { functionKey: "saveConfig", payload: { baseUrl: "http://insecure.local" } },
      context: { cloudId: "c1" } as never,
    });
    expect(rejectInvalidUrl).toEqual({
      ok: false,
      error: "SecureFlow API URL must use HTTPS (e.g. https://secure-flow-six.vercel.app).",
    });

    const mcpList = await handleMcpRequest({
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    const mcpParsed = JSON.parse(mcpList.body);
    expect(mcpParsed.result.tools.map((t: { name: string }) => t.name)).toContain(
      "push-teamwork-context",
    );

    // Ensure fetchSecureFlowFindings returns explicit unconfigured state when no baseUrl exists
    mockKvsStore.clear();
    const unconf = await fetchSecureFlowFindings({ target: "repo" }, { env: {} });
    expect(unconf.status).toBe("unconfigured");
    expect(unconf.findings).toEqual([]);
  });

  it("handles pushContextToTeamworkGraph rate limits and rejected items", async () => {
    const graphClient = {
      setObjects: vi.fn(async () => ({
        success: true,
        results: {
          rejected: [{ key: { entityId: { id: "1" } }, errors: [{ message: "Bad schema" }] }],
        },
      })),
    };
    await saveSecureFlowConfig({
      baseUrl: "https://secure-flow-six.vercel.app",
      connectionId: "c-1",
    });
    const res = await pushContextToTeamworkGraph(
      { entityRef: "SEC-5", issueKey: "SEC-5", findings: [] },
      {
        api: {
          asUser: () => ({
            requestJira: vi.fn(async () => makeJsonResponse(429, {}, { "retry-after": "9" })),
          }),
        } as never,
        graphClient: graphClient as never,
        sleep: async () => {},
        env: {},
      },
    );
    expect(res.rateLimited).toBe(true);
    expect(res.retryAfterSeconds).toBe(9);
    expect(res.rejectedObjects).toHaveLength(1);
  });
});
