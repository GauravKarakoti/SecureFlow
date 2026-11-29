import { describe, it, expect, vi } from "vitest";
import {
  resolveTeamworkGraphConfig,
  parseRetryAfter,
  fetchTeamworkGraphContext,
  evaluateTeamworkGraphRisk,
  buildTeamworkGraphSyncPayload,
  pushTeamworkGraphContext,
} from "./teamwork-graph";

function jsonResp(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

describe("Teamwork Graph integration library (#2215)", () => {
  it("resolves config cleanly from OAuth or Basic credentials and marks missing credentials unconfigured", () => {
    expect(resolveTeamworkGraphConfig({}).configured).toBe(false);

    const oauthCfg = resolveTeamworkGraphConfig({
      ATLASSIAN_SITE_URL: "acme.atlassian.net/",
      ATLASSIAN_OAUTH_ACCESS_TOKEN: "oauth-tok",
      ATLASSIAN_TWG_QUERY_KEY: "qk-1",
    });
    expect(oauthCfg.configured).toBe(true);
    expect(oauthCfg.graphqlUrl).toBe("https://acme.atlassian.net/gateway/api/graphql/twg");
    expect(oauthCfg.authHeader).toBe("Bearer oauth-tok");
    expect(oauthCfg.queryKey).toBe("qk-1");

    const basicCfg = resolveTeamworkGraphConfig({
      ATLASSIAN_TWG_GRAPHQL_URL: "https://custom.atlassian.net/gateway/api/graphql/twg",
      ATLASSIAN_API_EMAIL: "sec@acme.com",
      ATLASSIAN_API_TOKEN: "tok-123",
    });
    expect(basicCfg.configured).toBe(true);
    expect(basicCfg.authHeader?.startsWith("Basic ")).toBe(true);
  });

  it("parses Retry-After numeric seconds and HTTP date headers", () => {
    expect(parseRetryAfter("7")).toBe(7);
    expect(parseRetryAfter(null)).toBeNull();
    const futureDate = new Date(Date.now() + 5000).toUTCString();
    expect(parseRetryAfter(futureDate)).toBeGreaterThanOrEqual(4);
  });

  it("fetches curated GraphStore + persisted customQuery + Jira links and handles empty graphs", async () => {
    const unconf = await fetchTeamworkGraphContext({ issueKey: "SEC-1" }, { env: {} });
    expect(unconf.status).toBe("unconfigured");

    const ssrf = await fetchTeamworkGraphContext(
      { issueKey: "SEC-1" },
      {
        env: {
          ATLASSIAN_TWG_GRAPHQL_URL: "https://127.0.0.1/graphql",
          ATLASSIAN_OAUTH_ACCESS_TOKEN: "tok",
        },
        resolveDns: false,
      },
    );
    expect(ssrf.status).toBe("error");

    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.includes("/rest/api/3/issue/")) {
        return jsonResp(200, {
          id: "4201",
          fields: {
            assignee: { accountId: "acc-9", displayName: "Grace Hopper" },
            issuelinks: [
              {
                type: { inward: "is blocked by", outward: "blocks" },
                inwardIssue: {
                  id: "4200",
                  key: "SEC-100",
                  fields: { summary: "Patch TLS cert", status: { name: "In Progress" } },
                },
              },
            ],
          },
        });
      }
      const parsed = JSON.parse(String(init?.body || "{}"));
      if (String(parsed.query).includes("SecureFlowServerIssueContext")) {
        return jsonResp(200, {
          data: {
            graphStore: {
              jiraWorkItemGoals: {
                edges: [
                  {
                    node: {
                      id: "g1",
                      ari: "ari:cloud:townsquare:c1:goal/g1",
                      name: "SOC2 Continuous Compliance",
                      state: { label: "On track" },
                    },
                  },
                ],
              },
              jiraWorkItemDevelopmentArtifacts: {
                edges: [
                  {
                    node: {
                      __typename: "ExternalDeployment",
                      id: "dep-1",
                      name: "billing-prod",
                      state: "failed",
                      environment: "production",
                    },
                  },
                ],
              },
            },
          },
        });
      }
      return jsonResp(200, {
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
                          id: "doc-1",
                          data: {
                            __typename: "ConfluencePage",
                            ari: "ari:cloud:confluence:c1:page/88",
                            title: "Payment Threat Model",
                            url: "https://acme.atlassian.net/wiki/pages/88",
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
    });

    const ctx = await fetchTeamworkGraphContext(
      { issueKey: "SEC-200" },
      {
        fetchFn: fetchMock as unknown as typeof fetch,
        resolveDns: false,
        env: {
          ATLASSIAN_SITE_URL: "https://acme.atlassian.net",
          ATLASSIAN_CLOUD_ID: "c1",
          ATLASSIAN_TWG_QUERY_KEY: "custom-k",
          ATLASSIAN_OAUTH_ACCESS_TOKEN: "tok",
        },
      },
    );

    expect(ctx.status).toBe("ok");
    expect(ctx.entityAri).toBe("ari:cloud:jira:c1:issue/4201");
    expect(ctx.goals).toHaveLength(1);
    expect(ctx.deployments).toHaveLength(1);
    expect(ctx.decisionDocs).toHaveLength(1);
    expect(ctx.relatedIssues[0].key).toBe("SEC-100");
    expect(ctx.contributors[0].displayName).toBe("Grace Hopper");
  });

  it("handles 429 backoff retries, permission errors, and empty graphs", async () => {
    const sleep = vi.fn(async () => {});
    const limitedFetch = vi.fn(async () => jsonResp(429, {}, { "retry-after": "3" }));
    const limited = await fetchTeamworkGraphContext(
      { entityAri: "ari:cloud:jira:c1:issue/1" },
      {
        fetchFn: limitedFetch as unknown as typeof fetch,
        sleep,
        maxRetries: 1,
        resolveDns: false,
        env: {
          ATLASSIAN_TWG_GRAPHQL_URL: "https://acme.atlassian.net/gateway/api/graphql/twg",
          ATLASSIAN_OAUTH_ACCESS_TOKEN: "tok",
        },
      },
    );
    expect(limited.status).toBe("rate_limited");
    expect(limited.diagnostics.retryAfterSeconds).toBe(3);
    expect(sleep).toHaveBeenCalledTimes(1);

    const forbiddenFetch = vi.fn(async () =>
      jsonResp(200, {
        errors: [
          {
            message: "Missing deployment permission",
            extensions: { classification: "FORBIDDEN", statusCode: 403 },
            path: ["graphStore", "jiraWorkItemDevelopmentArtifacts"],
          },
        ],
      }),
    );
    const permDenied = await fetchTeamworkGraphContext(
      { entityAri: "ari:cloud:jira:c1:issue/2" },
      {
        fetchFn: forbiddenFetch as unknown as typeof fetch,
        resolveDns: false,
        env: {
          ATLASSIAN_TWG_GRAPHQL_URL: "https://acme.atlassian.net/gateway/api/graphql/twg",
          ATLASSIAN_OAUTH_ACCESS_TOKEN: "tok",
        },
      },
    );
    expect(permDenied.status).toBe("permission_denied");
    expect(permDenied.diagnostics.missingScopes).toContain("read:graph:deployment:external");

    const emptyFetch = vi.fn(async () =>
      jsonResp(200, {
        data: {
          graphStore: {
            jiraWorkItemGoals: { edges: [] },
            jiraWorkItemDevelopmentArtifacts: { edges: [] },
          },
        },
      }),
    );
    const empty = await fetchTeamworkGraphContext(
      { entityAri: "ari:cloud:jira:c1:issue/3" },
      {
        fetchFn: emptyFetch as unknown as typeof fetch,
        resolveDns: false,
        env: {
          ATLASSIAN_TWG_GRAPHQL_URL: "https://acme.atlassian.net/gateway/api/graphql/twg",
          ATLASSIAN_OAUTH_ACCESS_TOKEN: "tok",
        },
      },
    );
    expect(empty.status).toBe("empty");
  });

  it("evaluates risk and builds/pushes secret-scrubbed Teamwork Graph nodes and relationships", async () => {
    const graphContext = {
      status: "ok" as const,
      entityRef: "org/repo",
      entityAri: "ari:cloud:jira:c1:issue/5",
      goals: [],
      relatedIssues: [
        {
          id: "SEC-5",
          key: "SEC-5",
          summary: "Block release",
          status: "Open",
          relationship: "is blocked by",
          source: "jira_rest",
        },
      ],
      decisionDocs: [],
      deployments: [
        {
          id: "d1",
          name: "api-prod",
          state: "failed",
          environment: "production",
          source: "teamwork_graph",
        },
      ],
      contributors: [{ id: "u1", displayName: "Linus", role: "Assignee", source: "jira_rest" }],
      diagnostics: {
        sourcesQueried: ["teamwork_graph_curated"],
        partialFailures: [],
        missingScopes: [],
        retryAfterSeconds: null,
        rateLimited: false,
        usedPersistedQuery: false,
      },
    };

    const findings = [
      {
        id: "f1",
        type: "SECRET",
        severity: "CRITICAL",
        fileLocation: "src/config.ts",
        explanation: "Leaked key postgres://admin:SuperSecretPass99@db.example.com/app",
      },
    ];

    const evaluation = evaluateTeamworkGraphRisk({
      target: "org/repo",
      graphContext,
      findings,
    });
    expect(evaluation.effectiveGate).toBe("BLOCK");
    expect(evaluation.activeBlockers).toHaveLength(1);
    expect(evaluation.failedDeployments).toHaveLength(1);
    expect(evaluation.reasons.join(" ")).toContain("SEC-5");

    const payload = buildTeamworkGraphSyncPayload({
      entityRef: "org/repo",
      issueKey: "SEC-5",
      findings,
      evaluation,
    });
    expect(payload.objects).toHaveLength(1);
    expect(payload.objects[0].description).not.toContain("SuperSecretPass99");
    expect(payload.relationships[0].type).toBe("FINDING_IMPACTS_WORK_ITEM");

    const unconfPush = await pushTeamworkGraphContext(payload, { env: {} });
    expect(unconfPush.status).toBe("unconfigured");

    const pushOk = await pushTeamworkGraphContext(payload, {
      fetchFn: vi.fn(async () => jsonResp(200, { rejected: [] })) as unknown as typeof fetch,
      resolveDns: false,
      env: {
        SECUREFLOW_FORGE_INGEST_URL: "https://forge.example.com/ingest",
        SECUREFLOW_FORGE_INGEST_TOKEN: "hmac-secret",
      },
    });
    expect(pushOk.ok).toBe(true);
    expect(pushOk.status).toBe("pushed");
    expect(pushOk.pushedCount).toBe(1);

    const push403 = await pushTeamworkGraphContext(payload, {
      fetchFn: vi.fn(async () => jsonResp(403, {})) as unknown as typeof fetch,
      resolveDns: false,
      env: { SECUREFLOW_FORGE_INGEST_URL: "https://forge.example.com/ingest" },
    });
    expect(push403.status).toBe("permission_denied");
  });
});
