import fs from "node:fs";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { validate as validateForgeManifest } from "@forge/manifest";
import {
  PermissionDeniedError,
  RateLimitError,
  assertAtlassianResponse,
  checkJiraPermissions,
  fetchConfiguredSecureFlowFindings,
  fetchCurrentJiraUser,
  fetchJiraIssue,
  queryTeamworkGraphRelations,
  searchConfluencePages,
  searchJiraIssuesByTarget,
} from "../forge/SecureFlow/src/atlassian-client.js";
import { analyzeWorkContext } from "../forge/SecureFlow/src/context-analyzer.js";
import { createPanelResolver, handleMcpRequest } from "../forge/SecureFlow/src/index.js";
import {
  correlateConfluenceDecisions,
  evaluateReleaseReadiness,
  postRemediationChecklist,
  assignSecurityFollowup,
  pushTeamworkContext,
  queryTeamworkContext,
  triageSecurityContext,
} from "../forge/SecureFlow/src/rovo-actions.js";
import {
  fetchSecureFlowFindings,
  getSecureFlowConfig,
  parseRetryAfterSeconds,
  saveSecureFlowConfig,
  validateSecureFlowBaseUrl,
} from "../forge/SecureFlow/src/secureflow-client.js";
import {
  buildTeamworkGraphFindingObjects,
  executeTeamworkGraphQuery,
  fetchUnifiedTeamworkContext,
  normalizePersistedQueryData,
  pushContextToTeamworkGraph,
} from "../forge/SecureFlow/src/teamwork-graph.js";
import {
  VALID_ENVIRONMENTS,
  VALID_PRIORITIES,
  VALID_SEVERITIES,
  ValidationError,
  escapeQueryLiteral,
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
  trimTrailingSlashes,
} from "../forge/SecureFlow/src/validation.js";

function makeResponse({
  ok,
  status = 200,
  statusText = "",
  headers = {},
  body,
  jsonError,
}: {
  ok?: boolean;
  status?: number;
  statusText?: string;
  headers?: Record<string, string>;
  body?: unknown;
  jsonError?: Error;
}) {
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
    json: async () => {
      if (jsonError) {
        throw jsonError;
      }
      return body;
    },
    text: async () => (typeof body === "string" ? body : JSON.stringify(body ?? {})),
  };
}

function toRouteUrl(routeVal: unknown): string {
  if (typeof routeVal === "string") return routeVal;
  if (routeVal && typeof routeVal === "object" && "value" in routeVal) {
    return String((routeVal as { value: unknown }).value);
  }
  return String(routeVal ?? "");
}

describe("Forge resilience, validation, and Rovo skill workflows (#2459)", () => {
  describe("validation.js input checks and edge cases", () => {
    it("extracts payloads safely from wrapped events, plain objects, and invalid values", () => {
      expect(extractPayload({ payload: { target: "SEC-1" } })).toEqual({ target: "SEC-1" });
      expect(extractPayload({ target: "SEC-2" })).toEqual({ target: "SEC-2" });
      expect(extractPayload(null)).toEqual({});
      expect(extractPayload(["bad"])).toEqual({});
      expect(trimTrailingSlashes("https://example.test///")).toBe("https://example.test");
      expect(trimTrailingSlashes(123 as never)).toBe("");
    });

    it("rejects missing, non-string, blank, and oversized required strings", () => {
      expect(() => normalizeRequiredString(undefined, "target")).toThrow(ValidationError);
      expect(() => normalizeRequiredString(42, "target")).toThrow("must be a string");
      expect(() => normalizeRequiredString("   ", "target")).toThrow("non-empty string");
      expect(() => normalizeRequiredString("x".repeat(11), "target", 10)).toThrow(
        "exceeds maximum length",
      );
      expect(normalizeRequiredString("  SEC-9 ", "target")).toBe("SEC-9");

      expect(normalizeOptionalString("", "note")).toBeUndefined();
      expect(normalizeOptionalString("   ", "note")).toBeUndefined();
      expect(() => normalizeOptionalString(99, "note")).toThrow(ValidationError);
      expect(() => normalizeOptionalString("abcdef", "note", 3)).toThrow(ValidationError);
    });

    it("strictly validates booleans, integers, severities, Jira keys, spaces, priorities, labels, accounts, and environments", () => {
      expect(normalizeOptionalBoolean(undefined, "dryRun", false)).toBe(false);
      expect(normalizeOptionalBoolean(" TRUE ", "dryRun", false)).toBe(true);
      expect(normalizeOptionalBoolean("false", "dryRun", true)).toBe(false);
      expect(() => normalizeOptionalBoolean("yes", "dryRun", false)).toThrow(ValidationError);
      expect(() => normalizeOptionalBoolean(1, "dryRun", false)).toThrow(ValidationError);

      expect(
        normalizeOptionalInteger(undefined, "limit", { min: 1, max: 10, defaultValue: 5 }),
      ).toBe(5);
      expect(normalizeOptionalInteger("7", "limit", { min: 1, max: 10, defaultValue: 5 })).toBe(7);
      expect(() =>
        normalizeOptionalInteger(0, "limit", { min: 1, max: 10, defaultValue: 5 }),
      ).toThrow(ValidationError);
      expect(() =>
        normalizeOptionalInteger(1.5, "limit", { min: 1, max: 10, defaultValue: 5 }),
      ).toThrow(ValidationError);

      expect(normalizeSeverity("high")).toBe("HIGH");
      expect(normalizeSeverity(undefined, "severity", "MEDIUM")).toBe("MEDIUM");
      expect(() => normalizeSeverity("SEVERE")).toThrow(ValidationError);

      expect(normalizeJiraKey("sec-42")).toBe("SEC-42");
      expect(isJiraIssueKey("app_1-9")).toBe(true);
      expect(isJiraIssueKey("bad-key-1")).toBe(false);
      expect(() => normalizeJiraKey("123-45")).toThrow(ValidationError);

      expect(normalizeSpaceKey("SEC_1")).toBe("SEC_1");
      expect(() => normalizeSpaceKey("bad space")).toThrow(ValidationError);

      expect(normalizePriority("high")).toBe("High");
      expect(() => normalizePriority("Urgent")).toThrow(ValidationError);

      expect(normalizeLabel("sec:critical-1")).toBe("sec:critical-1");
      expect(() => normalizeLabel("bad label with spaces")).toThrow(ValidationError);

      expect(normalizeAssigneeAccountId("SELF")).toBe("self");
      expect(normalizeAssigneeAccountId("5b10ac8d82e05b22cc7d4ef5")).toBe(
        "5b10ac8d82e05b22cc7d4ef5",
      );
      expect(() => normalizeAssigneeAccountId("a")).toThrow(ValidationError);

      expect(normalizeEnvironment(undefined)).toBe("production");
      expect(normalizeEnvironment("Staging")).toBe("staging");
      expect(() => normalizeEnvironment("qa")).toThrow(ValidationError);
    });

    it("parses and bounds checklist items and escapes query literals safely", () => {
      const items = parseChecklistItems("- [ ] First step\n* [x] Second step; Third step");
      expect(items).toEqual(["First step", "Second step", "Third step"]);
      expect(() => parseChecklistItems("- [ ]   ; * [x]   ")).toThrow(ValidationError);

      const many = Array.from({ length: 30 }, (_, idx) => `Step ${idx + 1}`).join("\n");
      expect(parseChecklistItems(many)).toHaveLength(25);

      expect(escapeQueryLiteral('repo\\"test\nline2')).toBe('repo\\\\\\"test line2');
    });
  });

  describe("atlassian-client.js malformed and error response handling", () => {
    it("translates empty responses, 401/403, 429 HTTP-date retry headers, and non-ok statuses", async () => {
      await expect(assertAtlassianResponse(null, "testing empty")).rejects.toMatchObject({
        code: "EMPTY_RESPONSE",
        status: 502,
      });

      await expect(
        assertAtlassianResponse(makeResponse({ status: 401 }), "testing auth"),
      ).rejects.toBeInstanceOf(PermissionDeniedError);

      const futureDate = new Date(Date.now() + 12_000).toUTCString();
      await expect(
        assertAtlassianResponse(
          makeResponse({ status: 429, headers: { "retry-after": futureDate } }),
          "testing date retry",
        ),
      ).rejects.toBeInstanceOf(RateLimitError);

      await expect(
        assertAtlassianResponse(
          makeResponse({ status: 503, statusText: "Service Unavailable", body: "Upstream busy" }),
          "testing 503",
        ),
      ).rejects.toMatchObject({
        code: "UPSTREAM_HTTP_ERROR",
        status: 503,
      });
    });

    it("handles malformed JSON and partial/null array elements cleanly", async () => {
      const malformedJiraApi = {
        asUser: () => ({
          requestJira: vi.fn(async (routeVal: unknown) => {
            const url = toRouteUrl(routeVal);
            if (url.startsWith("/rest/api/3/mypermissions")) {
              return makeResponse({ status: 200, jsonError: new SyntaxError("Unexpected <") });
            }
            if (url.startsWith("/rest/api/3/issue/")) {
              return makeResponse({ status: 200, body: ["not", "an", "issue"] });
            }
            if (url.startsWith("/rest/api/3/search/jql")) {
              return makeResponse({ status: 404, body: {} });
            }
            if (url.startsWith("/rest/api/3/search?")) {
              return makeResponse({
                status: 200,
                body: { issues: [null, { id: "1", key: "SEC-1", fields: { summary: "Valid" } }] },
              });
            }
            if (url === "/rest/api/3/myself") {
              return makeResponse({ status: 200, body: { displayName: "No ID" } });
            }
            return makeResponse({ status: 404, body: {} });
          }),
          requestConfluence: vi.fn(async () =>
            makeResponse({
              status: 200,
              body: { results: [null, { id: "9", title: "ADR-9", _links: { webui: "/p/9" } }] },
            }),
          ),
          requestTeamworkGraph: vi.fn(async () =>
            makeResponse({ status: 200, jsonError: new SyntaxError("Bad JSON") }),
          ),
        }),
      };

      const perms = await checkJiraPermissions({
        issueKey: "SEC-1",
        permissions: ["BROWSE_PROJECTS"],
        forgeApi: malformedJiraApi as never,
      });
      expect(perms.assumedFromMock).toBe(true);
      expect(perms.allowed).toBe(false);

      expect(await fetchJiraIssue("SEC-1", { forgeApi: malformedJiraApi as never })).toBeNull();

      const searched = await searchJiraIssuesByTarget("auth", {
        forgeApi: malformedJiraApi as never,
      });
      expect(searched).toHaveLength(1);
      expect(searched[0].key).toBe("SEC-1");

      await expect(
        fetchCurrentJiraUser({ forgeApi: malformedJiraApi as never }),
      ).rejects.toMatchObject({
        code: "MISSING_ACCOUNT_ID",
      });

      const pages = await searchConfluencePages("auth", { forgeApi: malformedJiraApi as never });
      expect(pages).toHaveLength(1);
      expect(pages[0].title).toBe("ADR-9");

      const twg = await queryTeamworkGraphRelations("SEC-1", {
        forgeApi: malformedJiraApi as never,
      });
      expect(twg.available).toBe(false);
      expect(twg.note).toContain("malformed");
    });

    it("surfaces status codes and malformed payloads in fetchConfiguredSecureFlowFindings", async () => {
      const rateLimited = await fetchConfiguredSecureFlowFindings("SEC-1", {
        env: { SECUREFLOW_API_URL: "https://secureflow.example.test" } as never,
        fetchFn: vi.fn(async () =>
          makeResponse({ status: 429, headers: { "retry-after": "14" } }),
        ) as never,
      });
      expect(rateLimited.status).toBe("rate_limited");
      expect(rateLimited.retryAfterSeconds).toBe(14);

      const denied = await fetchConfiguredSecureFlowFindings("SEC-1", {
        env: { SECUREFLOW_API_URL: "https://secureflow.example.test" } as never,
        fetchFn: vi.fn(async () => makeResponse({ status: 403 })) as never,
      });
      expect(denied.status).toBe("permission_denied");

      const malformed = await fetchConfiguredSecureFlowFindings("SEC-1", {
        env: { SECUREFLOW_API_URL: "https://secureflow.example.test" } as never,
        fetchFn: vi.fn(async () =>
          makeResponse({ status: 200, body: { unexpected: true } }),
        ) as never,
      });
      expect(malformed.status).toBe("error");
      expect(malformed.note).toContain("malformed JSON or missing findings array");
    });
  });

  describe("secureflow-client.js malformed payloads and config validation", () => {
    it("parses Retry-After whitespace, numeric, and HTTP-date values accurately", () => {
      expect(parseRetryAfterSeconds("   ")).toBeNull();
      expect(parseRetryAfterSeconds("7.2")).toBe(8);
      const future = new Date(Date.now() + 9_000).toUTCString();
      const parsed = parseRetryAfterSeconds(future);
      expect(parsed).not.toBeNull();
      expect(parsed!).toBeGreaterThanOrEqual(1);
    });

    it("rejects invalid/insecure URLs and handles KVS write failures cleanly", async () => {
      expect(validateSecureFlowBaseUrl("https://")).toMatchObject({ ok: false });
      expect(validateSecureFlowBaseUrl("http://insecure.example.com")).toMatchObject({ ok: false });
      expect(validateSecureFlowBaseUrl("http://localhost:9002")).toMatchObject({ ok: true });

      const emptyHttps = await saveSecureFlowConfig({ baseUrl: "https://" });
      expect(emptyHttps.ok).toBe(false);

      const brokenKvs = {
        get: vi.fn(async () => ({})),
        set: vi.fn(async () => {
          throw new Error("KVS quota exceeded");
        }),
        setSecret: vi.fn(),
      };
      const kvsErr = await saveSecureFlowConfig(
        { baseUrl: "https://secureflow.example.test" },
        { kvsClient: brokenKvs as never },
      );
      expect(kvsErr.ok).toBe(false);
      expect(kvsErr.error).toContain("KVS quota exceeded");

      const safeCfg = await getSecureFlowConfig({
        kvsClient: null as never,
        env: null as never,
      });
      expect(safeCfg.configured).toBe(false);
    });

    it("distinguishes malformed HTTP 200 payloads from genuine empty finding lists", async () => {
      const env = {
        SECUREFLOW_API_URL: "https://secureflow.example.test",
        SECUREFLOW_API_TOKEN: "tok",
      };

      const nullRes = await fetchSecureFlowFindings(
        { target: "SEC-1" },
        { env, kvsClient: null as never, fetchFn: vi.fn(async () => null) as never },
      );
      expect(nullRes.status).toBe("error");
      expect(nullRes.message).toContain("Empty");

      const badJson = await fetchSecureFlowFindings(
        { target: "SEC-1" },
        {
          env,
          kvsClient: null as never,
          fetchFn: vi.fn(async () =>
            makeResponse({ status: 200, jsonError: new SyntaxError("Unexpected HTML") }),
          ) as never,
        },
      );
      expect(badJson.status).toBe("error");
      expect(badJson.message).toContain("malformed JSON");

      const missingArray = await fetchSecureFlowFindings(
        { target: "SEC-1" },
        {
          env,
          kvsClient: null as never,
          fetchFn: vi.fn(async () =>
            makeResponse({ status: 200, body: { error: "partial proxy response" } }),
          ) as never,
        },
      );
      expect(missingArray.status).toBe("error");
      expect(missingArray.message).toContain("without a findings array");

      const withNullEntries = await fetchSecureFlowFindings(
        { target: "SEC-1" },
        {
          env,
          kvsClient: null as never,
          fetchFn: vi.fn(async () =>
            makeResponse({
              status: 200,
              body: {
                findings: [null, "bad", { id: "f1", severity: "HIGH", fileLocation: "a.ts" }],
              },
            }),
          ) as never,
        },
      );
      expect(withNullEntries.status).toBe("ok");
      expect(withNullEntries.findings).toHaveLength(1);
    });
  });

  describe("teamwork-graph.js and context-analyzer.js partial payload resilience", () => {
    it("retains surviving edges and surfaces missingScopes on partial GraphQL responses", async () => {
      const partialGraphApi = {
        asUser: () => ({
          requestJira: vi.fn(async (routeVal: unknown) => {
            const url = toRouteUrl(routeVal);
            if (url.includes("/remotelink") || url.includes("/properties/")) {
              return makeResponse({ status: 404, body: {} });
            }
            return makeResponse({ status: 200, body: { id: "101", key: "SEC-101", fields: {} } });
          }),
          requestTeamworkGraph: vi.fn(async () =>
            makeResponse({
              status: 200,
              body: {
                data: {
                  graphStore: {
                    jiraWorkItemGoals: null,
                    jiraWorkItemDevelopmentArtifacts: {
                      edges: [
                        null,
                        {
                          node: {
                            __typename: "ExternalDeployment",
                            id: "dep-1",
                            name: "staging-deploy",
                            state: "successful",
                            environment: "staging",
                          },
                        },
                      ],
                    },
                  },
                },
                errors: [
                  {
                    message: "Missing permission for jiraWorkItemGoals",
                    extensions: { classification: "FORBIDDEN", statusCode: 403 },
                  },
                ],
              },
            }),
          ),
        }),
      };

      const res = await fetchUnifiedTeamworkContext(
        { entityRef: "SEC-101", cloudId: "cloud-1" },
        { api: partialGraphApi as never, env: {} },
      );

      expect(res.status).toBe("partial");
      expect(res.deployments).toHaveLength(1);
      expect(res.diagnostics.missingScopes).toContain("read:graph:goal:atlassian");
      expect(res.diagnostics.partialFailures[0]).toContain("jiraWorkItemGoals");

      const directMalformed = await executeTeamworkGraphQuery(
        "query Test { id }",
        {},
        {
          api: {
            asUser: () => ({
              requestTeamworkGraph: vi.fn(async () =>
                makeResponse({ status: 200, jsonError: new SyntaxError("Invalid GraphQL JSON") }),
              ),
            }),
          } as never,
        },
      );
      expect(directMalformed.ok).toBe(false);
      expect(directMalformed.kind).toBe("error");
    });

    it("degrades safely when Jira/Confluence REST calls throw or return malformed JSON", async () => {
      const flakyApi = {
        asUser: () => ({
          requestJira: vi.fn(async (routeVal: unknown) => {
            const url = toRouteUrl(routeVal);
            if (url.includes("/remotelink")) {
              throw new Error("Socket hang up");
            }
            if (url.includes("/properties/")) {
              return makeResponse({ status: 200, jsonError: new SyntaxError("Corrupt JSON") });
            }
            return makeResponse({ status: 200, body: { id: "102", key: "SEC-102", fields: {} } });
          }),
          requestTeamworkGraph: vi.fn(async () =>
            makeResponse({ status: 200, jsonError: new SyntaxError("Bad Graph JSON") }),
          ),
        }),
      };

      const res = await fetchUnifiedTeamworkContext(
        { entityRef: "SEC-102", cloudId: "cloud-1" },
        { api: flakyApi as never, env: {} },
      );

      expect(res.status).toBe("error");
      expect(res.diagnostics.partialFailures.length).toBeGreaterThanOrEqual(2);
    });

    it("normalizes partial persisted queries and invalid finding timestamps cleanly", async () => {
      const collections = {
        goals: [] as unknown[],
        relatedIssues: [] as unknown[],
        decisionDocs: [] as unknown[],
        deployments: [] as unknown[],
        contributors: [] as unknown[],
      };
      normalizePersistedQueryData(
        {
          edges: [
            null as never,
            { node: { columns: [null as never, { key: "bad", value: null }] } },
            {
              node: {
                columns: [
                  {
                    key: "reviewer",
                    value: {
                      id: "u-1",
                      data: { __typename: "AtlassianUser", accountId: "acc-9", name: "Pat" },
                    },
                  },
                ],
              },
            },
          ],
        },
        collections,
      );
      expect(collections.contributors).toHaveLength(1);

      const obj = buildTeamworkGraphFindingObjects({
        entityRef: "SEC-9",
        finding: {
          id: "f-bad-date",
          severity: "HIGH",
          type: "XSS",
          fileLocation: "ui.tsx",
          createdAt: "not-a-valid-date",
        },
        analysis: { recommendedGate: "HOLD_FOR_REVIEW", riskScore: 45 },
      });
      expect(obj.id).toBe("secureflow-finding-f-bad-date");
      expect(() => new Date(obj.createdAt).toISOString()).not.toThrow();

      const pushOutcome = await pushContextToTeamworkGraph(
        {
          entityRef: "SEC-9",
          issueKey: "SEC-9",
          findings: null as never,
          analysis: null as never,
        },
        {
          api: {
            asUser: () => ({
              requestJira: vi.fn(async () => {
                throw new Error("Jira timeout");
              }),
            }),
          } as never,
          graphClient: {
            setObjects: vi.fn(async () => {
              throw new Error("Graph SDK failure");
            }),
          } as never,
          kvsClient: {
            get: vi.fn(async () => ({ connectionId: "conn-1" })),
            getSecret: vi.fn(async () => null),
          } as never,
          sleep: async () => {},
          env: {},
        },
      );
      expect(pushOutcome.ok).toBe(false);
      expect(pushOutcome.errors.length).toBeGreaterThanOrEqual(2);
    });

    it("prevents false CLEAR_TO_PROCEED verdicts when upstream telemetry fails or payloads are null", () => {
      const fromNull = analyzeWorkContext(null as never);
      expect(fromNull.recommendedGate).toBe("CLEAR_TO_PROCEED");
      expect(fromNull.metrics.findingsCount).toBe(0);

      const graphErrorVerdict = analyzeWorkContext({
        target: "SEC-200",
        graphContext: {
          status: "error",
          relatedIssues: [null as never],
          deployments: [null as never],
          goals: [null as never],
          diagnostics: { partialFailures: ["Teamwork Graph HTTP 502"] },
        },
        findingsResult: { status: "empty", findings: [null as never] },
      });
      expect(graphErrorVerdict.recommendedGate).toBe("REQUIRE_REVIEW");
      expect(graphErrorVerdict.reasons.join(" ")).toContain("Teamwork Graph HTTP 502");

      const findingsDeniedVerdict = analyzeWorkContext({
        target: "SEC-201",
        graphContext: { status: "empty" },
        findingsResult: {
          status: "permission_denied",
          message: "Token rejected (401)",
          findings: [],
        },
      });
      expect(findingsDeniedVerdict.recommendedGate).toBe("REQUIRE_REVIEW");
      expect(findingsDeniedVerdict.reasons.join(" ")).toContain("Token rejected");
    });
  });

  describe("mcp-server.js and resolver edge cases", () => {
    it("rejects Object.prototype property names and invalid params without invoking handlers", async () => {
      const protoArg = await handleMcpRequest({
        method: "post",
        body: {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "triage-security-context",
            arguments: { target: "SEC-1", toString: "pollute" },
          },
        },
      });
      const protoBody = JSON.parse(protoArg.body);
      expect(protoBody.error.code).toBe(-32602);
      expect(protoBody.error.message).toContain('unknown argument "toString"');

      const badParams = await handleMcpRequest({
        method: "POST",
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: ["invalid"],
        }),
      });
      expect(JSON.parse(badParams.body).error.code).toBe(-32602);
    });

    it("surfaces missingContext and fallback payloads cleanly from createPanelResolver", async () => {
      const resolver = createPanelResolver({
        api: {
          asUser: () => ({
            requestJira: vi.fn(async () => makeResponse({ status: 404 })),
            requestConfluence: vi.fn(async () => makeResponse({ status: 404 })),
          }),
        } as never,
      });

      const emptyCtx = (await resolver({
        call: { functionKey: "getIssueContext" },
        context: {},
      })) as { ok: boolean; missingContext: boolean; teamworkGraph: { status: string } };
      expect(emptyCtx.ok).toBe(true);
      expect(emptyCtx.missingContext).toBe(true);
      expect(emptyCtx.teamworkGraph.status).toBe("empty");
    });
  });

  describe("Skill workflow integration (security-context-triage, remediation-handoff, teamwork-risk-assessment)", () => {
    it("keeps all 3 SKILL.md allowed-tools synchronized with manifest.yml", async () => {
      const forgeDir = path.resolve(process.cwd(), "forge/SecureFlow");
      const result = await validateForgeManifest(false, path.join(forgeDir, "manifest.yml"));
      expect(result.errors).toEqual([]);

      const skills =
        (
          result.manifestObject?.yamlContent as {
            modules?: {
              "rovo:skill"?: Array<{
                key: string;
                source: { dir: string };
                dependencies?: { tools?: string[] };
              }>;
            };
          }
        )?.modules?.["rovo:skill"] ?? [];

      expect(skills.map((s) => s.key)).toEqual([
        "security-context-triage",
        "teamwork-risk-assessment",
        "remediation-handoff",
      ]);

      for (const skill of skills) {
        const md = fs.readFileSync(path.join(forgeDir, skill.source.dir, "SKILL.md"), "utf8");
        const allowedMatch = md.match(/^allowed-tools:\s*(.+)$/m);
        expect(allowedMatch, `${skill.key} SKILL.md must declare allowed-tools`).toBeTruthy();
        const mdTools = allowedMatch![1].trim().split(/\s+/).sort();
        const manifestTools = [...(skill.dependencies?.tools ?? [])].sort();
        expect(mdTools, `${skill.key} allowed-tools vs manifest`).toEqual(manifestTools);
      }
    });

    it("documents every environment, severity and priority that validation.js accepts", async () => {
      const forgeDir = path.resolve(process.cwd(), "forge/SecureFlow");
      const result = await validateForgeManifest(false, path.join(forgeDir, "manifest.yml"));
      const actions =
        (
          result.manifestObject?.yamlContent as {
            modules?: {
              action?: Array<{
                key: string;
                inputs?: Record<string, { description?: string }>;
              }>;
            };
          }
        )?.modules?.action ?? [];
      const inputDescription = (action: string, input: string) =>
        actions.find((a) => a.key === action)?.inputs?.[input]?.description ?? "";
      const skillMd = (skill: string) =>
        fs.readFileSync(path.join(forgeDir, "skills", skill, "SKILL.md"), "utf8");

      const expectAllListed = (text: string, values: readonly string[], where: string) => {
        for (const value of values) {
          // Whole words only, so "Low" cannot be satisfied by "Lowest".
          expect(text, `${where} must list "${value}"`).toMatch(new RegExp(`\\b${value}\\b`));
        }
      };
      const expectAllBackticked = (text: string, values: readonly string[], where: string) => {
        for (const value of values) {
          expect(text, `${where} must list \`${value}\``).toContain(`\`${value}\``);
        }
      };

      expectAllListed(
        inputDescription("evaluate-release-readiness", "environment"),
        VALID_ENVIRONMENTS,
        "evaluate-release-readiness.environment",
      );
      expectAllListed(
        inputDescription("evaluate-release-readiness", "maxAllowedSeverity"),
        VALID_SEVERITIES,
        "evaluate-release-readiness.maxAllowedSeverity",
      );
      expectAllListed(
        inputDescription("assign-security-followup", "priority"),
        VALID_PRIORITIES,
        "assign-security-followup.priority",
      );
      expectAllListed(
        inputDescription("post-remediation-checklist", "severity"),
        VALID_SEVERITIES,
        "post-remediation-checklist.severity",
      );
      expectAllListed(
        inputDescription("triage-security-context", "severityFilter"),
        VALID_SEVERITIES,
        "triage-security-context.severityFilter",
      );

      expectAllBackticked(
        skillMd("teamwork-risk-assessment"),
        [...VALID_ENVIRONMENTS, ...VALID_SEVERITIES],
        "teamwork-risk-assessment/SKILL.md",
      );
      expectAllBackticked(
        skillMd("remediation-handoff"),
        [...VALID_SEVERITIES, ...VALID_PRIORITIES],
        "remediation-handoff/SKILL.md",
      );
      expectAllBackticked(
        skillMd("security-context-triage"),
        VALID_SEVERITIES,
        "security-context-triage/SKILL.md",
      );
    });

    it("executes security-context-triage skill workflow including Confluence fallback", async () => {
      const mockApi = {
        asUser: () => ({
          requestJira: vi.fn(async (routeVal: unknown) => {
            const url = toRouteUrl(routeVal);
            if (url.startsWith("/rest/api/3/mypermissions")) {
              return makeResponse({
                status: 200,
                body: { permissions: { BROWSE_PROJECTS: { havePermission: true } } },
              });
            }
            if (url.includes("/remotelink") || url.includes("/properties/")) {
              return makeResponse({ status: 404 });
            }
            return makeResponse({
              status: 200,
              body: {
                id: "501",
                key: "SEC-501",
                fields: {
                  summary: "JWT signature bypass",
                  status: { name: "Open" },
                  priority: { name: "High" },
                },
              },
            });
          }),
          requestConfluence: vi.fn(async () => makeResponse({ status: 503 })),
          requestTeamworkGraph: vi.fn(async () =>
            makeResponse({ status: 200, body: { data: {} } }),
          ),
        }),
      };

      const triage = await triageSecurityContext(
        { payload: { target: "SEC-501", severityFilter: "HIGH" } },
        { forgeApi: mockApi as never },
      );
      expect(triage.ok).toBe(true);
      expect(triage.jiraKey).toBe("SEC-501");
      expect(triage.highestSeverity).toBe("HIGH");

      const docs = await correlateConfluenceDecisions(
        { payload: { topic: "JWT signature bypass" } },
        { forgeApi: mockApi as never },
      );
      expect(docs.ok).toBe(false);
      expect(docs.errorCode).toBe("UPSTREAM_HTTP_ERROR");
    });

    it("executes teamwork-risk-assessment skill workflow and flags degraded Teamwork Graph 429 instead of false PASS", async () => {
      const degradedApi = {
        asUser: () => ({
          requestJira: vi.fn(async (routeVal: unknown) => {
            const url = toRouteUrl(routeVal);
            if (url.startsWith("/rest/api/3/mypermissions")) {
              return makeResponse({
                status: 200,
                body: { permissions: { BROWSE_PROJECTS: { havePermission: true } } },
              });
            }
            if (url.includes("/remotelink") || url.includes("/properties/")) {
              return makeResponse({ status: 404 });
            }
            return makeResponse({
              status: 200,
              body: {
                id: "502",
                key: "SEC-502",
                fields: {
                  summary: "Minor header tweak",
                  status: { name: "Done" },
                  priority: { name: "Low" },
                },
              },
            });
          }),
          requestConfluence: vi.fn(async () =>
            makeResponse({
              status: 200,
              body: { results: [{ id: "77", title: "Release ADR", _links: { webui: "/p/77" } }] },
            }),
          ),
          requestTeamworkGraph: vi.fn(async () =>
            makeResponse({ status: 429, headers: { "retry-after": "8" } }),
          ),
        }),
      };

      const ctxRes = await queryTeamworkContext(
        {
          payload: { entityRef: "SEC-502", includeGraphRelations: true },
          context: { cloudId: "c1" },
        },
        { forgeApi: degradedApi as never, sleep: async () => {} },
      );
      expect(ctxRes.ok).toBe(false);
      expect(ctxRes.status).toBe("rate_limited");

      const readiness = await evaluateReleaseReadiness(
        { payload: { target: "SEC-502", environment: "production" } },
        { forgeApi: degradedApi as never, sleep: async () => {} },
      );
      expect(readiness.ok).toBe(true);
      expect(readiness.verdict).not.toBe("PASS");

      const invalidPush = await pushTeamworkContext(
        { payload: {} },
        { forgeApi: degradedApi as never },
      );
      expect(invalidPush.ok).toBe(false);
      expect(invalidPush.errorCode).toBe("VALIDATION_ERROR");
    });

    it("executes remediation-handoff skill workflow and fails closed on missing permissions or missing issue", async () => {
      const notFoundApi = {
        asUser: () => ({
          requestJira: vi.fn(async (routeVal: unknown) => {
            const url = toRouteUrl(routeVal);
            if (url.startsWith("/rest/api/3/mypermissions")) {
              return makeResponse({
                status: 200,
                body: {
                  permissions: {
                    BROWSE_PROJECTS: { havePermission: true },
                    ADD_COMMENTS: { havePermission: true },
                    EDIT_ISSUES: { havePermission: true },
                    ASSIGN_ISSUES: { havePermission: true },
                  },
                },
              });
            }
            return makeResponse({ status: 404 });
          }),
        }),
      };

      const missingIssueComment = await postRemediationChecklist(
        {
          payload: {
            issueKey: "SEC-404",
            summaryTitle: "Checklist",
            checklistItems: "Rotate key",
          },
        },
        { forgeApi: notFoundApi as never },
      );
      expect(missingIssueComment.ok).toBe(false);
      expect(missingIssueComment.errorCode).toBe("NOT_FOUND");

      const missingIssueAssign = await assignSecurityFollowup(
        { payload: { issueKey: "SEC-404", addLabel: "sec-triaged" } },
        { forgeApi: notFoundApi as never },
      );
      expect(missingIssueAssign.ok).toBe(false);
      expect(missingIssueAssign.errorCode).toBe("NOT_FOUND");
    });
  });

  describe("Issue #2454 failure, partial, and empty state edge cases", () => {
    it("classifies null-only GraphQL error responses as permission_denied and handles null params cleanly", async () => {
      const nullDataRes = await executeTeamworkGraphQuery(
        "query Test { id }",
        {},
        {
          api: {
            asUser: () => ({
              requestTeamworkGraph: vi.fn(async () =>
                makeResponse({
                  status: 200,
                  body: {
                    data: { graphStore: null },
                    errors: [{ message: "Forbidden goal field", extensions: { statusCode: 403 } }],
                  },
                }),
              ),
            }),
          } as never,
        },
      );
      expect(nullDataRes.ok).toBe(false);
      expect(nullDataRes.kind).toBe("permission_denied");

      const nullParamsCtx = await fetchUnifiedTeamworkContext(null as never, {
        api: { asUser: () => ({ requestJira: vi.fn(), requestConfluence: vi.fn() }) } as never,
        env: null as never,
      });
      expect(nullParamsCtx.status).toBe("empty");
      expect(nullParamsCtx.entityAri).toBe("");
    });

    it("returns explicit unconfigured status in fetchConfiguredSecureFlowFindings when URL is unset or invalid", async () => {
      const unset = await fetchConfiguredSecureFlowFindings("SEC-1", { env: {} as never });
      expect(unset.configured).toBe(false);
      expect(unset.status).toBe("unconfigured");

      const invalidUrl = await fetchConfiguredSecureFlowFindings("SEC-1", {
        env: { SECUREFLOW_API_URL: "http://unencrypted.example.com" } as never,
      });
      expect(invalidUrl.configured).toBe(false);
      expect(invalidUrl.status).toBe("unconfigured");
    });

    it("escalates analyzeWorkContext when diagnostics carry partial failures or rate limits despite ok status", () => {
      const degraded = analyzeWorkContext({
        target: "SEC-250",
        graphContext: {
          status: "ok",
          diagnostics: {
            rateLimited: true,
            retryAfterSeconds: 9,
            partialFailures: ["Teamwork Graph edge lookup throttled"],
          },
        },
        findingsResult: { status: "empty", findings: [] },
      });
      expect(degraded.recommendedGate).toBe("REQUIRE_REVIEW");
      expect(degraded.reasons.join(" ")).toContain("9s");
      expect(degraded.reasons.join(" ")).toContain("throttled");
    });

    it("retains partial Jira context and sets status partial when fallback Teamwork Graph throws 429", async () => {
      const partialTwgApi = {
        asUser: () => ({
          requestJira: vi.fn(async (routeVal: unknown) => {
            const url = toRouteUrl(routeVal);
            if (url.includes("/remotelink") || url.includes("/properties/")) {
              return makeResponse({ status: 404 });
            }
            return makeResponse({
              status: 200,
              body: {
                id: "700",
                key: "SEC-700",
                fields: { summary: "Rate-limited fallback graph test", status: { name: "Open" } },
              },
            });
          }),
          requestTeamworkGraph: vi.fn(async () =>
            makeResponse({ status: 429, headers: { "retry-after": "6" } }),
          ),
          requestConfluence: vi.fn(async () =>
            makeResponse({ status: 200, body: { results: [] } }),
          ),
        }),
      };

      const ctx = await queryTeamworkContext(
        { payload: { entityRef: "SEC-700" }, context: {} },
        { forgeApi: partialTwgApi as never },
      );
      expect(ctx.ok).toBe(true);
      expect(ctx.status).toBe("partial");
      expect(ctx.jiraCount).toBe(1);
      expect(ctx.teamworkGraph.diagnostics.rateLimited).toBe(true);
      expect(ctx.teamworkGraph.diagnostics.retryAfterSeconds).toBe(6);
    });
  });
});
