/**
 * Entry point for the SecureFlow Atlassian Forge application.
 *
 * Exports:
 * - Rovo Agent & MCP Action handlers (`triageSecurityContext`, `queryTeamworkContext`, `pushTeamworkContext`)
 * - UI Kit Resolver (`panelResolver`) powering Jira Issue Panel & Confluence Byline views
 * - Teamwork Graph Connector lifecycle handler (`connectorLifecycle`)
 * - Self-hosted HTTP JSON-RPC 2.0 MCP server (`handleMcpRequest`)
 */

import api from "@forge/api";
import { kvs } from "@forge/kvs";
import Resolver from "@forge/resolver";
import { teamworkgraph } from "@forge/teamwork-graph";
import { analyzeWorkContext } from "./context-analyzer.js";
import {
  fetchSecureFlowFindings,
  getSecureFlowConfig,
  saveSecureFlowConfig,
} from "./secureflow-client.js";
import { fetchUnifiedTeamworkContext, pushContextToTeamworkGraph } from "./teamwork-graph.js";

const VALID_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

function normalizeSeverity(raw) {
  if (!raw || typeof raw !== "string") return undefined;
  const upper = raw.trim().toUpperCase();
  return VALID_SEVERITIES.includes(upper) ? upper : undefined;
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

/**
 * Resolve full security + Teamwork Graph context and compute context-aware
 * readiness recommendations for either Jira, Confluence, or Rovo callers.
 */
async function buildCombinedContext(
  {
    target = "",
    entityRef = "",
    issueKey = "",
    issueId = "",
    pageId = "",
    spaceId = "",
    cloudId = "",
    severityFilter,
  },
  deps = {},
) {
  const effectiveTarget = target || entityRef || issueKey || (pageId ? `confluence:${pageId}` : "");

  const [graphContext, findingsResult] = await Promise.all([
    fetchUnifiedTeamworkContext(
      {
        entityRef: effectiveTarget,
        cloudId,
        issueKey,
        issueId,
        pageId,
        spaceId,
      },
      deps,
    ),
    fetchSecureFlowFindings({ target: effectiveTarget }, deps),
  ]);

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

export async function triageSecurityContext(request, deps = {}) {
  const input = request?.payload ?? {};
  const ctxIds = extractContextIds(request);
  const rawTarget = typeof input.target === "string" ? input.target.trim() : "";
  const target =
    rawTarget || ctxIds.issueKey || ctxIds.pageId || request?.context?.jira?.project?.key || "";

  if (!target) {
    return {
      ok: false,
      error: "Missing required parameter: target (repository, PR identifier, or Jira issue key).",
    };
  }

  const severityFilter = normalizeSeverity(input.severityFilter);
  const issueKeyMatch = target.match(/^[A-Z][A-Z0-9_]+-\d+$/i);
  const resolvedIssueKey = issueKeyMatch ? issueKeyMatch[0].toUpperCase() : ctxIds.issueKey;

  const combined = await buildCombinedContext(
    {
      target,
      issueKey: resolvedIssueKey,
      issueId: ctxIds.issueId,
      pageId: !resolvedIssueKey ? ctxIds.pageId : "",
      spaceId: ctxIds.spaceId,
      cloudId: ctxIds.cloudId,
      severityFilter,
    },
    deps,
  );

  return {
    ok: true,
    target,
    severityFilter: severityFilter ?? "ALL",
    jiraIssue: combined.teamworkGraph.jiraIssue,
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
      status: combined.securityFindings.status,
      total: combined.securityFindings.total,
      findings: combined.securityFindings.findings,
      message: combined.securityFindings.message,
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
}

export async function queryTeamworkContext(request, deps = {}) {
  const input = request?.payload ?? {};
  const ctxIds = extractContextIds(request);
  const entityRef =
    (typeof input.entityRef === "string" ? input.entityRef.trim() : "") ||
    ctxIds.issueKey ||
    (ctxIds.pageId ? String(ctxIds.pageId) : "");

  if (!entityRef) {
    return {
      ok: false,
      error:
        "Missing required parameter: entityRef (Jira key, Confluence page/space, or service/repo).",
    };
  }

  const issueKeyMatch = entityRef.match(/^[A-Z][A-Z0-9_]+-\d+$/i);
  const graphContext = await fetchUnifiedTeamworkContext(
    {
      entityRef,
      cloudId: ctxIds.cloudId,
      issueKey: issueKeyMatch ? issueKeyMatch[0].toUpperCase() : ctxIds.issueKey,
      issueId: ctxIds.issueId,
      pageId: !issueKeyMatch ? ctxIds.pageId : "",
      spaceId: ctxIds.spaceId,
    },
    deps,
  );

  if (graphContext.status === "rate_limited") {
    return {
      ok: false,
      status: "rate_limited",
      retryable: true,
      retryAfterSeconds: graphContext.diagnostics.retryAfterSeconds ?? 5,
      entityRef,
      error: graphContext.diagnostics.partialFailures[0] || "Teamwork Graph rate limit exceeded.",
      teamworkGraph: graphContext,
    };
  }

  if (graphContext.status === "permission_denied") {
    return {
      ok: false,
      status: "permission_denied",
      missingScopes: graphContext.diagnostics.missingScopes,
      entityRef,
      error:
        graphContext.diagnostics.partialFailures[0] ||
        "Missing Teamwork Graph permissions for the current user.",
      teamworkGraph: graphContext,
    };
  }

  return {
    ok: true,
    status: graphContext.status,
    entityRef,
    teamworkGraph: graphContext,
  };
}

export async function pushTeamworkContext(request, deps = {}) {
  const input = request?.payload ?? {};
  const ctxIds = extractContextIds(request);
  const entityRef =
    (typeof input.entityRef === "string" ? input.entityRef.trim() : "") ||
    ctxIds.issueKey ||
    (ctxIds.pageId ? `confluence:${ctxIds.pageId}` : "");

  if (!entityRef) {
    return {
      ok: false,
      error:
        "Missing required parameter: entityRef (Jira issue key, Confluence page ID, or repository target).",
    };
  }

  const issueKeyMatch = entityRef.match(/^[A-Z][A-Z0-9_]+-\d+$/i);
  const resolvedIssueKey = issueKeyMatch ? issueKeyMatch[0].toUpperCase() : ctxIds.issueKey;

  const combined = await buildCombinedContext(
    {
      target: entityRef,
      issueKey: resolvedIssueKey,
      issueId: ctxIds.issueId,
      pageId: !resolvedIssueKey ? ctxIds.pageId : "",
      spaceId: ctxIds.spaceId,
      cloudId: ctxIds.cloudId,
    },
    deps,
  );

  const pushResult = await pushContextToTeamworkGraph(
    {
      entityRef,
      issueKey: resolvedIssueKey,
      issueId: combined.teamworkGraph.jiraIssue?.id || ctxIds.issueId,
      pageId: !resolvedIssueKey ? ctxIds.pageId : "",
      findings: combined.securityFindings.findings,
      analysis: combined.analysis,
      summary: typeof input.summary === "string" ? input.summary.trim() : "",
    },
    deps,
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
}

/**
 * UI Kit Resolver definitions powering both Jira Issue Panel and Confluence Byline views.
 */
export function createPanelResolver(deps = {}) {
  const resolver = new Resolver();
  const effectiveDeps = {
    api,
    kvsClient: kvs,
    graphClient: teamworkgraph,
    ...deps,
  };

  resolver.define("getIssueContext", async (req) => {
    const { cloudId, issueKey, issueId } = extractContextIds(req);
    const combined = await buildCombinedContext(
      {
        target: issueKey || issueId,
        issueKey,
        issueId,
        cloudId,
      },
      effectiveDeps,
    );
    const config = await getSecureFlowConfig(effectiveDeps);
    return {
      ...combined,
      config: {
        baseUrl: config.baseUrl,
        configured: config.configured,
        hasToken: config.hasToken,
        queryKey: config.queryKey,
        connectionId: config.connectionId,
        repositoryId: config.repositoryId,
      },
    };
  });

  resolver.define("getConfluenceContext", async (req) => {
    const { cloudId, pageId, spaceId } = extractContextIds(req);
    const combined = await buildCombinedContext(
      {
        target: pageId ? `page:${pageId}` : "",
        pageId,
        spaceId,
        cloudId,
      },
      effectiveDeps,
    );
    const config = await getSecureFlowConfig(effectiveDeps);
    return {
      ...combined,
      config: {
        baseUrl: config.baseUrl,
        configured: config.configured,
        hasToken: config.hasToken,
        queryKey: config.queryKey,
        connectionId: config.connectionId,
        repositoryId: config.repositoryId,
      },
    };
  });

  resolver.define("pushContextNode", async (req) => {
    const ctxIds = extractContextIds(req);
    return pushTeamworkContext(
      {
        payload: req?.payload ?? {},
        context: req?.context ?? {},
      },
      effectiveDeps,
    ).then((res) => ({ ...res, contextIds: ctxIds }));
  });

  resolver.define("getConfig", async () => {
    return getSecureFlowConfig(effectiveDeps);
  });

  resolver.define("saveConfig", async (req) => {
    const payload = req?.payload ?? {};
    return saveSecureFlowConfig(payload, effectiveDeps);
  });

  return resolver.getDefinitions();
}

export const panelResolver = createPanelResolver();

/**
 * Teamwork Graph `graph:connector` datasource lifecycle handler.
 * Stores active `connectionId` when an admin connects the SecureFlow datasource
 * and clears it when removed.
 */
export async function connectorLifecycle(event, { kvsClient = kvs } = {}) {
  const connectionId = event?.connectionId || event?.payload?.connectionId || "";
  const status = String(event?.eventType || event?.status || "").toUpperCase();

  if (status.includes("DELETE") || status.includes("DISCONNECT")) {
    await saveSecureFlowConfig({ connectionId: "" }, { kvsClient });
    return { ok: true, connected: false };
  }

  if (connectionId) {
    await saveSecureFlowConfig({ connectionId }, { kvsClient });
    return { ok: true, connected: true, connectionId };
  }

  return { ok: true, connected: false };
}

// ---------------------------------------------------------------------------
// MCP server (Model Context Protocol) over HTTP
// ---------------------------------------------------------------------------

const MCP_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26"];
const MCP_SERVER_INFO = { name: "secureflow-forge-mcp", version: "1.1.0" };

const JSON_RPC = {
  parseError: -32700,
  invalidRequest: -32600,
  methodNotFound: -32601,
  invalidParams: -32602,
  internalError: -32603,
};

const MCP_TOOLS = [
  {
    name: "triage-security-context",
    description:
      "Retrieves security findings, connected Teamwork Graph context (goals, related issues, decision docs, deployments), and dynamic triage recommendations.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Repository name, PR identifier, or Jira issue key to analyze",
        },
        severityFilter: {
          type: "string",
          enum: VALID_SEVERITIES,
          description: "Optional minimum severity filter (CRITICAL, HIGH, MEDIUM, LOW)",
        },
      },
      required: ["target"],
    },
    execute: (args) => triageSecurityContext({ payload: args }),
  },
  {
    name: "query-teamwork-context",
    description:
      "Fetches related work items, goals, deployments, Confluence decision docs, and contributors from Atlassian Teamwork Graph for a target entity.",
    inputSchema: {
      type: "object",
      properties: {
        entityRef: {
          type: "string",
          description: "Jira key, Confluence page/space reference, or service/repo identifier",
        },
      },
      required: ["entityRef"],
    },
    execute: (args) => queryTeamworkContext({ payload: args }),
  },
  {
    name: "push-teamwork-context",
    description:
      "Pushes structured SecureFlow security findings and risk verdict nodes/relationships to Jira, Confluence, or a connected Teamwork Graph datasource.",
    inputSchema: {
      type: "object",
      properties: {
        entityRef: {
          type: "string",
          description: "Jira issue key, Confluence page ID, or repository target to enrich",
        },
        summary: {
          type: "string",
          description: "Optional custom risk summary annotation",
        },
      },
      required: ["entityRef"],
    },
    execute: (args) => pushTeamworkContext({ payload: args }),
  },
];

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonResponse(statusCode, payload, extraHeaders) {
  return {
    statusCode,
    headers: {
      "content-type": ["application/json"],
      "cache-control": ["no-store"],
      ...extraHeaders,
    },
    body: payload === undefined ? "" : JSON.stringify(payload),
  };
}

function validateArguments(tool, args) {
  if (typeof args !== "object" || args === null || Array.isArray(args)) {
    return ["arguments must be an object"];
  }

  const problems = [];
  const schema = tool.inputSchema;

  for (const key of Object.keys(args)) {
    if (!schema.properties[key]) {
      problems.push(`unknown argument "${key}"`);
    }
  }
  for (const name of schema.required) {
    if (typeof args[name] !== "string" || args[name].trim() === "") {
      problems.push(`"${name}" is required and must be a non-empty string`);
    }
  }
  for (const [name, value] of Object.entries(args)) {
    const property = schema.properties[name];
    if (!property) {
      continue;
    }
    if (typeof value !== "string") {
      problems.push(`"${name}" must be a string`);
      continue;
    }
    if (property.enum && !property.enum.includes(value.trim().toUpperCase())) {
      problems.push(`"${name}" must be one of ${property.enum.join(", ")}`);
    }
  }
  return problems;
}

function initializeResult(params) {
  const requested = typeof params?.protocolVersion === "string" ? params.protocolVersion : "";
  return {
    protocolVersion: MCP_PROTOCOL_VERSIONS.includes(requested)
      ? requested
      : MCP_PROTOCOL_VERSIONS[0],
    capabilities: { tools: { listChanged: false } },
    serverInfo: MCP_SERVER_INFO,
    instructions:
      "SecureFlow exposes Jira, Confluence, and Teamwork Graph security context as MCP tools. Tool names match the app's manifest action keys.",
  };
}

async function handleToolsCall(message) {
  const params = message.params ?? {};
  const tool = MCP_TOOLS.find((candidate) => candidate.name === params.name);

  if (!tool) {
    return jsonRpcError(message.id, JSON_RPC.invalidParams, `Unknown tool: ${String(params.name)}`);
  }

  const problems = validateArguments(tool, params.arguments ?? {});
  if (problems.length > 0) {
    return jsonRpcError(
      message.id,
      JSON_RPC.invalidParams,
      `Invalid arguments for "${tool.name}": ${problems.join("; ")}`,
    );
  }

  let output;
  try {
    output = await tool.execute(params.arguments ?? {});
  } catch (err) {
    return jsonRpcResult(message.id, {
      content: [
        {
          type: "text",
          text: err instanceof Error ? err.message : "Tool execution failed.",
        },
      ],
      isError: true,
    });
  }

  return jsonRpcResult(message.id, {
    content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
    isError: output?.ok === false,
  });
}

async function handleJsonRpcRequest(message) {
  switch (message.method) {
    case "initialize":
      return jsonRpcResult(message.id, initializeResult(message.params));
    case "ping":
      return jsonRpcResult(message.id, {});
    case "tools/list":
      return jsonRpcResult(message.id, {
        tools: MCP_TOOLS.map(({ name, description, inputSchema }) => ({
          name,
          description,
          inputSchema,
        })),
      });
    case "tools/call":
      return handleToolsCall(message);
    default:
      return jsonRpcError(
        message.id,
        JSON_RPC.methodNotFound,
        `Method not found: ${message.method}`,
      );
  }
}

export async function handleMcpRequest(request) {
  if (request?.method !== "POST") {
    return jsonResponse(
      405,
      jsonRpcError(
        null,
        JSON_RPC.invalidRequest,
        "The SecureFlow MCP endpoint accepts JSON-RPC requests by POST only.",
      ),
      { allow: ["POST"] },
    );
  }

  let message;
  try {
    message = JSON.parse(String(request.body ?? ""));
  } catch {
    return jsonResponse(
      400,
      jsonRpcError(null, JSON_RPC.parseError, "Request body is not valid JSON."),
    );
  }

  if (Array.isArray(message)) {
    return jsonResponse(
      400,
      jsonRpcError(null, JSON_RPC.invalidRequest, "Batched requests are not supported."),
    );
  }
  if (!message || message.jsonrpc !== "2.0" || typeof message.method !== "string") {
    return jsonResponse(
      400,
      jsonRpcError(
        message?.id ?? null,
        JSON_RPC.invalidRequest,
        "Expected a JSON-RPC 2.0 request with a string method.",
      ),
    );
  }

  if (message.method.startsWith("notifications/")) {
    return { statusCode: 202, headers: { "content-type": ["application/json"] }, body: "" };
  }

  try {
    return jsonResponse(200, await handleJsonRpcRequest(message));
  } catch (err) {
    return jsonResponse(
      200,
      jsonRpcError(
        message.id ?? null,
        JSON_RPC.internalError,
        err instanceof Error ? err.message : "Internal error.",
      ),
    );
  }
}
