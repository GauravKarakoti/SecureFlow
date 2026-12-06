/**
 * Entry point for the SecureFlow Atlassian Forge application.
 *
 * Exports:
 * - Assignable Rovo Agent & MCP Action handlers (`triageSecurityContext`, `queryTeamworkContext`,
 *   `pushTeamworkContext`, `correlateConfluenceDecisions`, `evaluateReleaseReadiness`,
 *   `postRemediationChecklist`, `assignSecurityFollowup`)
 * - UI Kit Resolver (`createPanelResolver`, `panelResolver`) powering Jira Issue Panel & Confluence Byline views
 * - Teamwork Graph Connector lifecycle handler (`connectorLifecycle`)
 * - Self-hosted HTTP JSON-RPC 2.0 MCP server (`handleMcpRequest`)
 */

import api from "@forge/api";
import { kvs } from "@forge/kvs";
import Resolver from "@forge/resolver";
import teamworkgraph from "@forge/teamwork-graph";
import { buildCombinedContext, pushTeamworkContext } from "./rovo-actions.js";
import { getSecureFlowConfig, saveSecureFlowConfig } from "./secureflow-client.js";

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

  function buildResolverErrorPayload(target, errorMessage, config) {
    return {
      ok: false,
      error: errorMessage,
      target: target || "",
      missingContext: !target,
      teamworkGraph: {
        status: "error",
        entityRef: target || "",
        entityAri: "",
        goals: [],
        relatedIssues: [],
        decisionDocs: [],
        deployments: [],
        contributors: [],
        storedContextNodes: [],
        diagnostics: {
          sourcesQueried: [],
          partialFailures: [errorMessage],
          missingScopes: [],
          retryAfterSeconds: null,
          rateLimited: false,
          usedPersistedQuery: false,
        },
      },
      securityFindings: {
        status: "error",
        findings: [],
        total: 0,
        message: errorMessage,
      },
      analysis: {
        recommendedGate: "REQUIRE_REVIEW",
        riskLevel: "LOW",
        riskScore: 0,
        reasons: [errorMessage],
        nextSteps: ["Retry loading panel context or verify Forge app permissions and settings."],
        metrics: {},
      },
      config: config
        ? {
            baseUrl: config.baseUrl,
            configured: config.configured,
            hasToken: config.hasToken,
            queryKey: config.queryKey,
            connectionId: config.connectionId,
            repositoryId: config.repositoryId,
          }
        : {
            baseUrl: "",
            configured: false,
            hasToken: false,
            queryKey: "",
            connectionId: "",
            repositoryId: "",
          },
    };
  }

  resolver.define("getIssueContext", async (req) => {
    const { cloudId, issueKey, issueId } = extractContextIds(req);
    const target = issueKey || issueId;
    try {
      const [combined, config] = await Promise.all([
        buildCombinedContext(
          {
            target,
            issueKey,
            issueId,
            cloudId,
          },
          effectiveDeps,
        ),
        getSecureFlowConfig(effectiveDeps),
      ]);
      return {
        ok: true,
        missingContext: !target,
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
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to load Jira issue context.";
      const fallbackConfig = await getSecureFlowConfig(effectiveDeps).catch(() => null);
      return buildResolverErrorPayload(target, msg, fallbackConfig);
    }
  });

  resolver.define("getConfluenceContext", async (req) => {
    const { cloudId, pageId, spaceId } = extractContextIds(req);
    const target = pageId ? `page:${pageId}` : "";
    try {
      const [combined, config] = await Promise.all([
        buildCombinedContext(
          {
            target,
            pageId,
            spaceId,
            cloudId,
          },
          effectiveDeps,
        ),
        getSecureFlowConfig(effectiveDeps),
      ]);
      return {
        ok: true,
        missingContext: !pageId,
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
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to load Confluence context.";
      const fallbackConfig = await getSecureFlowConfig(effectiveDeps).catch(() => null);
      return buildResolverErrorPayload(target, msg, fallbackConfig);
    }
  });

  resolver.define("pushContextNode", async (req) => {
    const ctxIds = extractContextIds(req);
    try {
      const res = await pushTeamworkContext(
        {
          payload: req?.payload ?? {},
          context: req?.context ?? {},
        },
        effectiveDeps,
      );
      return { ...res, contextIds: ctxIds };
    } catch (err) {
      return {
        ok: false,
        errors: [err instanceof Error ? err.message : "Failed to push context to Teamwork Graph."],
        pushedTargets: [],
        contextIds: ctxIds,
      };
    }
  });

  resolver.define("getConfig", async () => {
    try {
      return await getSecureFlowConfig(effectiveDeps);
    } catch (err) {
      return {
        baseUrl: "",
        queryKey: "",
        connectionId: "",
        repositoryId: "",
        configured: false,
        hasToken: false,
        error: err instanceof Error ? err.message : "Failed to read SecureFlow settings.",
      };
    }
  });

  resolver.define("saveConfig", async (req) => {
    try {
      const payload = req?.payload ?? {};
      return await saveSecureFlowConfig(payload, effectiveDeps);
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to save SecureFlow settings.",
      };
    }
  });

  return resolver.getDefinitions();
}

export const panelResolver = createPanelResolver();

/**
 * Teamwork Graph datasource lifecycle handler.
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

export {
  assignSecurityFollowup,
  correlateConfluenceDecisions,
  evaluateReleaseReadiness,
  postRemediationChecklist,
  pushTeamworkContext,
  queryTeamworkContext,
  triageSecurityContext,
} from "./rovo-actions.js";

export { MCP_TOOLS, handleJsonRpcRequest, handleMcpRequest } from "./mcp-server.js";
export { VALID_ENVIRONMENTS, VALID_PRIORITIES, VALID_SEVERITIES } from "./validation.js";
