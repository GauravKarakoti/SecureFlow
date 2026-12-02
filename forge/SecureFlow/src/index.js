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
