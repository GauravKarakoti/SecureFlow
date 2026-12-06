/**
 * Self-hosted MCP (Model Context Protocol) JSON-RPC 2.0 HTTP handler.
 *
 * Keeps the webtrigger MCP surface 100% synchronized with every Rovo `action`
 * registered under `rovo:mcp` in `manifest.yml`.
 */

import {
  assignSecurityFollowup,
  correlateConfluenceDecisions,
  evaluateReleaseReadiness,
  postRemediationChecklist,
  pushTeamworkContext,
  queryTeamworkContext,
  triageSecurityContext,
} from "./rovo-actions.js";
import { VALID_ENVIRONMENTS, VALID_PRIORITIES, VALID_SEVERITIES } from "./validation.js";

const MCP_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26"];
const MCP_SERVER_INFO = { name: "secureflow-forge-mcp", version: "1.1.0" };

const JSON_RPC = Object.freeze({
  parseError: -32700,
  invalidRequest: -32600,
  methodNotFound: -32601,
  invalidParams: -32602,
  internalError: -32603,
});

export const MCP_TOOLS = [
  {
    name: "triage-security-context",
    description:
      "Retrieves Jira security issues, policy context, and optional scan findings for a repository, PR, or Jira issue key.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Jira issue key (e.g. SEC-42), PR reference, or repository slug to analyze",
        },
        severityFilter: {
          type: "string",
          enum: VALID_SEVERITIES,
          description: "Optional minimum severity filter (CRITICAL, HIGH, MEDIUM, LOW)",
        },
      },
      required: ["target"],
    },
    execute: (args, deps) => triageSecurityContext({ payload: args }, deps),
  },
  {
    name: "query-teamwork-context",
    description:
      "Fetches related Jira work items, Confluence pages, and Teamwork Graph relationships for a target entity.",
    inputSchema: {
      type: "object",
      properties: {
        entityRef: {
          type: "string",
          description:
            "Jira key, Confluence page/space reference, Atlassian ARI, or service/repo identifier",
        },
        includeGraphRelations: {
          type: "boolean",
          description: "Whether to include Teamwork Graph edge relationships (defaults to true)",
        },
      },
      required: ["entityRef"],
    },
    execute: (args, deps) => queryTeamworkContext({ payload: args }, deps),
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
    execute: (args, deps) => pushTeamworkContext({ payload: args }, deps),
  },
  {
    name: "correlate-confluence-decisions",
    description:
      "Searches Confluence security runbooks, ADRs, and postmortems relevant to a service, vulnerability, or topic.",
    inputSchema: {
      type: "object",
      properties: {
        topic: {
          type: "string",
          description: "Topic, CWE, CVE, service name, or architectural keyword to search",
        },
        spaceKey: {
          type: "string",
          description: "Optional Confluence space key filter",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 10,
          description: "Maximum number of matching pages to inspect (1-10)",
        },
      },
      required: ["topic"],
    },
    execute: (args, deps) => correlateConfluenceDecisions({ payload: args }, deps),
  },
  {
    name: "evaluate-release-readiness",
    description:
      "Evaluates deployment risk by correlating Jira security blockers, Teamwork Graph links, and Confluence evidence.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Jira release ticket, service name, repository, or PR reference",
        },
        environment: {
          type: "string",
          enum: VALID_ENVIRONMENTS,
          description: "Target deployment environment (production, staging, preview, development)",
        },
        maxAllowedSeverity: {
          type: "string",
          enum: VALID_SEVERITIES,
          description: "Severity threshold that blocks readiness",
        },
      },
      required: ["target"],
    },
    execute: (args, deps) => evaluateReleaseReadiness({ payload: args }, deps),
  },
  {
    name: "post-remediation-checklist",
    description:
      "Validates Jira permissions and posts a structured security remediation checklist comment to a Jira issue.",
    inputSchema: {
      type: "object",
      properties: {
        issueKey: {
          type: "string",
          description: "Target Jira issue key (e.g. SEC-42)",
        },
        summaryTitle: {
          type: "string",
          description: "Heading for the security remediation checklist comment",
        },
        checklistItems: {
          type: "string",
          description: "Newline- or semicolon-separated remediation steps",
        },
        severity: {
          type: "string",
          enum: VALID_SEVERITIES,
          description: "Optional severity label",
        },
        dryRun: {
          type: "boolean",
          description:
            "When true, validates permissions and returns preview without writing to Jira",
        },
      },
      required: ["issueKey", "summaryTitle", "checklistItems"],
    },
    execute: (args, deps) => postRemediationChecklist({ payload: args }, deps),
  },
  {
    name: "assign-security-followup",
    description:
      "Updates assignee, priority, or security triage labels on a Jira issue after verifying user write permissions.",
    inputSchema: {
      type: "object",
      properties: {
        issueKey: {
          type: "string",
          description: "Target Jira issue key (e.g. SEC-42)",
        },
        assigneeAccountId: {
          type: "string",
          description: 'Atlassian accountId to assign, or "self" for the invoking user',
        },
        priority: {
          type: "string",
          enum: VALID_PRIORITIES,
          description: "Optional Jira priority name",
        },
        addLabel: {
          type: "string",
          description: "Optional label token to add safely",
        },
        dryRun: {
          type: "boolean",
          description: "When true, checks permissions without mutating Jira",
        },
      },
      required: ["issueKey"],
    },
    execute: (args, deps) => assignSecurityFollowup({ payload: args }, deps),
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

function validateTypedArgument(name, value, property) {
  if (property.type === "boolean") {
    if (typeof value !== "boolean") {
      return `"${name}" must be a boolean`;
    }
    return null;
  }

  if (property.type === "integer") {
    if (typeof value !== "number" || !Number.isInteger(value)) {
      return `"${name}" must be an integer`;
    }
    if (typeof property.minimum === "number" && value < property.minimum) {
      return `"${name}" must be >= ${property.minimum}`;
    }
    if (typeof property.maximum === "number" && value > property.maximum) {
      return `"${name}" must be <= ${property.maximum}`;
    }
    return null;
  }

  if (typeof value !== "string") {
    return `"${name}" must be a string`;
  }
  if (property.enum) {
    const match = property.enum.some(
      (candidate) => candidate.toLowerCase() === value.trim().toLowerCase(),
    );
    if (!match) {
      return `"${name}" must be one of ${property.enum.join(", ")}`;
    }
  }
  return null;
}

function validateArguments(tool, args) {
  if (typeof args !== "object" || args === null || Array.isArray(args)) {
    return ["arguments must be an object"];
  }

  const problems = [];
  const schema = tool.inputSchema;

  for (const key of Object.keys(args)) {
    if (!Object.hasOwn(schema.properties, key)) {
      problems.push(`unknown argument "${key}"`);
    }
  }

  for (const name of schema.required) {
    const val = args[name];
    if (
      schema.properties[name]?.type === "string" &&
      (typeof val !== "string" || val.trim() === "")
    ) {
      problems.push(`"${name}" is required and must be a non-empty string`);
    } else if (val === undefined || val === null) {
      problems.push(`"${name}" is required`);
    }
  }

  for (const [name, value] of Object.entries(args)) {
    if (!Object.hasOwn(schema.properties, name)) {
      continue;
    }
    const property = schema.properties[name];
    if (!property || value === undefined || value === null) {
      continue;
    }
    const problem = validateTypedArgument(name, value, property);
    if (problem) {
      problems.push(problem);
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
      "SecureFlow exposes Jira, Confluence, and Teamwork Graph Rovo workflows as MCP tools matching manifest.yml action keys.",
  };
}

async function handleToolsCall(message, deps) {
  if (
    message.params !== undefined &&
    (typeof message.params !== "object" || message.params === null || Array.isArray(message.params))
  ) {
    return jsonRpcError(message.id, JSON_RPC.invalidParams, '"params" must be an object');
  }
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
    output = await tool.execute(params.arguments ?? {}, deps);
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

export async function handleJsonRpcRequest(message, deps = {}) {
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
      return handleToolsCall(message, deps);
    default:
      return jsonRpcError(
        message.id,
        JSON_RPC.methodNotFound,
        `Method not found: ${message.method}`,
      );
  }
}

export async function handleMcpRequest(request, deps = {}) {
  if (String(request?.method ?? "").toUpperCase() !== "POST") {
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
    message =
      typeof request?.body === "object" && request.body !== null
        ? request.body
        : JSON.parse(String(request?.body ?? ""));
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
    return jsonResponse(200, await handleJsonRpcRequest(message, deps));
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
