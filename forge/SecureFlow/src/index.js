import api, { route } from "@forge/api";

const VALID_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

function normalizeSeverity(raw) {
  if (!raw || typeof raw !== "string") return undefined;
  const upper = raw.trim().toUpperCase();
  return VALID_SEVERITIES.includes(upper) ? upper : undefined;
}

async function fetchJiraIssueContext(issueKey) {
  const res = await api
    .asApp()
    .requestJira(
      route`/rest/api/3/issue/${issueKey}?fields=summary,status,priority,issuetype,labels,updated`,
    );
  if (!res.ok) {
    return null;
  }
  const data = await res.json();
  return {
    key: data.key,
    summary: data.fields?.summary ?? "",
    status: data.fields?.status?.name ?? "Unknown",
    priority: data.fields?.priority?.name ?? "Unspecified",
    issueType: data.fields?.issuetype?.name ?? "Issue",
    labels: Array.isArray(data.fields?.labels) ? data.fields.labels : [],
    updated: data.fields?.updated ?? null,
  };
}

async function queryTeamworkGraph(entityRef) {
  const query = `
    query SecureFlowTeamworkContext($query: String!) {
      teamworkGraph {
        search(query: $query, first: 5) {
          nodes {
            id
            ... on JiraIssue {
              key
              summary
            }
            ... on ConfluencePage {
              title
              url
            }
          }
        }
      }
    }
  `;

  const res = await api.asApp().requestGraph(query, { query: entityRef });
  if (!res.ok) {
    const errorText = await res.text();
    throw new Error(`Teamwork Graph query failed (${res.status}): ${errorText}`);
  }
  return res.json();
}

export async function triageSecurityContext(request) {
  const input = request?.payload ?? {};
  const target =
    (typeof input.target === "string" ? input.target.trim() : "") ||
    request?.context?.jira?.issue?.key ||
    request?.context?.jira?.project?.key ||
    "";

  if (!target) {
    return {
      ok: false,
      error: "Missing required parameter: target (repository, PR identifier, or Jira issue key).",
    };
  }

  const severityFilter = normalizeSeverity(input.severityFilter);
  const jiraKeyMatch = target.match(/^[A-Z][A-Z0-9_]+-\d+$/i);

  let jiraIssue = null;
  let jiraLookupNote;

  if (jiraKeyMatch) {
    try {
      jiraIssue = await fetchJiraIssueContext(jiraKeyMatch[0].toUpperCase());
    } catch (err) {
      jiraLookupNote = err instanceof Error ? err.message : "Unable to fetch Jira issue details.";
    }
  }

  return {
    ok: true,
    target,
    severityFilter: severityFilter ?? "ALL",
    jiraIssue,
    jiraLookupNote,
    triageGuidance: {
      recommendedGate:
        jiraIssue?.priority === "Highest" || severityFilter === "CRITICAL"
          ? "BLOCK_AND_REMEDIATE"
          : "REQUIRE_REVIEW",
      nextSteps: [
        `Correlate findings and recent changes for "${target}" with linked Jira issues and architecture docs.`,
        "Verify policy compliance, dependency/SBOM risk, and approval sign-off before promoting release.",
      ],
    },
  };
}

export async function queryTeamworkContext(request) {
  const input = request?.payload ?? {};
  const entityRef =
    (typeof input.entityRef === "string" ? input.entityRef.trim() : "") ||
    request?.context?.jira?.issue?.key ||
    request?.context?.confluence?.content?.id ||
    "";

  if (!entityRef) {
    return {
      ok: false,
      error:
        "Missing required parameter: entityRef (Jira key, Confluence page/space, or service/repo).",
    };
  }

  try {
    const graphData = await queryTeamworkGraph(entityRef);
    return {
      ok: true,
      entityRef,
      teamworkGraph: graphData,
    };
  } catch (err) {
    return {
      ok: false,
      entityRef,
      error: err instanceof Error ? err.message : "Failed to query Teamwork Graph.",
    };
  }
}

// ---------------------------------------------------------------------------
// MCP server (Model Context Protocol) over HTTP
//
// `rovo:mcp` in manifest.yml exposes the two action keys to Atlassian's managed
// MCP runtime. The handler below is the self-hosted counterpart: it speaks the
// MCP JSON-RPC protocol itself, so any standard MCP client (Claude Desktop,
// Cursor, `@modelcontextprotocol/inspector`) can call the same capabilities
// through the app's web trigger URL.
//
// Access control: a web trigger URL is unguessable and is the credential, which
// is the model Atlassian documents for web triggers. There is deliberately no
// bearer-token check here — @forge/api v8 no longer exposes the secrets/storage
// API, so the app has nowhere to keep an expected token. To enforce signed
// requests instead, add `request: { authentication: hmacSharedSecret }` to the
// webtrigger module in manifest.yml and let the platform reject unsigned calls.
//
// Wire shape for a Forge web trigger with `urlFormat: v2`:
//   request  -> { method, path, headers, queryParameters, body }  (body is a string)
//   response -> { statusCode, headers, body }                      (header values are string[])
// ---------------------------------------------------------------------------

const MCP_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26"];
const MCP_SERVER_INFO = { name: "secureflow-forge-mcp", version: "1.0.0" };

const JSON_RPC = {
  parseError: -32700,
  invalidRequest: -32600,
  methodNotFound: -32601,
  invalidParams: -32602,
  internalError: -32603,
};

// Single source of truth for the self-hosted surface. `name` must equal the
// manifest `action` key, and `execute` adapts the existing action handler
// instead of duplicating its logic, so the two surfaces cannot drift apart.
const MCP_TOOLS = [
  {
    name: "triage-security-context",
    description:
      "Retrieves security findings, policy status, and contextual triage guidance for a given repository, pull request, or Jira issue.",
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
      "Fetches related work items, goals, contributors, and decision context from Atlassian Teamwork Graph for a target entity.",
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

// Mirrors the manifest `inputs` declarations and what the action handlers
// accept: required non-empty strings, no unknown keys, severity from the enum.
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
    // The handlers upper-case the severity themselves, so accept any case here.
    if (property.enum && !property.enum.includes(value.trim().toUpperCase())) {
      problems.push(`"${name}" must be one of ${property.enum.join(", ")}`);
    }
  }
  return problems;
}

function initializeResult(params) {
  const requested = typeof params?.protocolVersion === "string" ? params.protocolVersion : "";
  return {
    // Echo the client's version when we support it, otherwise offer the newest.
    protocolVersion: MCP_PROTOCOL_VERSIONS.includes(requested)
      ? requested
      : MCP_PROTOCOL_VERSIONS[0],
    capabilities: { tools: { listChanged: false } },
    serverInfo: MCP_SERVER_INFO,
    instructions:
      "SecureFlow exposes Jira and Teamwork Graph security context as MCP tools. Tool names match the app's manifest action keys.",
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
    // A thrown upstream failure is a tool-level error, not a protocol error.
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

  // The action handlers report failure as { ok: false, error }; surface that as
  // isError so clients can branch without parsing the text payload.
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

  // Notifications carry no id and expect no response body.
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
