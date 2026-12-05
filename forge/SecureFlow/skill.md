# SecureFlow MCP tools: connection guide for external agents

SecureFlow exposes its Jira, Confluence, and Teamwork Graph security workflows as MCP tools
through the Forge `rovo:mcp` module (`secureflow-mcp-server` in `manifest.yml`). The tools
are the same seven Forge `action` modules the SecureFlow Rovo agent uses, so a third-party
agent gets the same behaviour, validation, and permission checks.

## 1. Enable external access (site admin, once per site)

External MCP access for Forge apps is a Preview feature and is off by default.

1. Install the SecureFlow Forge app on the Jira/Confluence site.
2. In Atlassian Administration open **Apps > Sites > your site > Connected apps**.
3. Select SecureFlow and turn on MCP access for third-party clients.

Inside Rovo Studio no admin step is needed; the tools are available to custom agents once
the app is installed.

## 2. Connect an MCP client

Endpoint (the UUID is the part of `app.id` after `ari:cloud:ecosystem::app/`):

```
https://mcp.atlassian.com/forge/9cc42db4-313d-48da-8f9a-838ab68bf55c
```

Clients authenticate with OAuth 2.1. The user picks the site, reviews the scopes and tools,
and approves. Example client entry for a remote-capable MCP client:

```json
{
  "mcpServers": {
    "secureflow": {
      "url": "https://mcp.atlassian.com/forge/9cc42db4-313d-48da-8f9a-838ab68bf55c"
    }
  }
}
```

Every call runs with the approving user's own Jira and Confluence permissions. SecureFlow
re-checks them before it writes (`BROWSE_PROJECTS`, `ADD_COMMENTS`, `EDIT_ISSUES`,
`ASSIGN_ISSUES`), so a tool can be denied even though it is listed.

## 3. Tools

| Tool                             | Kind  | Required arguments                           | Optional arguments                                    |
| -------------------------------- | ----- | -------------------------------------------- | ----------------------------------------------------- |
| `triage-security-context`        | read  | `target`                                     | `severityFilter`                                      |
| `query-teamwork-context`         | read  | `entityRef`                                  | `includeGraphRelations`                               |
| `correlate-confluence-decisions` | read  | `topic`                                      | `spaceKey`, `limit` (1-10)                            |
| `evaluate-release-readiness`     | read  | `target`                                     | `environment`, `maxAllowedSeverity`                   |
| `push-teamwork-context`          | write | `entityRef`                                  | `summary`                                             |
| `post-remediation-checklist`     | write | `issueKey`, `summaryTitle`, `checklistItems` | `severity`, `dryRun`                                  |
| `assign-security-followup`       | write | `issueKey`                                   | `assigneeAccountId`, `priority`, `addLabel`, `dryRun` |

Severity values are `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`. Write tools that accept `dryRun`
should be called with `dryRun: true` first to preview the change and verify permissions.

## 4. Errors

- Bad arguments (missing required field, wrong type, unknown field, value outside an enum or
  range) are rejected before anything runs. Over the self-hosted JSON-RPC endpoint this is
  error code `-32602` with the list of problems; the Forge-managed endpoint reports the
  failure to the client as a tool error.
- A tool that runs but cannot complete (permission denied, rate limit, missing data) returns
  a structured result with `ok: false` and an explanatory `auditMessage` or `summary`. MCP
  clients see `isError: true` with that JSON in the text content.

Outputs are JSON objects whose fields match the `outputs` of each action in `manifest.yml`.

## 5. Self-hosted JSON-RPC endpoint (optional)

The `secureflow-mcp-endpoint` web trigger serves the same tools over MCP JSON-RPC 2.0
(`initialize`, `ping`, `tools/list`, `tools/call`) for local testing. It accepts `POST` only.
Get its URL with `forge webtrigger create`.
