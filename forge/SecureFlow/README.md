# SecureFlow Atlassian Forge App (Rovo Agent & Teamwork Graph Integration)

This Forge application (`forge/SecureFlow`) connects **Atlassian Rovo**, Jira, Confluence, and **Atlassian Teamwork Graph** with SecureFlow vulnerability and policy telemetry so teams can inspect risk, enforce release gates, and execute RBAC-checked remediations in natural language or directly inside Jira & Confluence panels.

## Modules & Capabilities

- **Assignable Rovo Agent & Skills (`rovo:agent`, `rovo:skill`)**: Exposes `secureflow-security-agent` (`SecureFlow Security Agent`) with `followUpPrompt`, conversation starters, and 3 reusable workflow skills backed by schema-validated `SKILL.md` instructions:
  - [`skills/security-context-triage/SKILL.md`](./skills/security-context-triage/SKILL.md)
  - [`skills/teamwork-risk-assessment/SKILL.md`](./skills/teamwork-risk-assessment/SKILL.md)
  - [`skills/remediation-handoff/SKILL.md`](./skills/remediation-handoff/SKILL.md)
- **Jira Issue Panel (`jira:issuePanel`, UI Kit `@forge/react`)**: Displays context-aware release/triage readiness verdicts, related Jira issues/blockers, Confluence decision documents, recent deployments/PR artifacts, organizational goals, contributors, and live SecureFlow findings directly inside Jira issues.
- **Confluence Byline Panel (`confluence:contentBylineItem`, UI Kit `@forge/react`)**: Surfaces connected Jira work items, space teams, deployment risks, and matching SecureFlow security findings directly alongside Confluence decision and architecture pages.
- **MCP Server (`rovo:mcp`, `webtrigger`)**: Managed Atlassian MCP exposure plus self-hosted HTTP JSON-RPC 2.0 endpoint (`handleMcpRequest`) across all 7 registered actions. External agents connect via the endpoint and steps in [`skill.md`](./skill.md).

### Registered Rovo Actions

| Action Key                       | Verb     | Inputs                                                                      | Jira / Confluence Permissions Checked                                                 | Output Context          |
| -------------------------------- | -------- | --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- | ----------------------- |
| `triage-security-context`        | `GET`    | `target`, optional `severityFilter`                                         | `BROWSE_PROJECTS`, Confluence search (`asUser`), Teamwork Graph, `SECUREFLOW_API_URL` | `triage` (`OBJECT`)     |
| `query-teamwork-context`         | `GET`    | `entityRef`, optional `includeGraphRelations`                               | Jira + Confluence + Teamwork Graph (`requestTeamworkGraph` / `requestGraph`)          | `context` (`OBJECT`)    |
| `push-teamwork-context`          | `CREATE` | `entityRef`, optional `summary`                                             | Jira properties/remote-links, Confluence properties, `@forge/teamwork-graph`          | —                       |
| `correlate-confluence-decisions` | `GET`    | `topic`, optional `spaceKey`, `limit`                                       | `read:confluence-content.summary`, `read:confluence-space.summary`                    | `advisory` (`OBJECT`)   |
| `evaluate-release-readiness`     | `GET`    | `target`, optional `environment`, `maxAllowedSeverity`                      | Multi-source Jira + Confluence + Teamwork Graph correlation                           | `readiness` (`OBJECT`)  |
| `post-remediation-checklist`     | `CREATE` | `issueKey`, `summaryTitle`, `checklistItems`, optional `severity`, `dryRun` | Jira `/mypermissions` (`BROWSE_PROJECTS` + `ADD_COMMENTS`)                            | `comment` (`OBJECT`)    |
| `assign-security-followup`       | `UPDATE` | `issueKey`, optional `assigneeAccountId`, `priority`, `addLabel`, `dryRun`  | Jira `/mypermissions` (`BROWSE_PROJECTS`, `EDIT_ISSUES`, `ASSIGN_ISSUES`)             | `assignment` (`OBJECT`) |

> [!NOTE]
> `rovo:agentConnector` in Forge (`@forge/manifest@13.x`) requires an external `endpoint` bound to a `remote:` HTTPS service for off-platform Agent2Agent (A2A) transports. Because SecureFlow executes natively inside Forge Functions (`nodejs24.x`) with Atlassian-managed `api.asUser()` authentication, this app uses native `rovo:agent` + `rovo:skill` + `action` + `rovo:mcp` modules without requiring an external remote server.

## Permissions, Security & Graceful Error Handling

- **User-scoped execution (`api.asUser()`)**: Every Jira, Confluence, and Teamwork Graph query runs as the invoking user—strictly respecting product ACLs. Missing user invocation context (for example anonymous triggers or unit runs without an `asUser` provider) fails closed with `PERMISSION_DENIED` (`asUser_context`).
- **Pre-flight RBAC verification**: `triage-security-context`, `post-remediation-checklist`, and `assign-security-followup` query `/rest/api/3/mypermissions` before mutating Jira, and fail closed with exact missing permission names. Both write actions also support `dryRun: true` previews.
- **Rate Limits (`HTTP 429`)**: `atlassian-client.js`, `secureflow-client.js`, and `teamwork-graph.js` parse both numeric and HTTP-date `Retry-After` headers. `teamwork-graph.js` applies bounded exponential backoff retries (`maxRetries = 2`, 250 ms base delay capped at 2000 ms) before surfacing `rate_limited` and `retryAfterSeconds`.
- **Missing Permissions & Scope Degradation (`HTTP 401/403`, GraphQL `FORBIDDEN`)**: Identifies missing scopes (e.g. `read:graph:goal:atlassian`, `read:graph:deployment:external`, `read:graph:page:confluence`) and preserves surviving partial edges or Jira/finding context instead of discarding accessible data.
- **Malformed Payloads & No Fabricated Findings**: Response parsers (`readResponseJsonSafely`, `readJsonSafe`, `res.json()` guards) catch corrupt JSON, non-object entries (`null` items in Jira/Confluence/findings arrays), and missing `findings` arrays on HTTP `200`—reporting explicit `error` states instead of masking failures as `empty` or fabricating mock findings.

### Failure, Partial & Empty State Contracts

| Layer / Module                                                                   | Reported States / Codes                                                                                                                                                                  | Trigger Conditions & Recovery Behavior                                                                                                                                                                                                                                                                                                                                                            |
| -------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `atlassian-client.js`                                                            | `EMPTY_RESPONSE` (`502`), `PERMISSION_DENIED` (`403`), `RATE_LIMITED` (`429`), `UPSTREAM_HTTP_ERROR`, `MISSING_ACCOUNT_ID`, `JIRA_UNAVAILABLE` (`503`), `CONFLUENCE_UNAVAILABLE` (`503`) | Thrown consistently for REST calls (`assertAtlassianResponse`). `queryTeamworkGraphRelations` returns `{ available: false, edges: [], note }` on `5xx`, missing graph method, or corrupt JSON. `fetchConfiguredSecureFlowFindings` returns explicit `status` (`ok`, `empty`, `unconfigured`, `rate_limited`, `permission_denied`, `error`).                                                       |
| `secureflow-client.js`                                                           | `ok`, `empty`, `unconfigured`, `permission_denied`, `rate_limited`, `error`                                                                                                              | `getSecureFlowConfig` falls back safely when Forge KVS is absent. `saveSecureFlowConfig` enforces valid `https:` URLs and catches KVS write errors. `fetchSecureFlowFindings` treats HTTP `200` responses without an array/malformed JSON as `error`, never `empty`.                                                                                                                              |
| `teamwork-graph.js`                                                              | `ok`, `partial`, `empty`, `rate_limited`, `permission_denied`, `error` + `diagnostics`                                                                                                   | Tracks `sourcesQueried`, `partialFailures`, `missingScopes`, `rateLimited`, `retryAfterSeconds`, and `usedPersistedQuery`. GraphQL responses with both `errors` and non-null `data` extract surviving nodes and set `status: "partial"`; GraphQL payloads where all fields are `null` alongside `errors` classify directly as `permission_denied` / `rate_limited` / `error`.                     |
| `context-analyzer.js` & `rovo-actions.js`                                        | `recommendedGate` (`CLEAR_TO_PROCEED`, `REQUIRE_REVIEW`, `HOLD_FOR_REVIEW`, `BLOCK_AND_REMEDIATE`), `verdict` (`PASS`, `REVIEW`, `BLOCKED`)                                              | `analyzeWorkContext` and `evaluateReleaseReadiness` explicitly prevent false-green `CLEAR_TO_PROCEED` / `PASS` verdicts whenever Teamwork Graph or SecureFlow findings report `rate_limited`, `permission_denied`, `partial`, `error`, or non-empty `partialFailures`.                                                                                                                            |
| UI Kit (`ContextGraphView.jsx`, `jira-issue-panel.jsx`, `confluence-byline.jsx`) | `Spinner`, `PanelErrorBoundary`, `SectionMessage`, `EmptyState`, `Tabs`                                                                                                                  | Shows `Unable to load/refresh SecureFlow context` + **Retry** on rejected or malformed resolver payloads; renders separate warning/error banners for `missingContext`, `rate_limited`, `permission_denied`, `partial`/`error`, and `findingsState` errors (even when graph edges are empty); keeps **Configure Settings** reachable from `EmptyState`; wraps host panels in `PanelErrorBoundary`. |

## Configuration & Example Multi-Step Rovo Prompts

Optional configuration via Forge KVS (in-panel **Settings** tab) or Forge environment variables (`forge variables set`):

- `SECUREFLOW_API_URL`: HTTPS URL of your SecureFlow instance (e.g. `https://secure-flow-six.vercel.app`)
- `SECUREFLOW_API_TOKEN`: Personal API token (`sft_...`) with `findings:read`
- `TEAMWORK_GRAPH_QUERY_KEY`: Optional persisted Cypher `customQuery` key registered for your Atlassian site
- `SECUREFLOW_REPOSITORY_ID`: Optional SecureFlow repository filter ID

Example multi-step prompts in Rovo Chat:

1. _"Triage security findings for `SEC-42`, find linked Confluence security waivers or ADRs, and evaluate whether it is safe to release to production."_
2. _"Check `SEC-42`, preview a remediation checklist comment with the top blockers, then post it and assign follow-up to me with label `security-triaged`."_
3. _"Show all Jira issues, Confluence docs, and Teamwork Graph relationships connected to `payments-api`, and push the latest risk verdict to Teamwork Graph."_

## Validation & Deployment Commands

From the repository root:

```bash
# Validate manifest, schemas, scopes, and Rovo SKILL.md rules
node -e "import('@forge/manifest').then(async ({ validate }) => console.log(await validate(false, 'forge/SecureFlow/manifest.yml')))"

# Run unit, RBAC permission, schema, MCP, resilience, and UI Kit panel tests
npx vitest run tests/forge-teamwork-graph.test.ts tests/forge-rovo-agent.test.ts tests/forge-rovo-mcp.test.ts tests/forge-resilience.test.ts tests/forge-ui-panels.test.ts
```

When deploying to an Atlassian Cloud site:

```bash
cd forge/SecureFlow
npm install
npm run lint
forge deploy --non-interactive -e development
forge install --non-interactive --upgrade --site <your-site>.atlassian.net --product jira --environment development
```
