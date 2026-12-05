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

- **User-scoped execution (`api.asUser()`)**: Every Jira, Confluence, and Teamwork Graph query runs as the invoking user—strictly respecting product ACLs.
- **Pre-flight RBAC verification**: `triage-security-context`, `post-remediation-checklist`, and `assign-security-followup` query `/rest/api/3/mypermissions` before mutating Jira, and fail closed with exact missing permission names. Both write actions also support `dryRun: true` previews.
- **Rate Limits (`HTTP 429`)**: Parses `Retry-After` headers, applies bounded exponential backoff retries in Teamwork Graph queries, and surfaces `rate_limited` / `retryAfterSeconds` responses transparently.
- **Missing Permissions & Scope Degradation (`HTTP 401/403`, GraphQL `FORBIDDEN`)**: Identifies missing scopes (e.g. `read:graph:goal:atlassian`, `read:graph:deployment:external`, `read:graph:page:confluence`) and degrades partially so accessible Jira/finding context still renders.
- **No Fabricated Findings or Empty States**: When `SECUREFLOW_API_URL` is unset or a graph is empty, actions and UI Kit panels render an explicit unconfigured/empty guide rather than synthetic mock data.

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

# Run unit, RBAC permission, schema, MCP, and multi-step Rovo workflow tests
npx vitest run tests/forge-rovo-agent.test.ts
```

When deploying to an Atlassian Cloud site:

```bash
cd forge/SecureFlow
npm install
npm run lint
forge deploy --non-interactive -e development
forge install --non-interactive --upgrade --site <your-site>.atlassian.net --product jira --environment development
```
