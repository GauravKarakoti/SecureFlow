# SecureFlow Atlassian Forge App (Teamwork Graph Integration)

This Forge application (`forge/SecureFlow`) connects Atlassian Jira, Confluence, Rovo, and Atlassian Teamwork Graph with SecureFlow vulnerability and policy telemetry.

## Modules & Capabilities

- **Jira Issue Panel (`jira:issuePanel`, UI Kit `@forge/react`)**: Displays context-aware release/triage readiness verdicts, related Jira issues/blockers, Confluence decision documents, recent deployments/PR artifacts, organizational goals, contributors, and live SecureFlow findings directly inside Jira issues.
- **Confluence Byline Panel (`confluence:contentBylineItem`, UI Kit `@forge/react`)**: Surfaces connected Jira work items, space teams, deployment risks, and matching SecureFlow security findings directly alongside Confluence decision and architecture pages.
- **Teamwork Graph Connector (`graph:connector`, `@forge/teamwork-graph`)**: Maps SecureFlow findings and gate evaluations into `atlassian:remote-link`, `atlassian:deployment`, `atlassian:work-item`, and `atlassian:document` objects via `setObjects`.
- **Rovo Agent & MCP Tools (`rovo:agent`, `rovo:mcp`, `webtrigger`)**:
  - `triage-security-context`
  - `query-teamwork-context`
  - `push-teamwork-context`

## Graceful Error Handling

- **Rate Limits (`HTTP 429`)**: Parses `Retry-After` headers, applies bounded exponential backoff retries, and surfaces `rate_limited` / `retryAfterSeconds` banners when exhausted.
- **Missing Permissions (`HTTP 401/403`, missing `asUser()` context, GraphQL `FORBIDDEN`)**: Identifies missing scopes (e.g. `read:graph:goal:atlassian`, `read:graph:deployment:external`, `read:graph:page:confluence`) and degrades partially so readable Jira/finding context still renders cleanly.
- **Empty Graph States**: Renders an explicit empty-state guide rather than synthetic mock data.

## Configuration & Commands

Optional configuration via Forge KVS (in-panel **Settings** tab) or Forge environment variables (`forge variables set`):

- `SECUREFLOW_API_URL`: HTTPS URL of your SecureFlow instance (e.g. `https://secure-flow-six.vercel.app`)
- `SECUREFLOW_API_TOKEN`: Personal API token (`sft_...`) with `findings:read`
- `TEAMWORK_GRAPH_QUERY_KEY`: Optional persisted Cypher `customQuery` key registered for your Atlassian site
- `SECUREFLOW_REPOSITORY_ID`: Optional SecureFlow repository filter ID

```bash
# Validate manifest & lint Forge app
npm run lint

# Deploy & install (reinstall --upgrade after scope changes)
forge deploy --non-interactive -e development
forge install --non-interactive --upgrade --site <your-site>.atlassian.net --product jira --environment development
```
