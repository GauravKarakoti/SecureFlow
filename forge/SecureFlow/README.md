# SecureFlow Assignable Rovo Agent (Atlassian Forge)

SecureFlow integrates with **Atlassian Rovo** (`rovo:agent`, `rovo:skill`, `action`, `rovo:mcp`, and `webtrigger`) so engineering and security teams can triage vulnerabilities, inspect Teamwork Graph context, evaluate release readiness, post remediation checklists, and assign security follow-ups directly from Rovo Chat or external MCP clients.

## Architecture & Modules

All modules live cleanly inside [`manifest.yml`](./manifest.yml) and execute with user-scoped OAuth credentials (`api.asUser()`):

| Module Type  | Key                         | Purpose                                                                                                                                         |
| ------------ | --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `rovo:agent` | `secureflow-security-agent` | Assignable Rovo Security & Release Readiness Agent with guided prompt, `followUpPrompt`, and conversation starters                              |
| `rovo:skill` | `security-context-triage`   | Reusable workflow skill pairing Jira issue/findings triage with Confluence ADR/runbook correlation (`skills/security-context-triage/SKILL.md`)  |
| `rovo:skill` | `teamwork-risk-assessment`  | Reusable workflow skill combining Teamwork Graph edge lookup with release-gate scoring (`skills/teamwork-risk-assessment/SKILL.md`)             |
| `rovo:skill` | `remediation-handoff`       | Reusable workflow skill chaining triage, RBAC-checked Jira checklist comments, and follow-up assignment (`skills/remediation-handoff/SKILL.md`) |
| `rovo:mcp`   | `secureflow-mcp-server`     | Managed Atlassian MCP exposure across all 6 actions                                                                                             |
| `webtrigger` | `secureflow-mcp-endpoint`   | Self-hosted JSON-RPC 2.0 MCP endpoint (`handleMcpRequest`) matching all `rovo:mcp` tools                                                        |

### Registered Rovo Actions

| Action Key                       | Verb     | Required Inputs                                                              | Jira / Confluence Permissions Checked                                          | Output Context          |
| -------------------------------- | -------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------ | ----------------------- |
| `triage-security-context`        | `GET`    | `target` (`severityFilter` optional)                                         | `BROWSE_PROJECTS`, Confluence search (`asUser`), optional `SECUREFLOW_API_URL` | `triage` (`OBJECT`)     |
| `query-teamwork-context`         | `GET`    | `entityRef` (`includeGraphRelations` optional)                               | Jira + Confluence + Teamwork Graph (`requestTeamworkGraph` / `requestGraph`)   | `context` (`OBJECT`)    |
| `correlate-confluence-decisions` | `GET`    | `topic` (`spaceKey`, `limit` optional)                                       | `read:confluence-content.summary`, `read:confluence-space.summary`             | `advisory` (`OBJECT`)   |
| `evaluate-release-readiness`     | `GET`    | `target` (`environment`, `maxAllowedSeverity` optional)                      | Multi-source Jira + Confluence + Teamwork Graph correlation                    | `readiness` (`OBJECT`)  |
| `post-remediation-checklist`     | `CREATE` | `issueKey`, `summaryTitle`, `checklistItems` (`severity`, `dryRun` optional) | Jira `/mypermissions` (`BROWSE_PROJECTS` + `ADD_COMMENTS`)                     | `comment` (`OBJECT`)    |
| `assign-security-followup`       | `UPDATE` | `issueKey` (`assigneeAccountId`, `priority`, `addLabel`, `dryRun` optional)  | Jira `/mypermissions` (`BROWSE_PROJECTS`, `EDIT_ISSUES`, `ASSIGN_ISSUES`)      | `assignment` (`OBJECT`) |

> [!NOTE]
> `rovo:agentConnector` in Forge (`@forge/manifest@13.x`) requires an external `endpoint` bound to a `remote:` HTTPS service for off-platform Agent2Agent (A2A) transports. Because SecureFlow executes natively inside Forge Functions (`nodejs24.x`) with Atlassian-managed `api.asUser()` authentication, this app uses native `rovo:agent` + `rovo:skill` + `action` + `rovo:mcp` modules without requiring an external remote server.

## Permissions & Security Model

- **User-scoped execution (`api.asUser()`)**: Every Jira, Confluence, and Teamwork Graph query runs as the invoking user—never bypassing project or page ACLs.
- **Pre-flight RBAC verification**: `triage-security-context`, `post-remediation-checklist`, and `assign-security-followup` query `/rest/api/3/mypermissions` before mutating Jira, and fail closed with exact missing permission names.
- **No fabricated findings**: When `SECUREFLOW_API_URL` is unset, actions explicitly report that the optional external scan feed is not configured and rely strictly on accessible Jira, Confluence, and Teamwork Graph data.
- **Dry-run support**: Both Jira write actions support `dryRun: true` so users or agents can validate permissions and preview Atlassian Document Format (ADF) payloads before writing.

### Optional Environment Variables (Forge Runtime)

| Variable               | Description                                                                                                                  |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `SECUREFLOW_API_URL`   | Optional HTTPS URL of a live SecureFlow dashboard backend to include `/api/findings?target=...` in triage & readiness checks |
| `SECUREFLOW_API_TOKEN` | Optional bearer token for authenticating requests to `SECUREFLOW_API_URL`                                                    |

## Example Multi-Step Rovo Chat Prompts

1. **Investigate + Correlate Decisions + Gate Release**:
   > _"Triage security findings for `SEC-42`, find linked Confluence security waivers or ADRs, and evaluate whether it is safe to release to production."_
   - Invokes `triage-security-context` -> `correlate-confluence-decisions` -> `evaluate-release-readiness`.
2. **Preview & Apply Remediation Follow-Up**:
   > _"Check `SEC-42`, preview a remediation checklist comment with the top blockers, then post it and assign follow-up to me with label `security-triaged`."_
   - Invokes `triage-security-context` -> `post-remediation-checklist` (`dryRun: true`) -> `post-remediation-checklist` (`dryRun: false`) -> `assign-security-followup` (`assigneeAccountId: "self"`, `addLabel: "security-triaged"`).
3. **Teamwork Graph Impact Analysis**:
   > _"Show all Jira issues, Confluence docs, and Teamwork Graph relationships connected to `payments-api`."_
   - Invokes `query-teamwork-context` (`entityRef: "payments-api"`, `includeGraphRelations: true`).

## Validation & Local Verification

From the repository root:

```bash
# Validate Forge manifest, schemas, scopes, and Rovo SKILL.md rules
node -e "import('@forge/manifest').then(async ({ validate }) => console.log(await validate(false, 'forge/SecureFlow/manifest.yml')))"

# Run unit, RBAC permission, schema, MCP, and multi-step Rovo workflow tests
npx vitest run tests/forge-rovo-agent.test.ts
```

When deploying to an Atlassian Cloud site with the Forge CLI:

```bash
cd forge/SecureFlow
npm install
forge lint
forge deploy
forge install --upgrade
```
