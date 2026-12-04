---
name: teamwork-risk-assessment
description: Queries Atlassian Teamwork Graph relationships across Jira, Confluence, pull requests, and deployments to evaluate release readiness and delivery risk.
allowed-tools: query-teamwork-context evaluate-release-readiness
license: Apache-2.0
---

# Teamwork Risk Assessment Skill

Use this skill when a user asks whether a change, pull request, Jira issue, or service is safe to deploy or how work items relate across Atlassian tools.

## Workflow

1. Call `query-teamwork-context` with `entityRef` (Jira key, Confluence reference, or repository/service identifier) and `includeGraphRelations: true` to inspect linked Jira issues, Confluence pages, and Teamwork Graph edges.
2. Call `evaluate-release-readiness` with `target`, optional `environment` (`production`, `staging`, `preview`), and optional `maxAllowedSeverity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) to compute a grounded `verdict` (`PASS`, `REVIEW`, or `BLOCKED`) and `riskScore`.
3. Present concrete `blockingFactors`, linked Jira issues, and Confluence verification pages so engineering and security reviewers have an auditable readiness summary.
