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
2. Call `evaluate-release-readiness` with `target`, optional `environment` (`production`, `staging`, `preview`, or `development`; defaults to `production`), and optional `maxAllowedSeverity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) to compute a grounded `verdict` (`PASS`, `REVIEW`, or `BLOCKED`) and `riskScore`. Findings and open Jira issues at or above `maxAllowedSeverity` block readiness, and when it is omitted the threshold is `HIGH` for `production` and `CRITICAL` for every other environment.
3. Present concrete `blockingFactors`, linked Jira issues, and Confluence verification pages so engineering and security reviewers have an auditable readiness summary.
