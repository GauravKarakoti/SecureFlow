---
name: security-context-triage
description: Correlates Jira issues, security findings, and Confluence architecture decisions or runbooks to triage security context and guide remediation steps.
allowed-tools: triage-security-context correlate-confluence-decisions
license: Apache-2.0
---

# Security Context Triage Skill

Use this skill when a user asks to investigate or triage a repository, pull request, Jira issue key, or security policy concern.

## Workflow

1. Call `triage-security-context` with `target` (Jira key such as `SEC-42`, PR reference, or repository slug) and optional `severityFilter` (`CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`), which keeps only findings at or above that severity.
2. Inspect returned `permissionStatus`, `findingsCount`, `highestSeverity`, and `recommendedActions` to verify what data the invoking user is authorized to view.
3. Whenever architectural context, threat models, runbooks, or waiver approvals could affect prioritization, call `correlate-confluence-decisions` using the relevant `topic` (Jira summary keywords, a CWE or CVE, or a service name), an optional `spaceKey` to limit the search to one Confluence space (for example `SEC`), and an optional `limit` of 1 to 10 pages (default 5).
4. Synthesize findings, Jira blockers, and Confluence decisions into a grounded response that cites exact issue keys, Confluence page URLs, and observed scan counts without fabricating unverified findings.
