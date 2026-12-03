---
name: remediation-handoff
description: Performs security triage on a Jira ticket, posts a structured remediation checklist comment, and updates assignee, priority, or labels with RBAC verification.
allowed-tools: triage-security-context post-remediation-checklist assign-security-followup
license: Apache-2.0
---

# Remediation Handoff Skill

Use this skill when a user asks the agent to prepare, post, or assign security remediation follow-up actions on a specific Jira issue.

## Workflow

1. Always run `triage-security-context` first on the target Jira issue key (for example `SEC-42`) so the remediation checklist is grounded in live issue status and findings.
2. When posting a checklist or structured audit note, invoke `post-remediation-checklist` with `issueKey`, `summaryTitle`, newline-delimited `checklistItems`, and optional `severity`. Use `dryRun: true` when the user asks to preview before modifying Jira.
3. When assigning ownership, escalating priority, or tagging follow-up work, invoke `assign-security-followup` with `issueKey`, optional `assigneeAccountId` (`"self"` assigns to the invoking user), optional `priority`, and optional `addLabel`.
4. Respect user-scoped Jira permissions returned by each action; if `BROWSE_PROJECTS`, `ADD_COMMENTS`, `EDIT_ISSUES`, or `ASSIGN_ISSUES` is denied, explain the exact missing Jira project permission without retrying blind mutations.
