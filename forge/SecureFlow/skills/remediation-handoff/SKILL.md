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
2. When posting a checklist or structured audit note, invoke `post-remediation-checklist` with `issueKey`, `summaryTitle`, `checklistItems` (one step per line, or separated by semicolons; at most 4000 characters, and only the first 25 steps are used), and optional `severity` (`CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`). Use `dryRun: true` when the user asks to preview before modifying Jira.
3. When assigning ownership, escalating priority, or tagging follow-up work, invoke `assign-security-followup` with `issueKey`, optional `assigneeAccountId` (`"self"` assigns to the invoking user), optional `priority` (`Highest`, `High`, `Medium`, `Low`, or `Lowest`), and optional `addLabel` (1-64 characters with no spaces; letters, digits, and `.` `_` `:` `-` only). `dryRun: true` checks permissions without changing the issue.
4. Respect user-scoped Jira permissions returned by each action: `post-remediation-checklist` needs `BROWSE_PROJECTS` and `ADD_COMMENTS`, and `assign-security-followup` needs `BROWSE_PROJECTS` and `EDIT_ISSUES`, plus `ASSIGN_ISSUES` only when `assigneeAccountId` is given. If one is denied, explain the exact missing Jira project permission without retrying blind mutations.
