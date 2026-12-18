# Blocking merges on critical findings

SecureFlow reports every scan as a GitHub Check Run named **`SecureFlow Scan`**:

| Policy decision   | Check conclusion  |
| ----------------- | ----------------- |
| `PASS`            | `success`         |
| `REVIEW REQUIRED` | `action_required` |
| `BLOCKED`         | `failure`         |

If a scan fails permanently (after all retries), SecureFlow also posts a
`failure` check under the same name, so a PR is never left looking unscanned.
The check output is a fixed message; internal error details are not shown.

## Make the check enforceable

GitHub only blocks a merge when the check is **required**. In the repository:

1. Settings -> Branches -> Branch protection rules -> Add rule (or edit the rule for your default branch).
2. Enable **Require status checks to pass before merging**.
3. Search for and select **`SecureFlow Scan`**.
4. Save.

After this, a PR with a critical finding (`BLOCKED`) cannot be merged until the
finding is fixed or triaged as a false positive / ignored.

## GitHub Merge Queue

If your repository uses GitHub Merge Queues:

1. Ensure the GitHub App is subscribed to the **`Merge group`** event (`merge_group`) with `Checks: Read & Write`, `Contents: Read`, and `Pull Requests: Read & Write` permissions.
2. In the branch protection rule or ruleset under **Require merge queue**, make **`SecureFlow Scan`** a required status check.
3. SecureFlow will automatically validate each temporary merge group ref (`checks_requested`), reusing previous PR scan results when diff content is unchanged or rescanning combined diffs, and report a completed check run on the merge group SHA so PRs merge smoothly.

> The check name is fixed in `src/lib/scanner/check-run.ts` (`SCAN_CHECK_NAME`).
> Renaming it would silently stop enforcement for repositories that required the old name.

## Request Changes Review Mode (Opt-in, Off by Default)

If your branch protection requires PR review approval before merging (or you want blocking visibility even when `SecureFlow Scan` is not yet configured as a required status check), you can enable **Request changes on CRITICAL findings** (`requestChangesOnCritical`).

- **Off by default**: SecureFlow never submits `REQUEST_CHANGES` reviews unless explicitly enabled per repository.
- **How to enable**:
  1. Toggle **Request changes on CRITICAL findings (PR Review)** for the repository in `/dashboard/settings`, or
  2. Set `requestChangesOnCritical: true` (or `gate.pullRequestReview`) in `.secureflow.json` on the repository's **base branch**:
     ```json
     {
       "gate": {
         "requestChangesOnCritical": true
       }
     }
     ```
- **Lifecycle (Create, Keep, Dismiss)**:
  - **Create**: When one or more `CRITICAL` findings are detected and SecureFlow does not already have an active `CHANGES_REQUESTED` review on the PR, SecureFlow submits a `REQUEST_CHANGES` review marked with `<!-- secureflow-review-marker -->`.
  - **Keep**: If a subsequent push still contains `CRITICAL` findings and SecureFlow already has an active `CHANGES_REQUESTED` review, SecureFlow keeps the existing review without posting duplicates.
  - **Dismiss**: Once all `CRITICAL` findings are resolved, suppressed, or overridden, SecureFlow automatically dismisses **only its own earlier `CHANGES_REQUESTED` review** (matching the SecureFlow marker and app identity). Reviews created by human maintainers are never modified or dismissed, and SecureFlow never submits `APPROVE` reviews.
- **Required GitHub App Permissions**:
  - `pull_requests: write` (`Pull requests: Read & Write`) — required to list reviews, submit `REQUEST_CHANGES` reviews, and dismiss SecureFlow's own earlier review once findings are resolved (`GET /pulls/{number}/reviews`, `POST /pulls/{number}/reviews`, `PUT /pulls/{number}/reviews/{review_id}/dismissals`).
