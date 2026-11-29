---
"secureflow": minor
"secureflow-cli": minor
---

feat(rules): scan CI workflows by default and add security rules for actions, triggers, and permissions (#2002)

- Enable default scanning for workflow files located under `.github/workflows/`, `workflows/`, and `.workflows/`.
- Add security rule for actions not pinned to an immutable full 40-character commit SHA (mutable tags/branches).
- Add security rule for `pull_request_target` combined with checking out the untrusted PR head.
- Add security rule for missing or overly broad (`write-all`) permissions.
- Add security rule for script injection via untrusted `${{ github.event.* }}` context expressions inside `run:` steps.
- Provide deterministic line numbers, severity levels, explanations, and actionable example fixes for every rule.
- Include comprehensive vulnerable and safe test fixtures for each rule.
