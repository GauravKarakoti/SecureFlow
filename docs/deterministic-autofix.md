# Deterministic Verified Autofix PRs (#3263)

SecureFlow supports opt-in mechanical codemods for well-defined findings that require no speculative heuristics. Autofixes **never run automatically** without explicit repository/rule opt-in and explicit maintainer confirmation, and every patch must pass a verification rescan on an isolated branch before any Pull Request is opened.

---

## Supported Codemods (`src/lib/remediation/autofix-codemods.ts`)

| Codemod ID                 | Target Findings                                                                                                    | Mechanical Fix                                                                                                                                 |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `AUTOFIX_COOKIE_FLAGS`     | Missing `httpOnly`, `secure`, or `sameSite` flags (`SEC_COOKIE_MISSING_*`, `CWE-1004`, `CWE-614`, `CWE-1275`)      | Sets `httpOnly: true`, `secure: true`, `sameSite: "lax"` (JS/TS Express & Python `set_cookie`)                                                 |
| `AUTOFIX_TLS_VERIFICATION` | Disabled TLS validation (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED = '0'`, Python `verify=False`) | Sets `rejectUnauthorized: true`, `NODE_TLS_REJECT_UNAUTHORIZED = "1"`, or `verify=True`                                                        |
| `AUTOFIX_EVAL_JSON_PARSE`  | Unambiguous JSON/data `eval(...)` invocations (`SEC_JS_EVAL_USAGE`, `CWE-95`)                                      | Replaces `eval('(' + x + ')')` / `eval(x)` with `JSON.parse(x)` (JS/TS) or `ast.literal_eval(x)` (Python); refuses complex dynamic expressions |

---

## Opt-In Configuration (`.secureflow.json`)

Autofix defaults strictly to **disabled** both per repository and per rule (`enabled: false`, `enabledRules: []`). To allow autofix for specific codemods in a repository:

```json
{
  "autofix": {
    "enabled": true,
    "enabledRules": ["AUTOFIX_COOKIE_FLAGS", "AUTOFIX_TLS_VERIFICATION"],
    "labels": ["security", "secureflow-autofix"]
  }
}
```

Or using rule boolean flags under `autofix.rules`:

```json
{
  "autofix": {
    "enabled": true,
    "rules": {
      "AUTOFIX_COOKIE_FLAGS": true,
      "AUTOFIX_EVAL_JSON_PARSE": false
    }
  }
}
```

---

## Verification, Branch Cleanup & Dashboard Reporting

Triggered explicitly via the Finding Detail dashboard (`AutofixCard`) or `POST /api/findings/:id/autofix` with `{ "approved": true }` (`findings:remediate` permission required):

1. Creates an isolated branch `secureflow/autofix-<id>-<hash>` with the scoped patch commit (`src/**` only, verified via `verifyUnifiedPatchSafety`).
2. Reads the patched file back from the branch and runs `verifyAutofixResolution()`:
   - Target finding must **disappear** completely.
   - **Zero new findings** may appear on the patched code.
3. **Pass path**: Opens a PR labeled `["security", "secureflow-autofix"]` (or custom `autofix.labels`) linking back to `/dashboard/findings/<id>`, and logs `AUTOFIX_PR_CREATED`.
4. **Failure path**: Immediately calls `git.deleteRef` to delete the temporary branch so no stale branch remains, marks `RemediationPatch` as `AUTOFIX_FAILED`, and writes `AUTOFIX_PR_FAILED` to `AuditLog` so the failure reason and branch cleanup status appear in the Finding Detail dashboard.
