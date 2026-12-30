# Sandboxed Gate Expressions (`.secureflow.json`)

For teams that need conditional policy logic beyond static severity thresholds or path globs, `.secureflow.json` supports optional CEL-style `gate.expressions` rules.

## Example

```json
{
  "gate": {
    "blockOn": "CRITICAL",
    "reviewOn": "MEDIUM",
    "expressions": [
      {
        "name": "security-team-exemption",
        "action": "ALLOW",
        "expression": "path.startsWith(\"infra/\") && author in [\"sec-lead\", \"sec-bot\"]"
      },
      {
        "name": "infra-critical-unless-security-label",
        "action": "BLOCK",
        "expression": "severity == \"CRITICAL\" && path.startsWith(\"infra/\") && !(\"security-approved\" in labels)"
      }
    ]
  }
}
```

## Available Variables

Each expression is evaluated per active (non-unverified, non-shadow) finding against six read-only variables:

| Variable   | Type       | Description                                                       |
| ---------- | ---------- | ----------------------------------------------------------------- |
| `severity` | `string`   | Normalized severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `NONE`) |
| `rule`     | `string`   | Rule ID or finding type (e.g. `IAC_TF_OPEN_INGRESS`, `SECRET`)    |
| `path`     | `string`   | Normalized repository-relative path without line suffixes         |
| `author`   | `string`   | Pull request author GitHub login                                  |
| `labels`   | `string[]` | Labels currently applied to the pull request                      |
| `branch`   | `string`   | Pull request head branch name (falls back to base ref)            |

## Allowed Syntax & Helpers

- **Boolean operators:** `&&`, `||`, `!`, parentheses `(...)`
- **Comparisons:** `==`, `!=`, `<`, `<=`, `>`, `>=`
- **Membership:** `item in list` (works for arrays such as `labels` or literal lists `["a", "b"]`, and substring membership)
- **String & list methods:** `.startsWith(s)`, `.endsWith(s)`, `.contains(s)`, `.matchesGlob(pattern)`, `.size()`
- **Functions:** `size(x)`, `contains(haystack, needle)`, `severityAtLeast("HIGH")`

## Rule Actions & Precedence

Each rule sets an `action`:

- `BLOCK`: immediately marks the finding as `BLOCKED`
- `REVIEW`: marks the finding as `REVIEW REQUIRED`
- `ALLOW`: exempts the finding from subsequent expressions and severity threshold gates

Expressions are evaluated in declared order and the **first matching rule wins** for that finding. Findings that do not match any expression fall back to `gate.paths`, `gate.overrides`, `gate.blockOn`, and `gate.reviewOn`.

The GitHub Check Run includes a **Gate Evaluation** section stating which expression blocked, requested review for, or allowed the pull request.

## Sandbox Guarantees & Validation

Expressions never use `eval`, `new Function`, filesystem calls, network calls, or prototype traversal (`__proto__`, `constructor`, `prototype`, `process`, `require`, `fetch`, `fs`, `eval`, etc. are rejected during config parsing):

- **Max expression length:** `512` characters
- **Max tokens / AST nodes:** `128` tokens / `128` AST nodes
- **Max nesting depth:** `16`
- **Execution budget per evaluation:** `500` AST steps / `10 ms` timeout (runtime aborts fail safe to `REVIEW REQUIRED`)

Invalid expressions are reported when `.secureflow.json` is loaded with 1-based `line` and `column` coordinates in `gate.expressionErrors` and surfaced in the Check Run notice.
