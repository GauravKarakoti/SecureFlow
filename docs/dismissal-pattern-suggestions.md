# Dismissal Pattern Signatures & Maintainer-Confirmed Suggestions (#3264)

Repeatedly dismissing the same false-positive pattern across different files or repositories causes alert fatigue. SecureFlow groups recurring dismissals by a deterministic similarity signature and suggests scoped, time-bounded suppression or severity-downgrade rules that **only take effect after a maintainer confirms**.

---

## Similarity Signature (`src/lib/triage/pattern-suggestions.ts`)

`computeDismissalSimilaritySignature()` computes a deterministic signature (`dpsig_<16-hex>`) from three components:

1. **Canonical rule key (`ruleKey`)**: Extracted from `ruleId`, `matchedSignatures`, `complianceTags` (`RULE:*`), `policyName`, `cwe`, or finding `type`.
2. **Normalized code shape (`codeShape`)**: Comments, string literals (`<STR>`), template expressions (`${EXPR}`), numeric/hex literals (`<NUM>`), and local `const`/`let`/`var` declaration names (`<VAR>`) are canonicalized and hashed (`codeShapeHash`) so semantically identical findings with renamed variables or distinct test tokens group together.
3. **Bounded path pattern (`pathPattern`)**: Normalizes paths into non-catch-all directory globs such as `tests/**/*.test.ts`, `fixtures/**/*.json`, or `src/services/**/*.ts` (root files remain exact filenames; broad wildcards like `*`, `**`, or `*.ts` are never produced).

---

## Configurable Threshold

Suggestions only appear once similar dismissals reach the configured threshold:

- **Default**: `DEFAULT_PATTERN_SUGGESTION_THRESHOLD = 3`
- **Environment override**: `SECUREFLOW_DISMISSAL_SUGGESTION_THRESHOLD` (`>= 2`)
- **`.secureflow.json`**:

```json
{
  "triage": {
    "suggestionThreshold": 3
  }
}
```

Or via `GET /api/triage/pattern-suggestions?threshold=4`.

---

## Maintainer Workflow & Safety Controls

- **Confirmation required**: Suggestions never auto-apply. Maintainers confirm or reject via `/admin/suppression-rules` or `POST /api/triage/pattern-suggestions` (`suppression_rules:manage` permission required).
- **Scoped & expiring rules**: Confirmation enforces `evaluateSuppressionScope()` (`src/lib/suppression-rules/scope-guard.ts`):
  - Catch-all globs (`*`, `**`, `**/*`) and empty `SELECTED` repository lists are rejected.
  - Bounded `expiresAt` is required on `CRITICAL` (`<= 30d`) and `HIGH` (`<= 90d`) rules (`MEDIUM <= 180d`, `LOW <= 365d`).
  - Applying either `"SUPPRESS"` or `"DOWNGRADE"` writes a `SuppressionRule` row plus an `AuditLog` (`DISMISSAL_PATTERN_SUGGESTION_APPROVE`).
- **Permanent rejection per signature**: Rejecting a suggestion writes an `AuditLog` entry (`DISMISSAL_PATTERN_SUGGESTION_REJECT`, `resource: <signature>`), preventing the same signature from reappearing in future suggestion queries.
