# Finding Risk Scoring & Risk-Ordered Prioritization (#3265)

SecureFlow computes a deterministic **0–100 contextual risk score** for every finding by combining its rule severity with deterministic context signals while keeping the finding's original `severity` visible across Check Runs, pull request comments, API responses, and the dashboard.

## Scoring Formula

\[
\text{riskScore} = \mathrm{clamp}\big(\text{SeverityBase} + \sum \Delta_{\text{signal}},\ 0,\ 100\big)
\]

### Base Severity Weights (`SEVERITY_BASE_SCORE`)

| Original Severity | Base Score |
| ----------------- | ---------: |
| `CRITICAL`        |       `80` |
| `HIGH`            |       `60` |
| `MEDIUM`          |       `40` |
| `LOW`             |       `20` |
| `NONE`            |        `0` |

Uninterpretable severity values fall back to `MEDIUM` (`40`). The original `severity` field on each finding is never overwritten or downgraded.

### Deterministic Context Signals (`RISK_SIGNAL_DELTAS`)

| Signal ID                 | Delta | Deterministic Detection Criteria                                                                                                                                                                                                                                                                                                                      |
| ------------------------- | ----: | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PUBLIC_ROUTE_EXPOSURE`   | `+15` | Non-test finding in an API/route/controller/handler file path (e.g. `app/api/`, `routes/`, `route.ts`, `views.py`, `urls.py`) or containing an HTTP route handler declaration (`router.post`, `app.get`, `export async function POST`, `@app.route`, `@public`, etc.), or flagged by a missing-auth route/WebSocket rule.                             |
| `MISSING_AUTH_MIDDLEWARE` | `+15` | Non-test finding flagged by an unauthenticated route/WebSocket rule (`SEC_ROUTE_MISSING_AUTH_*`, `SEC_WEBSOCKET_*`), or in an exposed route handler without recognizable authentication middleware/session guards (`requireAuth`, `authenticate`, `getServerSession`, `passport.authenticate`, `@login_required`, `Depends(get_current_user)`, etc.). |
| `AUTH_MIDDLEWARE_PRESENT` | `-10` | Authentication middleware, session guard, or dependency check is deterministically detected in the exposed route snippet or nearby changed file context.                                                                                                                                                                                              |
| `CHANGED_CODE_DEPENDENCY` | `+10` | Finding resides in a source helper imported by another changed file in the PR, or in a dependency manifest/lockfile package directly imported in changed source lines (`importLocationKind === "changed"`).                                                                                                                                           |
| `TEST_OR_EXAMPLE_PATH`    | `-25` | File path resides in tests, specs, mocks, fixtures, e2e suites, examples, samples, demos, docs, or benchmarks.                                                                                                                                                                                                                                        |

Example comparison for two `HIGH` findings (`base = 60`):

- **Unauthenticated public route** (`src/app/api/orders/route.ts`): `60 + 15 (public route) + 15 (no auth) = 90/100`
- **Test fixture** (`src/app/api/orders/__tests__/route.test.ts`): `60 - 25 (test/example path) = 35/100`

---

## Stable Ordering (`compareFindingsByRisk` / `sortFindingsByRisk`)

Findings in scans, Check Runs, and PR report comments are sorted by a total, locale-independent comparator:

1. `riskScore` **descending**
2. Original `severityRank` **ascending** (`CRITICAL` → `HIGH` → `MEDIUM` → `LOW` → `NONE`)
3. Non-shadow findings before shadow-mode policy findings
4. Normalized `fileLocation` **ascending** (UTF-16 code-point order)
5. `lineStart` **ascending** (unpositioned findings last)
6. `type` **ascending**, then `fingerprint` **ascending**, then original array index

---

## Gate Mode Configuration (`.secureflow.json`)

Policy gates default to **severity mode** (`"severity"`), preserving existing `blockOn` / `reviewOn` behavior. Repositories can opt into **risk-score mode** (`"risk_score"`) under `gate`:

```json
{
  "gate": {
    "mode": "risk_score",
    "blockScore": 80,
    "reviewScore": 50,
    "overrides": [{ "type": "Secret", "blockScore": 65 }],
    "paths": [{ "glob": "tests/**", "blockScore": "NONE", "reviewScore": "NONE" }]
  }
}
```

### Gate Options

- `gate.mode`: `"severity"` (default) or `"risk_score"`
- `gate.blockScore`: Minimum risk score (`0`–`100`) that returns `BLOCKED`, or `"NONE"` / `null` to disable blocking. Default in `risk_score` mode: `80`.
- `gate.reviewScore`: Minimum risk score (`0`–`100`) that returns `REVIEW REQUIRED`, or `"NONE"` / `null` to disable review gating. Default in `risk_score` mode: `50`.
- `gate.paths[]` & `gate.overrides[]`: Support per-path and per-type `blockScore` / `reviewScore` using the same precedence (`paths` → `overrides` → global).

---

## Where Score & Signals Appear

- **GitHub Check Runs** (`src/lib/scanner/check-run.ts`): Each finding summary line and inline annotation includes its `Risk <score>/100` badge and contributing signal deltas while keeping the original severity badge and annotation level.
- **Pull Request Summary Comments** (`src/lib/github/scan-report.ts`, `src/lib/scanner/scanEngine.ts`): Each finding card displays `**Risk Score:** <score>/100` alongside its itemized signal list and original severity heading.
- **API & Dashboard** (`src/app/api/findings`, `src/app/api/findings/[id]`, `src/app/dashboard/findings`): Exposes `riskScore` and `riskSignals` in API payloads and renders the score badge and contributing signals on list rows and finding detail pages.
