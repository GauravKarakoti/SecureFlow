# Severity Levels & PR Check Conclusions

SecureFlow classifies every security finding into one of four canonical severity tiers (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) plus `NONE` for clean or benign results. Your severity tier, policy configuration, and scan completeness determine both the **policy verdict** and the **`SecureFlow Scan` GitHub Check Run conclusion**.

---

## 1. Severity Definitions & Concrete Examples

| Severity       | Priority Badge | Definition                                                                                                                                        | Concrete Examples                                                                                                                                                                                                                                                       |
| -------------- | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`CRITICAL`** | 🔴 Critical    | Directly exploitable vulnerability or live credential exposure allowing immediate compromise, remote code execution, or unauthorized data access. | Hardcoded AWS access key (`AKIA...`), GitHub PAT (`ghp_...`), RSA private key in source; SQL string interpolation in an unauthenticated endpoint; `eval()` on unsanitized request input.                                                                                |
| **`HIGH`**     | 🟠 High        | Serious security flaw with significant blast radius or straightforward exploitation, typically requiring authentication or specific code paths.   | Missing role/tenant authorization check on an admin or repository API route; Server-Side Request Forgery (SSRF) reaching internal cloud metadata IPs; stored XSS via unsanitized `dangerouslySetInnerHTML`; webhook endpoint skipping HMAC signature verification.      |
| **`MEDIUM`**   | 🟡 Medium      | Defense-in-depth weakness, moderate risk, or context-dependent exposure that warrants reviewer inspection before merge.                           | Missing CSRF origin verification on a state-changing endpoint; overly permissive CORS header (`*` with credentials); non-cryptographic `Math.random()` used for security tokens; `console.log(process.env.DB_PASSWORD)` logging environment-derived secret identifiers. |
| **`LOW`**      | 🔵 Low         | Minor security hygiene improvement or informational hardening note with low direct exploitability.                                                | Verbose internal error details returned in non-critical logs; missing security-related code comments or minor configuration hardening suggestions (`INFO`, `NOTE`, `MINOR`, `NOTICE`).                                                                                  |
| **`NONE`**     | ⚪ None        | Explicit clean signal indicating no actionable risk was found.                                                                                    | Clean file scan or suppressed/benign match marked explicitly as clean.                                                                                                                                                                                                  |

### Normalized Severity Aliases

Canonical parsing (`src/lib/severity.ts`) normalizes aliases from LLM outputs, SARIF reports, and issue-tracker scales so policy thresholds evaluate consistently:

- **Mapped to `CRITICAL`**: `CRIT`, `CRITICALS`, `SEVERE`, `BLOCKER`, `FATAL`, `SEV0`, `SEV1`, `P0`, `P1`
- **Mapped to `HIGH`**: `ERROR`, `MAJOR`, `SEV2`, `P2`
- **Mapped to `MEDIUM`**: `WARNING`, `WARN`, `MODERATE`, `SEV3`, `P3`
- **Mapped to `LOW`**: `NOTE`, `INFO`, `INFORMATIONAL`, `NOTICE`, `MINOR`, `TRIVIAL`, `NEGLIGIBLE`, `SEV4`, `P4`
- **Mapped to `NONE`**: `CLEAN`

Unrecognized or unparseable severity values always route to `REVIEW REQUIRED` (`action_required`) so a malformed model response never silently merges unreviewed.

---

## 2. How GitHub Check Run Conclusions Are Decided

Every scan updates a GitHub Check Run named **`SecureFlow Scan`**. Its `conclusion` determines whether GitHub branch protection permits merging:

| Policy Verdict                      | Check Run `conclusion` | Causes Failed PR Check?                | When It Happens (Default Gate)                                                                                                                                                                                                                |
| ----------------------------------- | ---------------------- | -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`BLOCKED`**                       | **`failure`**          | **Yes — Fails & blocks merge**         | At least one active (non-suppressed, non-baseline) finding has severity **`CRITICAL`** (or any severity `>= gate.blockOn` when customized in `.secureflow.json`), or a scan fails permanently after all retries.                              |
| **`REVIEW REQUIRED`**               | **`action_required`**  | **Attention required (non-`failure`)** | No finding hits `blockOn` (`CRITICAL`), and at least one active finding has severity **`HIGH`** or **`MEDIUM`** (i.e., `>= gate.reviewOn`, default `MEDIUM`), or a finding severity cannot be parsed.                                         |
| **`PASS`**                          | **`success`**          | **No — Passes**                        | Zero findings detected, all findings are **`LOW`** or **`NONE`** (below `reviewOn`), all blocking/review findings are suppressed/dismissed, or an active emergency gate override is in effect.                                                |
| **`SKIPPED` / Partial / Cancelled** | **`neutral`**          | **No (non-blocking notice)**           | Scan skipped because all PR files matched zero-scan ignore rules (e.g. docs-only PR), cancelled because a newer push superseded it, or incomplete because the PR exceeded GitHub's 3,000-file API limit (**never** misreported as `success`). |

### Summary: Which Levels Cause a Failed Check Run?

- **Default configuration** (`blockOn: "CRITICAL"`, `reviewOn: "MEDIUM"`):
  - **`CRITICAL`** -> **`failure`** (blocks PR merge when `SecureFlow Scan` is a required check).
  - **`HIGH` & `MEDIUM`** -> **`action_required`** (requests review without a hard `failure`).
  - **`LOW` & `NONE`** -> **`success`** (advisory only).
- **Custom `.secureflow.json` gate**: Setting `"blockOn": "HIGH"` causes both **`CRITICAL`** and **`HIGH`** findings to emit **`failure`**. You can also set type-specific (`SECRET`, `VULNERABILITY`, `MISCONFIG`) or path-scoped overrides (`gate.paths`). See [Configurable Pull-Request Gate](./gate-configuration) and [Blocking Merges on Critical Findings](./block-merge-on-critical).

### Inline Check Run Annotation Levels

When SecureFlow posts file/line annotations on the Check Run (`mapSeverityToAnnotationLevel` in `src/lib/scanner/check-run.ts`):

- **`CRITICAL`, `HIGH`** -> `failure` annotation
- **`MEDIUM`** -> `warning` annotation
- **`LOW`, `NONE`** -> `notice` annotation
