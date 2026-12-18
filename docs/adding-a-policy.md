# Adding a Built-In Policy

Built-in policies form SecureFlow's curated out-of-the-box security rule catalog. Every built-in policy is defined in TypeScript in a single authoritative registry, backed by a dedicated guidance document, seeded into PostgreSQL for the **Defense Strategy** dashboard (`/dashboard/policies`), and linked automatically in PR comments and Check Run guidance.

---

## Architecture Overview: Where Everything Lives

| Component                         | File / Location                                                                   | Role                                                                                                                                                                                                 |
| :-------------------------------- | :-------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Policy catalog registry**       | `src/lib/policies/built-in.ts`                                                    | Declares `BUILT_IN_POLICIES`, indexes names/IDs/condition keys in `POLICY_LOOKUP_MAP`, and maps fallback finding keywords in `resolvePolicyGuidance()`.                                              |
| **Guidance documentation**        | `docs/policies/<slug>.md`                                                         | Provides `# <Policy Name>`, `## Problem`, `## Example`, and `## Fix` sections linked by every finding's `helpUrl`.                                                                                   |
| **Database seed**                 | `prisma/seed.ts`                                                                  | Upserts/inserts `BUILT_IN_POLICIES` rows into `PolicyTemplate` via `npm run db:seed` (skipping duplicates).                                                                                          |
| **Dashboard (Defense Strategy)**  | `src/app/dashboard/policies/page.tsx`, `policy-card.tsx`, `test-policy-panel.tsx` | Displays seeded `PolicyTemplate` cards with per-user `UserPolicyToggle` state, severity overrides, `guidance`/`helpUrl`, built-in badge (`isBuiltInPolicyName`), and Test Policy Playground entries. |
| **Repository YAML / Scan Engine** | `src/lib/scanner/yaml-config.ts`, `src/lib/scanner/scanEngine.ts`                 | Resolves `.secureflow.yml` enable/disable/severity overrides against `BUILT_IN_POLICIES` and compiles active policies via `ArmorIQService.compileToArmorIQPolicy()`.                                 |
| **Catalog & regression tests**    | `src/lib/policies/built-in.test.ts`                                               | Asserts exact catalog count, valid `https://` `helpUrl`, non-empty `guidance`, presence/format of every `docs/policies/<slug>.md` file, and `resolvePolicyGuidance` lookups.                         |

---

## Worked Example: End-to-End Policy (`Block Insecure Cookie Flags`)

Follow these five steps to take a new built-in policy from definition to dashboard and tests. In this worked example we add a policy named **Block Insecure Cookie Flags**.

### Step 1: Register the Policy in `src/lib/policies/built-in.ts`

1. Add a new `BuiltInPolicyDefinition` object to `BUILT_IN_POLICIES` in `src/lib/policies/built-in.ts`:

```typescript
  {
    id: "block-insecure-cookie-flags",
    slug: "block-insecure-cookie-flags.md",
    name: "Block Insecure Cookie Flags",
    description:
      "Flags Set-Cookie headers or session cookie options missing HttpOnly, Secure, or SameSite attributes.",
    severity: "HIGH",
    action: "REVIEW REQUIRED",
    isDefault: false,
    rules: {
      conditions: [
        "config/cookie/missing_httponly",
        "config/cookie/missing_secure",
        "cookie/insecure",
      ],
    },
    helpUrl: `${GITHUB_DOCS_BASE_URL}/block-insecure-cookie-flags`,
    guidance:
      "Set httpOnly: true, secure: true (in production), and sameSite: 'lax' or 'strict' on session and authentication cookies.",
  },
```

Field guidelines:

- **`id` & `slug`**: Lowercase kebab-case (`<id>.md`). Must be unique across `BUILT_IN_POLICIES`.
- **`severity`**: One of `"CRITICAL" | "HIGH" | "MEDIUM" | "LOW"` (`CRITICAL`/`HIGH` affect blocking gates depending on `.secureflow.json`).
- **`action`**: Typically `"DENY"` for blocking violations (`CRITICAL` or clear RCE/secret leaks) or `"REVIEW REQUIRED"` for `HIGH`/`MEDIUM` findings.
- **`isDefault`**: Keep `false` for specialized/noisy policies so existing repositories are not unexpectedly broken; set `true` only for universal baseline rules.
- **`rules.conditions`**: Stable slash-delimited condition keys (`<domain>/<topic>/<rule>`) consumed by `ArmorIQService` and `getBuiltInPolicy`.
- **`helpUrl`**: Must start with `https://` and include the policy `id` (`validateCustomPolicyUrl` enforces HTTPS only).
- **`guidance`**: Concise one-sentence actionable remediation (>= 16 characters) displayed inline on PR comments and findings.

2. Add a fallback keyword matcher inside `resolvePolicyGuidance()` in `src/lib/policies/built-in.ts` so LLM findings that return a matching `type` (for example `INSECURE_COOKIE`) still resolve your `helpUrl` and `guidance`:

```typescript
normalized.includes("cookie") && policy.id === "block-insecure-cookie-flags";
```

### Step 2: Create the Policy Guidance Page (`docs/policies/<slug>.md`)

Create `docs/policies/block-insecure-cookie-flags.md`. Note that `src/lib/policies/built-in.test.ts` strictly enforces the exact heading layout (`# <Policy Name>`, `## Problem`, `## Example`, `## Fix`) with non-empty prose in each section:

````markdown
# Block Insecure Cookie Flags

## Problem

Issuing session or authentication cookies without `HttpOnly`, `Secure`, and `SameSite` flags exposes session identifiers to cross-site scripting (`document.cookie` theft), plaintext network sniffing, and cross-site request forgery (CSRF).

## Example

```typescript
// Vulnerable: cookie lacks HttpOnly, Secure, and SameSite flags
res.cookie("session_id", token, { maxAge: 86_400_000 });
```

## Fix

Configure explicit cookie hardening attributes on every authentication or session cookie:

```typescript
// Remediated: hardened cookie configuration
res.cookie("session_id", token, {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  maxAge: 86_400_000,
});
```
````

### Step 3: Update Catalog Tests & Add Unit Tests

1. Update the exact count assertion in `src/lib/policies/built-in.test.ts`:
   ```ts
   expect(BUILT_IN_POLICIES.length).toBe(25); // incremented from 24
   ```
2. Add a targeted test file using the [Copy-Paste Test Template](#copy-paste-test-template) below to verify metadata, guidance lookup, severity override behavior, and doc section formatting.
3. Run the policy tests:
   ```bash
   npx vitest run src/lib/policies/built-in.test.ts src/lib/policies/<policy-id>.test.ts
   ```

### Step 4: Seed & Verify How It Appears in the Dashboard

Run the database seed script (safe and idempotent via `skipDuplicates: true`):

```bash
npm run db:seed
```

Start the dashboard (`npm run dev`) and verify `/dashboard/policies` (**Defense Strategy**):

- **Policy Card (`PolicyCard`)**: Appears with your `name`, `description`, `severity` badge, `action` badge (`DENY` / `REVIEW REQUIRED`), built-in lock badge (`isBuiltInPolicyName` prevents deletion), `helpUrl` **Learn more** link, and `guidance` text.
- **Per-User Controls**: Verify the active switch (`UserPolicyToggle`, initialized to `isDefault`), per-user severity override selector (`resolveEffectivePolicySeverity`), and **Search & Category Filters** (`/dashboard/policies?category=...`).
- **Test Policy Playground (`TestPolicyPanel`)**: Select the new policy in the playground dropdown and test a sample vulnerable snippet (note: `page.tsx` also merges unseeded `BUILT_IN_POLICIES` into the playground automatically).
- **Findings & PR Comments**: Any finding matching the policy name, ID, condition key, or `resolvePolicyGuidance` fallback displays `[How to fix](<helpUrl>) — <guidance>` in PR summary comments and `/dashboard/findings/[id]`.

### Step 5: Optional Deterministic Rule Hook & YAML Support

If your policy can also be checked deterministically without an LLM call:

- Add a deterministic detector module under `src/lib/rules/` (for example following `src/lib/rules/cors-cookie-rules.ts` or `src/lib/rules/dependency-cve-rules.ts`) gated by `.secureflow.json` / user toggle state.
- Users can immediately enable, disable, or override your policy's severity in `.secureflow.yml` by policy `id`, `name`, or condition key because `resolveYamlPolicyOverrides` reads directly from `BUILT_IN_POLICIES`.

---

## Copy-Paste Test Template

Copy the snippet below into `src/lib/policies/<your-policy-id>.test.ts` (replacing the four `POLICY_*` constants with your new policy's values). It runs directly with `npx vitest run`:

```typescript
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  BUILT_IN_POLICIES,
  getBuiltInPolicy,
  isBuiltInPolicyName,
  resolvePolicyGuidance,
} from "./built-in";
import { resolveEffectivePolicySeverity } from "./severity-override";

// Replace these constants with your new policy's metadata before committing.
const POLICY_ID = "enforce-parameterized-queries";
const POLICY_NAME = "Enforce Parameterized Queries";
const POLICY_CONDITION = "db/raw_query/*";
const FINDING_TYPE_KEYWORD = "SQL_INJECTION";

describe(`Built-in Policy: ${POLICY_NAME}`, () => {
  it("is registered in BUILT_IN_POLICIES with valid metadata and HTTPS guidance link", () => {
    const policy = BUILT_IN_POLICIES.find((p) => p.id === POLICY_ID);
    expect(policy).toBeDefined();
    expect(policy!.name).toBe(POLICY_NAME);
    expect(policy!.description.trim().length).toBeGreaterThan(20);
    expect(["CRITICAL", "HIGH", "MEDIUM", "LOW"]).toContain(policy!.severity);
    expect(policy!.rules.conditions.length).toBeGreaterThan(0);
    expect(policy!.helpUrl).toMatch(/^https:\/\//);
    expect(policy!.helpUrl).toContain(policy!.id);
    expect(policy!.guidance.trim().length).toBeGreaterThan(15);
    expect(isBuiltInPolicyName(policy!.name)).toBe(true);
  });

  it("resolves via getBuiltInPolicy and resolvePolicyGuidance", () => {
    expect(getBuiltInPolicy(POLICY_ID)?.name).toBe(POLICY_NAME);
    expect(getBuiltInPolicy(POLICY_NAME)?.id).toBe(POLICY_ID);
    expect(getBuiltInPolicy(POLICY_CONDITION)?.id).toBe(POLICY_ID);

    const byType = resolvePolicyGuidance({ type: FINDING_TYPE_KEYWORD });
    expect(byType.policyName).toBe(POLICY_NAME);
    expect(byType.helpUrl).toMatch(/^https:\/\//);
    expect(byType.guidance).toBeTruthy();
  });

  it("supports per-user severity overrides in the Defense Strategy dashboard", () => {
    const policy = BUILT_IN_POLICIES.find((p) => p.id === POLICY_ID)!;
    expect(resolveEffectivePolicySeverity(policy.severity, null)).toBe(policy.severity);
    expect(resolveEffectivePolicySeverity(policy.severity, "CRITICAL")).toBe("CRITICAL");
  });

  it("has a complete markdown documentation page under docs/policies/", () => {
    const policy = BUILT_IN_POLICIES.find((p) => p.id === POLICY_ID)!;
    const docPath = path.resolve(process.cwd(), "docs/policies", policy.slug);
    expect(fs.existsSync(docPath)).toBe(true);

    const content = fs.readFileSync(docPath, "utf8");
    expect(content).toContain(`# ${policy.name}`);
    expect(content).toContain("## Problem");
    expect(content).toContain("## Example");
    expect(content).toContain("## Fix");
  });
});
```

---

## Pre-Merge Checklist

Verify every item below before opening your pull request (also referenced from [`CONTRIBUTING.md`](../CONTRIBUTING.md#adding-a-built-in-policy)):

- [ ] **Definition**: Policy entry added to `BUILT_IN_POLICIES` in `src/lib/policies/built-in.ts` with unique `id`, `slug`, `name`, `description`, `rules.conditions`, and appropriate `isDefault`.
- [ ] **Severity & Action**: Severity (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`) and `action` (`DENY` / `REVIEW REQUIRED`) match impact and false-positive risk.
- [ ] **Remediation Text**: Concise, actionable `guidance` (> 15 chars) and valid `https://` `helpUrl` containing `id`, plus keyword fallback in `resolvePolicyGuidance()`.
- [ ] **Docs Entry**: Created `docs/policies/<slug>.md` containing `# <Policy Name>`, `## Problem`, `## Example`, and `## Fix`.
- [ ] **Tests**: Added targeted Vitest tests using the copy-paste template, updated `BUILT_IN_POLICIES.length` assertion in `src/lib/policies/built-in.test.ts`, and verified all policy tests pass.
- [ ] **Seed & Dashboard Verification**: Verified `npm run db:seed` succeeds and the card renders cleanly on `/dashboard/policies` (toggle, severity override, playground, search/category filters).
- [ ] **Quality Checks**: Passed `npm run lint`, `npm run lint:docs-links`, and `npm run docs:check-links`.
