# Monorepo Per-Package Configuration & Check Runs (#3262)

In monorepos with independent services or packages, repositories can place `.secureflow.json` files inside subdirectories (for example `packages/payments/.secureflow.json` or `services/web/.secureflow.json`). SecureFlow resolves the nearest configuration for each changed file, merges inherited defaults under deterministic precedence, and reports one GitHub Check Run per changed package.

---

## Resolution & Precedence Order (`src/lib/scanner/monorepo-config.ts`)

For every changed file in a pull request, SecureFlow walks ancestor directories on the **base branch** from deepest (nearest to the changed file) up to repository root:

1. Nearest `<dir>/.secureflow.json` (highest `.secureflow.json` precedence)
2. Intermediate ancestor `.secureflow.json` directories
3. Repository root `.secureflow.json`
4. Built-in `DEFAULT_GATE_CONFIG` (`blockOn: "CRITICAL"`, `reviewOn: "MEDIUM"`)

Finally, locked installation-wide settings (`buildEffectiveGateConfig`) apply on top so locked organization guardrails cannot be weakened by a package config.

### Merge Semantics

- **Scalar keys** (`gate.blockOn`, `gate.reviewOn`, `confidence.*`, `rules.disabled`): Only keys explicitly declared in a child `.secureflow.json` override parent/root values; omitted keys inherit from ancestors.
- **List rules** (`gate.paths`, `gate.overrides`, `policyScopes`): Child entries are prepended ahead of parent entries so package-specific path/type overrides match first.
- **Safe failure**: Missing `.secureflow.json` files (404) are skipped silently; malformed JSON falls back to the parent/repository configuration without failing the scan.

---

## Per-Package Check Runs

- When at least one changed file resolves to a nested non-root `.secureflow.json`:
  - Changed files and findings are partitioned by package group.
  - Each changed package receives its own GitHub Check Run named `SecureFlow Scan (<package>)` (using `packageName` / `name` from the package's `.secureflow.json` when provided, or its directory path such as `packages/payments`; root-level files group into `SecureFlow Scan (root)`).
  - Each package evaluates its own findings against its effective merged gate config (`conclusion`: `failure`, `action_required`, or `success`).
  - **Packages with zero changed files produce no Check Run.**
- When no nested `.secureflow.json` applies to any changed file, SecureFlow posts the standard single `"SecureFlow Scan"` Check Run.
