# Offline Dependency Advisory Matching & Import Reachability (#3266)

SecureFlow matches dependencies extracted from manifests, lockfiles, and SBOMs against a locally mirrored OSV advisory dataset so pull request and offline scans can detect known CVEs without outbound network access—and immediately identify whether each vulnerable package is actually imported by the codebase.

---

## Versioned Local OSV Mirror (`src/data/advisories/osv-mirror.json`)

The local mirror stores normalized OSV advisories with explicit schema versioning and SHA-256 integrity verification:

- **Path**: `src/data/advisories/osv-mirror.json`
- **Fields**: `schemaVersion`, `datasetVersion`, `updatedAt`, `source` (`"osv.dev"`), `sha256` (computed over the canonically sorted `advisories` array), and `advisories` (`id`, `ecosystem`, `packageName`, `aliases`, `severity`, `summary`, `ranges`).
- **Ecosystems Covered**: `npm`, `PyPI`, `Go`, `crates.io` (`cargo`), `RubyGems` (`gem`), and `Maven`.

### Updating & Verifying the Mirror

Verify integrity offline at any time (returns non-zero exit status on SHA-256 mismatch):

```bash
npm run advisories:sync -- --verify
```

Refresh advisories from `api.osv.dev` (with `--dry-run`, `--ecosystem`, or `--packages`):

```bash
# Refresh all tracked packages in src/data/advisories/osv-mirror.json
npm run advisories:sync

# Preview updates for specific npm packages without modifying disk
npm run advisories:sync -- --ecosystem=npm --packages=lodash,axios --dry-run
```

Every update recomputes the canonical SHA-256 checksum and updates `datasetVersion` and `updatedAt`.

---

## Ecosystem Version Range Rules (`src/lib/sbom/ecosystem-version.ts`)

`compareEcosystemVersions()` and `isVersionInOsvRanges()` implement per-ecosystem version ordering instead of using one generic comparator across registries:

- **npm & crates.io (`SemVer 2.0.0`)**: Numeric `major.minor.patch`, build metadata (`+...`) ignored, numeric prerelease identifiers strictly lower than alphanumeric identifiers (`1.0.0-1 < 1.0.0-alpha < 1.0.0-beta < 1.0.0-rc.1 < 1.0.0`).
- **PyPI (`PEP 440` + `PEP 503` names)**: Epoch (`1!1.0.0 > 9.0.0`), `.devN` < `a`/`alpha` < `b`/`beta` < `c`/`rc` < final release < `.postN`, plus PEP 503 package name normalization (`PyYAML` = `pyyaml` = `py_yaml`).
- **Maven**: Numeric vs qualifier tokens ordered `alpha` < `beta` < `milestone` < `rc` < `snapshot` < `ga`/`final`/`release`/empty < `sp`, with trailing zero trimming (`1.0.0 == 1.0`).
- **RubyGems (`Gem::Version`)**: Trailing-zero segment trimming (`1.2.0 == 1.2`) and alphabetic prereleases sorting below numeric releases (`1.0.pre < 1.0`).
- **Go**: `v`-prefix stripping, `+incompatible` handling, chronological pseudo-version comparison (`v0.0.0-20230101... < v0.0.1`), and module-prefix subpath matching (`golang.org/x/crypto/ssh` matches `golang.org/x/crypto`).

---

## Finding Fields & Import Reachability (`src/lib/sbom/offline-advisory-matcher.ts`)

Every match from `matchDependenciesOffline()` / `runOfflineDependencyAdvisoryScan()` includes:

- `advisoryId` (CVE alias or primary OSV/GHSA ID)
- `affectedRange` (formatted interval, e.g. `>=0 <4.17.21` or `>=2.0-beta9 <=2.14.1`)
- `fixedVersion` (lowest patched release for the matching interval, or `null`)
- `isImported` (`true` when `scanSourceImports()` detects an import in changed or existing JS/TS, Python, Go, Rust, Ruby, or Java source files)
- `importLocationKind` (`"changed"` | `"existing"` | `"none"`) & `importedInFiles`

---

## Large Lockfile Performance Budget

- **Budget**: `DEFAULT_LOCKFILE_MATCH_BUDGET_MS = 1000` ms (`1` second) for parsing a large lockfile (`5,000+` packages), running O(1) hash-indexed advisory matching, and scanning source imports.
- Advisories are indexed once per dataset in a `WeakMap<dataset, Map<ecosystem:normalizedName, OfflineOsvAdvisory[]>>` so per-dependency lookup stays `O(1)` regardless of mirror size.
