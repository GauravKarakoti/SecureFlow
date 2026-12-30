# Scan Performance & Memory Benchmarks (#3268)

SecureFlow runs a deterministic benchmark suite over a multi-ecosystem corpus of large synthetic and open-source-derived diffs to catch quadratic regexes (ReDoS), expensive parser changes, and excessive heap allocations before they reach production.

---

## Corpus Composition (`src/lib/rules/benchmark-corpus.ts`)

Every benchmark run executes against an identical, seeded corpus (`getScanBenchmarkCorpus()`), verified by a SHA-256 `corpusDigest`:

| Entry ID                       | Source        | File                                             |  Lines | Focus                                                              |
| ------------------------------ | ------------- | ------------------------------------------------ | -----: | ------------------------------------------------------------------ |
| `synthetic-ts-monorepo-api`    | `synthetic`   | `apps/api/src/generated/benchmark-routes.ts`     | ~1,684 | Multi-route Express/Next.js + Zod schemas & SQL templates          |
| `synthetic-python-etl-routers` | `synthetic`   | `services/etl/benchmark_handlers.py`             | ~1,447 | FastAPI endpoints & safe YAML parsing                              |
| `synthetic-k8s-deployments`    | `synthetic`   | `deploy/k8s/benchmark-workers.yaml`              | ~1,431 | Hardened multi-document Kubernetes manifests                       |
| `synthetic-regex-stress`       | `synthetic`   | `src/fixtures/benchmark-regex-stress.ts`         |   ~901 | Long identifiers, checksums, and nested URLs to stress regex rules |
| `oss-express-router`           | `open-source` | `packages/router/src/layer-match.ts`             |   ~588 | Express.js-style layer route normalization                         |
| `oss-fastapi-pagination`       | `open-source` | `services/gateway/dependencies.py`               |   ~371 | FastAPI-style typed pagination & scope validation                  |
| `oss-github-actions-matrix`    | `open-source` | `.github/workflows/benchmark-release-matrix.yml` |   ~366 | Multi-job release workflow with pinned SHAs                        |
| `oss-terraform-cloudwatch`     | `open-source` | `infra/modules/logging/main.tf`                  |   ~551 | Terraform CloudWatch infrastructure blocks                         |

---

## Determinism & Measurement Methodology (`src/lib/rules/scan-benchmark.ts`)

- **Seeded Corpus**: Generated fixtures use a deterministic Mulberry32 PRNG and fixed seeds (`corpusDigest` ensures both runs evaluate the exact same diff bytes).
- **Warmup + Median Statistics**: Each run executes **2 warmup iterations** followed by **5 measured iterations** using `node --expose-gc --import tsx` so V8 JIT compilation and garbage collection run consistently.
- **Per-Rule & Parser Instrumentation**: Measures median, p95, and max duration (ms), heap allocation delta (KB), and finding counts for `unified-diff-parser` (`parseUnifiedPatch` / `renderNumberedLines`) and every runner registered in `REGISTERED_RULE_RUNNERS`.
- **Per-File Breakdown**: Reports the slowest individual corpus files and slowest rules descending in both terminal/Markdown tables and optional `--json-out` reports.

---

## Documented CI Tolerances & Regression Gate

CI runs `npm run benchmark:scan:ci` (`tsx scripts/benchmark-scans.ts --check --check-baseline-policy`) and compares against [scripts/benchmarks/scan-benchmark-baseline.json](../scripts/benchmarks/scan-benchmark-baseline.json):

| Metric                         | Allowed Percentage Increase | Minimum Absolute Floor | Rationale                                                                                   |
| ------------------------------ | --------------------------: | ---------------------: | ------------------------------------------------------------------------------------------- |
| **Total Median Duration**      |                     `+100%` |              `+250 ms` | Allows shared CI runner CPU variance while blocking >= 2x scan slowdowns                    |
| **Per-Rule Median Duration**   |                     `+150%` |               `+60 ms` | Absorbs single GC pauses on fast (~15ms) rules while catching algorithmic/ReDoS regressions |
| **Scan Heap Allocation Delta** |                      `+60%` |               `+32 MB` | Ignores module-load baseline noise and catches unexpected memory retention spikes           |
| **Corpus Digest**              |                 Exact match |                    `0` | Prevents silent corpus edits from invalidating comparisons                                  |

A regression triggers only when **both** the percentage tolerance and minimum absolute floor are exceeded, or when `corpusDigest` mismatches.

---

## Updating the Baseline (Commit & Explanation Policy)

Updating `scripts/benchmarks/scan-benchmark-baseline.json` requires an explicit commit and documented reason:

```bash
npm run benchmark:scan:update -- --reason="Explain why the baseline changed (e.g., new rule added or parser optimized)"
```

Enforced checks (`--check-baseline-policy` and unit tests):

1. `updateReason` in `scripts/benchmarks/scan-benchmark-baseline.json` must be at least **15 characters** and must change whenever metrics or `corpusDigest` change.
2. When modifying `scripts/benchmarks/scan-benchmark-baseline.json` in a PR, the commit message or PR description must explicitly explain the baseline or benchmark change (checked automatically in CI).
