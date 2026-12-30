# secureflow-cli

## 4.7.0

### Minor Changes

- 2bfbedf: Add inter-procedural taint-sink path propagation and sanitizer-bypass detector, wired into `src/lib/armor/taint-precheck.ts` and `src/lib/armor/taint-flow-scorer.ts`.
- 62059fa: Add Ed25519/HMAC intent-envelope signing, nonce entropy validation, clock-skew bounds, and composite nonce replay enforcement in `src/lib/armor/intent-signing.ts` and `src/lib/armor/intent-verifier.ts`.
- 05fa3c6: Add SAML/OIDC SSO assertion clock-skew verifier and sliding idle/absolute session ceiling guard, wired into `src/lib/auth/sso.ts` and `src/lib/auth/idle-timeout.ts`.
- 62f894d: feat(core): add collision-free operator codename normalizer and profanity/reserved-handle guard
- 8346eda: Add CIDR-aware webhook IP allowlist safety validator and HTTP-date/header-aware secondary rate-limit governor, wired into `src/lib/github/webhook-ip-allowlist.ts` and `src/lib/github/throttling.ts`.
- af9a027: feat(notifications): add severity-routed alert-dedup coalescer and multi-channel digest formatter
- c92ccbc: feat(ops): add graceful-shutdown phase coordinator and in-flight worker drain barrier
- 87c457b: Add scan-stage p95/p99 latency regression detector and damped adaptive stage-budget tuner, wired into `src/lib/scans/stage-timings.ts` and `src/lib/scans/telemetry.ts`.
- e921294: Add shadow-mode policy-pack blast simulator and false-positive effectiveness scorer, wired into `src/lib/policies/pack-impact-simulator.ts` and `src/lib/policies/effectiveness.ts`.
- 7b835e2: Add superseded-PR batch coalescer and stalled-worker priority-aging sweep guard, wired into `src/lib/queue/job-coalescer.ts` and `src/lib/queue/priority-watchdog.ts`.
- 0497283: Add deterministic SARIF v2.1.0 URI/fingerprint normalizer and CycloneDX 1.5 VEX justification validator, wired into `src/lib/compliance/sarif-exporter.ts` and `src/lib/compliance/cyclonedx-vex-exporter.ts`.
- f8fa66c: Add lockfile SHA-512 SRI integrity auditor and copyleft SPDX supply-chain gate, wired into `src/lib/sbom/lockfile-integrity.ts` and `src/lib/sbom/spdx-license-policy.ts`.
- 376a50c: Add minified-bundle delimiter line slicer and AST-balanced hunk token-packer, wired into `src/lib/scanner/long-line-guard.ts` and `src/lib/scanner/token-packer.ts`.
- fdf84d8: feat(scans): add deterministic scan-cache invalidation matrix and comparison diff-drift guard
- d273ea6: feat(security): add strict CSP nonce-directive builder and double-submit CSRF Origin-bound verifier
- 9bafa94: feat(security): add envelope-encrypted finding-payload key-rotation and AEAD tag verifier
- 04f4908: feat(security): add STIX/IOC threat-feed staleness circuit-breaker and indicator-confidence scorer
- b9cd2a8: Add SVG-injection-safe OpenGraph heist-card markup renderer and font binary/fallback verifier, wired into `src/lib/og/heist-card.ts` and `src/lib/og/fonts.ts`.
- ff49792: Add HTTP-status DLQ failure classifier and deterministic jittered exponential-backoff schedule verifier, wired into `src/lib/webhooks/dlq-classifier.ts` and `src/lib/webhooks/outbound-backoff-verifier.ts`.

## 4.6.0

### Minor Changes

- d8d5be4: feat(api): add HMAC-signed keyset-cursor tamper verifier and pagination boundary clamp
- 8b775d6: feat(db): add connection-pool saturation circuit-guard and backup checksum-manifest verifier
- b0a9b32: feat(digest): add timezone-aware quiet-window dispatcher and severity-weighted digest bundler
- 3d889af: feat(emergency-intake): add multi-signal advisory confidence calibrator and PII-redacted intake sanitizer
- 8a43d4d: feat(findings): add rotation-urgency SLA decay scorer and secret-history rewrite verifier
- 4da22ce: feat(integrations): add provider circuit-breaker half-open prober and chat-payload length-guard
- bdf9c69: feat(observability): add Prometheus label-cardinality capper and SLI error-budget burn-rate guard
- c757ca6: feat(repositories): add CODEOWNERS pattern-specificity router and security-grade regression alerter
- 336e994: feat(telemetry): add W3C traceparent context propagator and sampling-budget span guard

## 4.5.0

### Minor Changes

- 48e573c: feat(audit): add tamper-evident Merkle checkpoint inclusion-proof verifier and sequence-gap auditor
- a9d0bf8: feat(github): add check-run annotation batch-splitter and sticky-comment markdown sanitizer
- 377292c: feat(policies): add cyclic policy-dependency detector and deterministic override-precedence resolver
- c73a92f: feat(privacy): add GDPR session-anomaly fingerprint verifier and cascade-revocation proof generator
- 551e7eb: feat(retention): add legal-hold lock-precedence guard and cryptographic purge-receipt verifier
- 52314bc: feat(rules): add bounded-step ReDoS regex-complexity guard and rule-disable conflict auditor
- 28a7f54: feat(scanner): add deterministic cross-pass finding-dedup merger and breakglass-override auditor
- 24ea56f: feat(security): add strict config-consistency schema guard and SSRF-safe outbound URL validator
- 6b15aa2: feat(suppression-rules): add time-bounded pragma expiry-reaper and wildcard blast-cap guard
- 0056d7d: feat(triage): add dual-approval transition state-machine and dismissal-expiry SLA re-opener

## 4.4.0

### Minor Changes

- cbda329: feat(admin): add tenant-scoped admin audit-filter cache invalidator and privilege-mutation guard
- eb227db: feat(analytics): add bounded Heist transmission-cache tracker and cooldown-coalesced leaderboard delta broadcaster
- f404781: feat(api): add strong If-Match ETag precondition guard and Vary-header cache-key normalizer
- 448d87f: feat(armor): add deterministic canary-token leakage tripwire and LLM prompt-exfiltration guard
- 6313dad: feat(auth): add cryptographic API-token scope-attenuation and delegation-chain depth verifier
- 30381a1: feat(baseline): add fingerprint-stable baseline drift isolator and promotion-quorum guard
- 30bdce2: feat(compliance): add cross-framework control-evidence freshness verifier and SARIF/VEX provenance linker
- 023d694: feat(dashboard): add severity-bucketed finding-counts invariant verifier and drift reconciler
- 2826150: feat(i18n): add HTML-escaped message interpolation sanitizer and multi-locale parity auditor
- f972c99: feat(idempotency): add payload-digest conflict detector and lease-fenced concurrent replay guard
- cbb0ec1: feat(incident): add deterministic blast-radius graph aggregator and SLA-breach escalation router
- bb79309: feat(limits): add risk-weighted multi-tier LLM token-budget allocator and truncation planner
- 1a352eb: feat(notifications): add SMTP/email transport failover router and bounce-suppression list guard
- 4b5da98: feat(patch): add AST-boundary multi-hunk conflict verifier and path-traversal rollback guard
- 128dcd2: feat(queue): add tenant-fair weighted round-robin scheduler and DLQ poison-pill quarantine guard
- ecb0725: feat(rate-limit): add sliding-window burst smoother and per-route dynamic penalty multiplier
- 552fd74: feat(reports): add HMAC shareable-report token strict scope/resource verifier and PDF/HTML export size guard
- 390642d: feat(sbom): add transitive dependency cycle-safe reachability graph and typosquatting Levenshtein guard
- a0221b0: feat(ui): add SSE replay-buffer sequence resume resync guard and backpressure-aware stream multiplexer
- d87e91c: feat(webhooks): add dual-secret zero-downtime HMAC rotation verifier and anti-replay nonce window guard

## 4.3.0

### Minor Changes

- 16c2e03: feat(actions): add saved-view filter sanitizer and bulk triage two-person approval quorum guard
- d3c4eca: feat(api): add HMAC-SHA256 pagination cursor tamper guard and RFC 8594 deprecation header helper
- fc70235: feat(config): add zero-retention policy consistency validator and OpenAPI route-coverage drift guard
- 5eff6a8: feat(digest): add cross-branch digest deduplicator and quiet-day suppression planner
- 7a14754: feat(observability): add Prometheus label cardinality-cap guard and graceful shutdown drain-readiness probe
- 2f91fab: feat(repositories): add repository security-grade regression alerter and weekly trend-velocity analyzer
- cb9b347: feat(rules): add deterministic rule-execution budget tracker and disable-override conflict auditor
- 8afe2db: feat(scans): add incremental scan-cache invalidation matrix and cross-scan delta classifier
- d0198b3: feat(security): add multi-provider webhook key-rotation grace window and replay-nonce bucket saturation monitor
- c292da5: feat(webhooks): add outbound webhook dead-letter backoff planner and round-trip signature verifier

### Patch Changes

- 37d30fa: Clarify the local stdio MCP server input-filtering contract: remove unused HMAC proof generation and the `ARMORIQ_PROOF_SIGNING_KEY` requirement, remove unsupported `intentToken` fields from tool schemas, and explicitly reject `intentToken` arguments with an actionable error.

## 4.2.0

### Minor Changes

- 0f88367: feat(auth): add hierarchical RBAC permission attenuator and time-boxed delegation validator
- a72f7ef: feat(db): add backup-manifest SHA-256 checksum verifier and pool saturation headroom guard
- 38c987b: feat(findings): add secret-rotation urgency scorer and auto-resolve reappearance reconciler
- d738528: feat(github): add severity-prioritized check-run annotation budgeter and CODEOWNERS security-reviewer router
- b98fbf8: feat(idempotency): add canonical request-fingerprint replay and conflict classifier
- 38a1344: feat(incident): add cross-repo blast-radius correlator and automatic SEV1 severity-upgrade trigger
- d2bcc72: feat(integrations): add per-provider chat-alert circuit-breaker and pre-flight payload validator
- e972f58: feat(privacy): add GDPR export-manifest completeness checker and session-anomaly auto-revoker
- a112c08: feat(queue): add fair-share tenant scan coalescer and DLQ poison-pill quarantine classifier

## 4.1.1

### Patch Changes

- Updates

## 4.1.0

### Minor Changes

- e3fa439: Track active user session metadata (`createdAt`, `lastSeenAt`, approximate `userAgent`, masked `/24` or `/48` `ipPrefix`), enforce immediate session revocation checks on subsequent requests in `src/auth.ts`, and add active session management UI + `/api/settings/sessions` endpoints with Revoke and Sign out everywhere actions (#2729).
- bb82009: Add per-organization Enterprise SSO support for SAML 2.0 and OIDC (such as Okta and Microsoft Entra ID), including IdP group-to-dashboard role mapping, signature and audience validation with audit logging for both sign-ins and rejections, admin configuration and connection testing in dashboard settings, and GitHub OAuth fallback preservation (#2834).
- b513d81: Record one-way hashed security events for rejected GitHub webhook signatures without storing payload content, rate limit event writes to prevent DB flooding, trigger configurable threshold probing alerts, and display rejection counts and events on `/admin/security` (#2730).

### Patch Changes

- e2f9d81: feat(landing): link the Homebrew tap, the VS Code extension (Open VSX) and the extensions releases page from the landing page navbar (#2948)

## 4.0.0

### Major Changes

- 55f7017: Support `secureflow-ignore RULE_ID reason="..." until=YYYY-MM-DD` inline suppressions for JS/TS and Python comments, enforce required reasons and expiry dates, and include active and rejected suppressions in CLI/PR summaries and audit logs (#2923).

### Minor Changes

- 8fd193d: feat(baseline): add branch-scoped baseline snapshot promotion guard and drift-threshold evaluator
- 029890f: feat(compliance): add cross-framework control-coverage gap analyzer and deterministic audit-evidence manifest
- 82a8dea: Extend framework detection and deterministic SSRF, Open Redirect, and CORS/Cookie security rules to Java (Spring / Servlet) and Go (`net/http`, Gin, Echo, Fiber, Chi), and update `secureflow explain` rule listings and documentation with Java and Go coverage.
- 2bf6c32: feat(patch): add multi-hunk overlap detector and SHA-256 dry-run rollback verifier
- 7e2b845: feat(policies): add policy pack dry-run impact simulator and regression diff reporter
- 795f614: feat(retention): add legal-hold-aware staged purge planner and cryptographic SHA-256 purge receipt
- 674ed40: feat(sbom): add transitive dependency reachability and exploitability-weighted package risk aggregator
- 201af52: Skip excessively long lines (e.g. minified bundles or generated code) above a configurable `maxLineLength` threshold before running regex rules, and report skipped line counts in CLI and PR scan summaries (#2920).
- 0e2a49e: feat(suppression): add rule-scope wildcard collision detector and stale zero-hit suppression reaper
- 4f24077: feat(telemetry): add scan-stage span correlator and p95/p99 tail-latency budget evaluator
- 2c92544: feat(triage): add SLA breach predictor and deterministic auto-escalation routing matrix

### Patch Changes

- 522306f: Cluster and merge near-duplicate deterministic and model findings by canonical CWE, file path, and configurable line proximity window (`dedupProximityLines`), keeping deterministic rules primary, attaching model explanations, noting all contributing sources in reports, and recording merge decisions for debugging.
- 3244eaa: Audit and rewrite catastrophic/polynomial regular expressions across deterministic security rules, add a TypeScript AST safe-regex CI linter (`npm run lint:regex`), add a `worker_threads` / per-rule timeout guard (`src/lib/rules/rule-guard.ts`) that skips and reports slow rules without stalling scans, and add adversarial fuzz tests for every deterministic rule module.
- 1fc76e6: Enforce OASIS SARIF 2.1.0 schema compliance (via Ajv), rule descriptor metadata (`id`, `help`, `helpUri`, and `CWE-*` tags), location normalization, and result-count/byte-size truncation (keeping highest-severity findings with documented truncation notes) across both GitHub Code Scanning and CLI SARIF exports, with CI verification (`npm run verify:sarif`).

## 3.33.0

### Minor Changes

- 59728c1: feat(analytics): add weighted remediation-velocity and churn-guard leaderboard scoring engine (#2868)
- f9f1efd: Detect exposed bearer tokens, API keys, sensitive headers, variables, and session cookies in exported Postman Collections, Postman Environments, and HTTP Archive (`.har`) captures (#2836).
- c07720c: Add Chrome and Firefox Manifest V3 browser extension (`browser-extension`) showing SecureFlow PR scan verdicts, severity counts, top 3 findings, and a Mission Control link on connected GitHub pull requests via a scoped `scans:read` API endpoint (`/api/extension/pr-summary`), plus Chrome Web Store and Firefox AMO publish documentation (`docs/browser-extension.md`) (#2843).
- 9bf0dee: Inspect `Jenkinsfile`, `.circleci/config.yml`, `azure-pipelines.yml`, and `.travis.yml` CI pipeline definitions for plaintext credentials in environment/variable blocks, embedded tokens in scripts, and unsafe pipe-to-shell steps while exempting each CI system's native secret-store references (#2839).
- 6a37160: Distribute `secureflow` as standalone Node 22 Single Executable Application (SEA) binaries for Linux, macOS, and Windows alongside a generated Homebrew formula and SHA-256 checksums, add `-V`/`--version` support, fall back to in-process worker execution when worker scripts are bundled, and document installation and publishing flows (#2845).
- 1a9ab4b: Detect secrets and sensitive variable names placed behind client-exposed environment variable prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `NUXT_PUBLIC_`, `PUBLIC_`, `EXPO_PUBLIC_`, `GATSBY_`, `VUE_APP_`, or custom prefixes configured in `.secureflow.json` via `rules.clientEnv.prefixes`) across `.env` files, framework configs, and source code (#2840).
- 8d04421: feat(emergency-intake): add P0 advisory parser and affected-SBOM blast-radius matcher (#2869)
- 04a55af: Add deterministic GraphQL security rules for Apollo Server, GraphQL Yoga, and `graphql-js` (`express-graphql` / `graphql-http`) to flag unguarded introspection in production and servers configured without query depth or complexity limits, with remediation guidance (#2838).
- 893c438: Parse Jupyter Notebook (`.ipynb`) files to scan code cells, markdown cells, and `text/plain` / stream / error cell outputs for secrets with cell index and line attribution, while skipping image outputs and safely reporting malformed or oversized notebooks as skipped (#2833).
- 6253c6c: feat(notifications): add Slack Block Kit and Discord Embed cross-repo severity-digest formatter wired into alert routing
- 0f79027: Add PagerDuty (Events API v2) and Opsgenie Alert API v2 incident escalation destinations to Notification Settings with encrypted key storage, per-finding deduplication, sanitized payload links (never secret values or code snippets), retry/backoff on failures with audit logging, and automatic resolve/close on fixed or dismissed findings (#2841).
- ccdc1ef: Add deterministic PII and privacy detectors (`SEC_PII_PAYMENT_CARD` with Luhn validation, `SEC_PII_AADHAAR` with Verhoeff validation, and `SEC_PII_US_SSN` with SSA format checks), ignoring well-known test numbers and obvious placeholder contexts, mapping findings to the `privacy` category with configurable severity, and supporting `.secureflow.json` configuration (`rules.pii`) (#2837).
- 659b1c0: feat(rate-limit): add adaptive token-bucket burst controller with tenant isolation (#2870)
- 7ab2633: feat(reports): add executive HTML/PDF security posture report builder with strict escaping (#2866)
- f463735: Add RTL dashboard layout support (`dir="rtl"` derived from active locale), migrate physical left/right spacing and positioning utilities to CSS logical properties, keep code snippets and file paths strictly LTR, add Arabic (`ar`) reference translations, and add unit and Playwright RTL screenshot tests (#2844).
- dff65f9: feat(scanner): add cross-pass finding deduplicator with configurable line-window and CWE equivalence clustering
- 8ba53ad: feat(security): add per-request CSP nonce generator and strict security-headers builder wired into API error middleware
- fa06053: Add Telegram Bot API as a chat alert destination with encrypted bot token and chat ID storage, sanitized alert formatting (severity, repository, pull request link, and rule name without secrets or code snippets), HTTP 429 retry/backoff handling, invalid credential error reporting, and a Settings UI test-message workflow (#2842).
- 7e2c354: feat(ui): add interactive repository health-score breakdown and prioritized remediation-hint card
- 2b827e7: feat(webhooks): add unified GitLab and Bitbucket PR webhook verifier and NormalizedScmPrEvent normalizer

## 3.32.0

### Minor Changes

- 12fb5a8: Add deterministic Ansible playbook and Serverless Framework rules detecting unencrypted secrets outside Ansible Vault, missing `no_log`, disabled TLS certificate validation, wildcard IAM statements, and hardcoded Serverless `environment` secrets with `.secureflow.json` per-rule disable support (#2848).
- 9ea6aa9: feat(audit): add Merkle-tree audit log checkpoint signer and O(log N) inclusion-proof verifier (#2814)
- 3dda441: feat(auth): add concurrent-session cap and device-fingerprint anomaly revocation guard (#2815)
- a8315b5: Add deterministic Azure Bicep and ARM JSON IaC security rules flagging public blob access, HTTP endpoints, missing/weak TLS versions, and unencrypted secret parameters while ignoring `@secure()` / `securestring` parameters and skipping malformed templates (#2847).
- 6246486: feat(compliance): add CycloneDX 1.5 VEX statement exporter and OpenVEX converter (#2816)
- 93d00ba: Add deterministic frontend security rules flagging auth tokens written to `localStorage`/`sessionStorage`, wildcard or origin-unchecked `postMessage` usage, and external `target="_blank"` links missing `rel="noopener"` with remediation examples (#2851).
- a590006: Add deterministic mobile config security rules parsing Firebase JSON, iOS `.plist`, Android `strings.xml`, and `gradle.properties` to flag service-account credentials and signing passwords (`HIGH`) separately from public client identifiers (`INFO`) while skipping malformed files (#2849).
- c732fde: Add severity-filtered, secret-masked Slack Block Kit and Discord Embed payload formatter in `src/lib/notifications/` with >10 finding overflow truncation and wire it into dispatch preparation (#2875).
- 8e3ae71: Detect added git submodules, changed submodule URLs, embedded credentials (`HIGH`), non-HTTPS URLs, untrusted hosts, and modified gitlink entries (`160000`) with configurable host allowlists in `.secureflow.json` (#2846).
- ed837b7: feat(triage): add CODEOWNERS glob parser and automatic finding assignee router (#2817)
- 2c7a333: Detect UTF-8 with BOM and UTF-16LE/BE files (via BOM and null-byte heuristics), decode them cleanly with exact line numbers before scanning, and continue skipping true binary files (#2850).
- b8e1037: Detect 12- and 24-word BIP-39 recovery phrases, Bitcoin WIF private keys, and Ethereum private keys with cryptographic/scalar validation, masking, and configurable allowlisting (#2852).
- b07d869: feat(webhooks): add DLQ exponential-backoff redelivery coordinator with circuit-breaker half-open probing (#2813)

## 3.31.0

### Minor Changes

- b874735: feat(badge): add dynamic SVG security posture badge renderer with ETag and SWR caching (#2786)
- 0b825e2: Enforce per-PR rate limiting on `check_run.rerequested` and `check_suite.rerequested` webhook reruns, harden foreign-app check run filtering, and add sanitized GitHub event fixtures and tests (#2726).
- 04ce165: Set `details_url` and append a matching summary footer link across created and updated GitHub Check Runs pointing to the dashboard page for the PR scan (`/dashboard/scans/<id>`, `/dashboard/pull-requests/<id>`, `/dashboard/repositories/<id>`, or `/dashboard`), with safe URL sanitization and clean fallback when base URL configuration is absent (#2720).
- 407a8d2: Add `docs/ci-examples/` workflow gallery (monorepo, matrix builds, caching, fail-on-severity, and fork PRs) with pinned action SHAs, least-privilege permissions, README link, and automated CI YAML linting (#2723).
- f655457: feat(cli): add SARIF 2.1.0 CI gate negotiator with fail-on severity thresholds (#2788)
- e1bd11f: Add the `commentOnClean` repository/config setting (default `true`). When set to `false` via `.secureflow.json` or Dashboard Settings, clean scans with zero findings only update the Check Run without creating a new PR comment, while updating any earlier findings comment in place to reflect the clean result (#2721).
- db5c01d: feat(dashboard): add UTC time-series risk-trend aggregator and MTTR velocity calculator (#2792)
- 999db59: Add a search box (`?q=`) and category filter chips (`?category=`) with URL synchronization and empty-filter state to the Defense Strategy page (`/dashboard/policies`) (#2719).
- ec321a7: feat(github): add multi-chunk Check Run annotation batcher with diff-hunk line clamping (#2783)
- 4ab706f: Append token-budgeted, extension-scoped security hints from a single reviewed catalog (`language-security-hints.json`) to scanner LLM prompts (#2725).
- 883d7e7: feat(openapi): add programmatic OpenAPI 3.1 spec generator and Zod schema-drift verifier (#2789)
- 401b776: Add opt-in `requestChangesOnCritical` / `pullRequestReview` mode (off by default) to submit `REQUEST_CHANGES` PR reviews on `CRITICAL` findings and automatically dismiss only SecureFlow's own earlier review once findings are resolved, enforce strict marker/author checks against dismissing human reviews, wire PR review synchronization into the background webhook worker, add a repository toggle in `/dashboard/settings`, and document required `pull_requests: write` permissions (#2728).
- 25e22b2: Add opt-in pull request status labels (`secureflow: blocked`, `secureflow: warnings`, `secureflow: clean`) created on demand with documented colors and swapped cleanly on scan transitions (#2727).
- fdf5afd: feat(privacy): add streaming GDPR data-portability export assembler with SHA-256 manifest (#2791)
- 6c820bb: feat(queue): add weighted PR scan priority scheduler and stalled-job lock watchdog (#2785)
- a2762b3: feat(sbom): add transitive dependency graph builder with root-cause path and cycle detection (#2790)
- 4a34bc7: Ensure diff-plus-enabled-policy scan caching records `reusedFromCache` on `ScanResult` records, displays a `Cached result` indicator on scan detail and PR scan history views, surfaces cache reuse notices in GitHub Check Runs, ignores disabled-policy edits in cache keys, and skips full-diff cache writes on timed-out partial scans (#2731).
- ee598a0: Generate `public/schema.json` directly from `secureFlowConfigSchema` via Zod v4 (`npm run schema:generate`), enforce schema freshness in CI (`npm run schema:check`), document `$schema` and VS Code `json.schemas` autocomplete setup, and test valid and invalid `.secureflow.json` samples against the generated JSON Schema (#2722).
- c411ab8: feat(sse): add real-time scan progress multiplexer with Last-Event-ID replay buffer (#2784)
- 8953036: feat(ui): add interactive findings bulk-triage state machine with optimistic rollback (#2787)

### Patch Changes

- d8d089a: Add `docs/adding-a-policy.md` documenting how to define, document, seed, test, and verify built-in policies end to end with a pre-merge checklist and copy-paste Vitest template, linked from `CONTRIBUTING.md`, `README.md`, and VitePress navigation (#2717).
- 2030094: Add a centralized Troubleshooting Guide (`docs/troubleshooting.md`) covering common GitHub App permission, event subscription, webhook URL/secret mismatch, worker, and Check Run symptoms with concrete fixes and GitHub Recent Deliveries inspection/redelivery steps, linked from `README.md`, `docs/setup.md`, and VitePress navigation (#2718).
- 3c9b7cd: Enforce supported Node.js LTS versions consistently (`>=22.0.0`, Node 22 LTS and 24 LTS) across `.nvmrc`, root and CLI `package.json` `engines`, CI test/CLI matrices, README documentation, and `scripts/check-node-versions.mjs` (#2724).

## 3.30.0

### Minor Changes

- 77d8e2a: feat(armor): add deterministic prompt-injection and delimiter-escape guard for AI diff scanning (#2743)
- 82ba0dd: feat(armor): add deterministic taint-source-to-sink precheck flow scorer (#2744)
- 96b5917: feat(baseline): add deterministic baseline-snapshot drift and new-regression isolator (#2763)
- 9922eef: Harden `scripts/check-bundle-budgets.ts` to filter first-load `.js`/`.mjs` chunks, fail cleanly when build manifests or configured routes are missing, write `$GITHUB_STEP_SUMMARY` tables, print remediation guidance, align `bundle-budget.json` routes with `src/app/` (`/login`), and expand docs and tests (#2645).
- 7bbabe3: Coordinate diff chunk concurrency with a shared cross-job LLM rate-limit budget, deterministic index-order merging, and early abort on fatal errors (#2735).
- 97c5013: Centralize CLI color (`NO_COLOR`, `--no-color`, non-TTY), verbosity (`--quiet`, `--verbose`), and secret-redacting diagnostic output in `createCliOutput` (`src/lib/output.ts`) with full unit and e2e test coverage (#2647).
- a288997: Append a Markdown-escaped, masked scan summary table (severity counts and top findings) to `$GITHUB_STEP_SUMMARY` when running in GitHub Actions (#2733).
- 345cb20: Compute `--since <ref>` diffs from the merge base with `HEAD`, filter reported findings to added/modified diff lines, and report clear shallow-clone history guidance (#2732).
- 36f5c8f: Harden `docker-compose.yml` for self-hosting with `restart: unless-stopped` on long-running services, env-overridable `mem_limit` defaults, Redis AOF persistence + `redis_data` volume, optional `.env` loading for clean checkouts, and supporting docs and tests (#2646).
- 9807a10: feat(findings): add deterministic findings cursor-pagination query normalizer and filter-preserving builder (#2695)
- c6ed79c: Add dedicated `.github/workflows/lighthouse.yml` CI workflow targeting web/UI PRs (skipping docs-only changes), include `/` and `/login` in `lighthouse-budget.json`, add `lighthouserc.json`, support `--strict` manifest enforcement and `.lighthouseci/summary.md` output in `scripts/lighthouse-summary.ts`, upload CI artifacts, and update `CONTRIBUTING.md` and tests (#2644).
- 2950480: feat(patch): add deterministic remediation patch safety and scope-drift guard (#2747)
- 54ebfbc: feat(policies): add deterministic policy conflict-resolution and rule-precedence evaluator (#2761)
- d83d8a5: Add optional masked gzip JSONL archiving (`RETENTION_ARCHIVE_DIR` / `--archive-dir`) before retention deletion and document archive restoration (#2734).
- c862537: feat(rules): add deterministic hardcoded default-credential and fallback-secret analyzer (#2741)
- ee44cfb: feat(rules): add deterministic stack-trace and debug-endpoint exposure analyzer (#2740)
- 9e21f51: feat(rules): add deterministic outbound HTTP TLS-bypass and unencrypted-transport analyzer (#2742)
- 12aa0c1: feat(rules): add deterministic prototype-pollution and unsafe-merge analyzer (#2738)
- dffe341: feat(rules): add deterministic sensitive-file and secret-artifact path classifier (#2739)
- 4f45bf9: feat(sbom): add deterministic SPDX/CycloneDX license-compatibility and copyleft risk evaluator (#2745)
- 89253fd: Harden scan-to-scan comparison with server/UI finding secret redaction, arbitrary scan-pair URL selection, and access-control ordering (#2736).
- 2b4faf0: feat(security): add deterministic API-key scope-hierarchy and least-privilege permission evaluator (#2764)
- 566cc53: Centralize root SEO/OpenGraph/Twitter card metadata in `src/lib/seo/metadata.ts` (`src/app/layout.tsx`), add dynamic brand social image routes (`src/app/opengraph-image.tsx`, `src/app/twitter-image.tsx`), add `src/app/robots.ts` disallowing `/dashboard` and `/api` plus `src/app/sitemap.ts` for public pages only, exempt metadata routes in `src/proxy.ts`, and add unit tests in `src/lib/seo/metadata.test.ts` (#2643).
- 6e35a68: Add `docs/severity-levels.md` (registered in `docs/.vitepress/config.ts`) and an in-app `#severity-levels` guide section in `src/app/docs/page.tsx` defining `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, and `NONE` with concrete examples and exact `SecureFlow Scan` Check Run conclusion rules (`failure`, `action_required`, `success`, `neutral`); link to the guide from Dashboard Findings, Dashboard Policies, and PR comment footers (`src/lib/github/scan-report.ts`) (#2642).
- 4626716: feat(suppression): add deterministic inline-suppression expiry, reason-code, and wildcard-abuse guard (#2762)
- 268eedf: feat(triage): add deterministic SLA-breach escalation and finding-aging priority calculator (#2760)
- 0b35051: feat(webhooks): add deterministic inbound webhook payload-size, timestamp-skew, and replay validator (#2746)

### Patch Changes

- bb1efd0: Extend `scripts/verify-openapi.ts` and `scripts/verify-openapi.test.ts` to verify bidirectional path and HTTP method parity between `src/app/api` route handlers and `openapi.yaml`, document `/api/baseline/rerun`, `/api/dashboard/severity-trend`, `/api/preferences/locale`, `/api/privacy/export`, `/api/privacy/account`, and `/api/setup/check` in `openapi.yaml`, and regenerate `@secureflow/api-client` schema types (#2545).

## 3.29.0

### Minor Changes

- 5c5e26d: Enhance `--format junit` with policy grouping (`--junit-group-by <file|policy>`), standard `<skipped>` severity/file mapping, complete secret masking, JUnit XML schema validation (`validateJunitXml`), golden XML tests, and updated documentation (#2648).
- 702610a: Add deterministic CORS wildcard-credentials and insecure-cookie flag analyzer (`src/lib/rules/cors-cookie-hardening.ts`) wired into `src/lib/rules/cors-cookie-rules.ts`.
- 751ac4b: Add deterministic weak-cipher, ECB-mode, and static-IV crypto analyzer (`src/lib/rules/crypto-hardening.ts`) wired into `src/lib/rules/weak-crypto-rules.ts`.
- be080b8: feat(rules): add deterministic base64/hex-eval and dynamic-require obfuscation analyzer (#2693)
- 4fc6f8f: Add deterministic open-redirect and protocol-relative URL bypass analyzer (`src/lib/rules/open-redirect-hardening.ts`) wired into `src/lib/rules/open-redirect-rules.ts`.
- c391c13: Add deterministic path-traversal canonicalization and zip-slip static analyzer (`src/lib/rules/path-traversal-hardening.ts`) wired into `src/lib/rules/path-traversal-rules.ts`.
- 7e86703: Add deterministic catastrophic-backtracking ReDoS quantifier analyzer (`src/lib/rules/redos-hardening.ts`) wired into `src/lib/rules/redos-rules.ts`.
- 5f90fed: feat(rules): add deterministic bidirectional-override and homoglyph Trojan-Source analyzer (#2692)
- 75c1d5c: feat(sbom): add deterministic CVSS v3.1 vector parser and EPSS-weighted exploitability scorer (#2694)
- a663d07: feat(scanner): add deterministic LLM token-budget estimator and adaptive hunk-priority packer (#2696)

## 3.28.0

### Minor Changes

- df839df: Add deterministic ArmorIQ policy-gate quorum and weighted risk-threshold evaluator (`src/lib/armor/policy-quorum.ts`) wired into `src/lib/armor/iq.ts`.
- 8c97825: Add deterministic taint-sink and source-to-sink heuristic precheck analyzer (`src/lib/armor/taint-precheck.ts`) wired into `src/lib/armor/precheck.ts`.
- e2bc70c: Ensure CLI baseline files store fingerprints/hashes without raw code snippets or secrets, report disappeared baselined findings as fixed in scan summaries, and validate `--baseline` filtering and exit codes end-to-end (#2649).
- 9a89075: Add CWE and OWASP Top 10 (2021) category metadata (or explicit `"none"`) to all built-in policies, persist `owaspCategory` on findings, display linked OWASP and CWE badges in findings and policy views, and add category filtering to the Findings dashboard and API (#2655).
- 34055f4: Persist finding confidence (`confidence`, `confidenceReason`) with schema-validated `MEDIUM` fallback, display and filter by confidence in the Findings dashboard and API, and expose optional `filterBlocking` / `minBlockingConfidence` settings for blocking decisions (#2656).
- 4f1dbd2: Enforce `422 Unprocessable Entity` on `Idempotency-Key` payload mismatches, wire `Idempotency-Key` protection into policy import and scan creation endpoints, document the 24-hour expiration window, and add replay/mismatch/expiry tests (#2651).
- 04c2fc8: Add server-side PR security & audit PDF report generation (`GET /api/pull-requests/[id]/report`) with RBAC/ownership enforcement, summary, severity-grouped findings, remediation, policy/triage decisions, masked secrets/snippets, and a "Download report" action on the PR detail page (#2654).
- 68c56c5: Ensure all rate-limited API and SSE routes emit `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` on responses plus `Retry-After` on `429` blocks, harden immutable-header response cloning, and document all rate-limit headers in `openapi.yaml` and `docs/api.md` (#2650).
- f90c8a9: Add deterministic Terraform/Kubernetes IaC hardening analyzer (`src/lib/rules/iac-hardening.ts`) wired into `src/lib/rules/iac-rules.ts`.
- d7d55c5: Add deterministic JWT `alg=none`, weak-HMAC, and unverified-claims static analyzer (`src/lib/rules/jwt-hardening.ts`) wired into `src/lib/rules/jwt-rules.ts`.
- acfd9f7: Add deterministic SSRF sink-pattern and redirect-chain bypass static analyzer (`src/lib/rules/ssrf-hardening.ts`) wired into `src/lib/rules/ssrf-rules.ts`.
- 7275359: Add deterministic GitHub Actions OIDC, `pull_request_target`, and unpinned-SHA workflow analyzer (`src/lib/rules/workflow-hardening.ts`) wired into `src/lib/rules/workflow-rules.ts`.
- 29a0803: Add deterministic transitive dependency-tree cycle detector and lockfile integrity verifier (`src/lib/sbom/lockfile-integrity.ts`) wired into `src/lib/sbom/dependency-parser.ts`.
- 0cfa1f1: Configure Stryker mutation testing for scanner, secret masking, and blocking-decision modules, add targeted tests covering surviving mutants (fixing an internal-domain URL redaction bug), and add a scheduled/manual GitHub Actions workflow uploading the HTML report (#2660).
- 6171f6a: Add actor filtering, URL query persistence, cursor+search AND composition fix, indexed Prisma actor lookup, and actionable empty states to Vault Logs (#2653).
- 90b5caf: Add weak ETag generation, `If-None-Match` (`304 Not Modified`) handling, and `Cache-Control: private, no-cache` headers across findings, policy, audit, and dashboard severity-trend GET endpoints (#2652).
- e44cd5e: Add deterministic DLQ exponential-jitter backoff scheduler and poison-message circuit-tripper (`src/lib/webhooks/dlq-scheduler.ts`) wired into `src/lib/webhooks/dlq.ts`.

### Patch Changes

- fb26b57: Enforce Vitest coverage thresholds for both the root app and `packages/cli`, add `scripts/write-coverage-summary.mjs` to publish per-package coverage tables to `$GITHUB_STEP_SUMMARY` cleanly on forked PRs without secrets, and document thresholds in `CONTRIBUTING.md` (#2658).
- 08a0bbb: Add Helm unit tests for app/worker HPAs, wire `postgresql.external.existingSecret` and `redis.external.existingSecret` references across all workloads, expand `helm lint` / `helm template` contract checks, and document all HPA, Ingress, and Secret values in `helm/secureflow/README.md` (#2657).
- 13ff9ec: Expand `fast-check` property-based tests to cover secret masking invariants, multi-hunk diff parsing, and reproducible seed reporting, and fix the `internal-domain-url` redaction capture-group bug uncovered during fuzzing (#2659).
- d770280: Preserve active Findings dashboard filters when loading subsequent pages (#2676).

## 3.27.0

### Minor Changes

- cca3cc5: Add `secureflow remediate <finding-id>`, which shows an AI-generated fix as a diff and changes nothing by default. `--apply` is an explicit opt-in that runs `git apply --check` and then `git apply`; patches are rejected unless they touch one existing in-repo file, avoid sensitive paths, stay within 5 hunks and 60 changed lines, and add nothing that looks like a secret. Generated code is never executed (#1709).
- 7e72248: Update `.devcontainer` to auto-start the dev server cleanly on container boot via `postStartCommand` (`.devcontainer/start-dev.sh`), ensure `packages/cli` dependencies and build are installed in `post-create.sh`, validate `.env.example`-derived no-secret configuration cleanly at boot, and document Dev Container / Codespaces usage in `README.md` (#2593).
- 82ad021: Add a markdown-triggered documentation link checker workflow (`.github/workflows/docs-links.yml`), ignore/retry config (`.github/link-check-ignore.json`), and `CONTRIBUTING.md` guidelines, and fix broken internal references in `README.md`, `docs/api.md`, and `docs/threat-model.md` (#2591).
- 3e79ac7: Add an accessible Copy Summary button on finding cards (`CopyFindingSummaryButton`) with screen-reader `role="status"` announcements, opt-in code snippet inclusion (excluded by default), and a `document.execCommand("copy")` fallback when the Clipboard API is unavailable (#2589).
- 538b01b: Persist onboarding checklist dismissal per user (`User.onboardingDismissed`) with a dedicated Prisma migration and `dismissOnboardingChecklist` server action, replace the broken `/docs/runbook.md` route and `/setup` repository action link with valid destination routes (`/dashboard/repositories?connect=true`, `/docs#getting-started`, `/docs#security-overview`, `/docs#scanning`), and expand onboarding state/link tests (#2598).
- f34513b: Allow users to override and reset the effective severity of built-in and custom policies per user/organization, apply overridden severities in PR blocking and severity counts, and record override/reset changes in Vault Logs (#2603).
- 852aff0: Harden policy versioning, two-version text & metadata diffs, and non-destructive rollback with Vault Logs: snapshot pre-edit state when unversioned templates are edited, always tag restored versions as `RESTORE`, fix `PolicyHistoryModal` auto-loading on open and two-version comparison selectors, improve `computeTextDiff` with LCS line alignment, and expand edit/diff/rollback tests (#2600).
- 0b5c25d: Archive PR scan results (`ScanResult.archivedAt`) and block further PR comments or Check Run updates when a pull request is closed or merged, record a tamper-evident Vault Logs entry (`MERGED_WITH_CRITICAL_FINDINGS`) with commit SHA when merged with open CRITICAL findings, and surface a dashboard filter and report in Overview & Vault Logs (#2605).
- 3e8f7b5: Enforce a 1,536-byte safety margin (`SAFE_PR_COMMENT_BYTES = 64,000`) under GitHub's 65,536-byte PR comment limit, sort findings so `CRITICAL` and `HIGH` are retained first when truncating, measure exact final UTF-8 bytes including the omission notice, and include a dashboard link in truncation notices (#2588).
- cc58f0f: Paginate pull request file retrieval up to GitHub's 3,000-file PR files API limit, retry transient pagination failures before surfacing errors, and clearly mark Check Run summaries and PR comments as partial scans when the limit is hit (#2596).
- 080411f: Add a Conventional Commits PR title GitHub Actions check backed by `.github/conventional-commits.json` and `scripts/validate-pr-title.mjs`, accept Dependabot PRs, and document the rule in `CONTRIBUTING.md` (#2592).
- 2372feb: Add dedicated per-repository overview page (`/dashboard/repositories/[id]`) displaying recent scans, findings by severity, most triggered policies, and open versus fixed counts with repository access scoping and empty states for unscanned repositories (#2601).
- d350821: Sanitize LLM-generated PR comment and inline review comment strings before rendering (`sanitizeModelCommentMarkdown`) so `@user` and `@org/team` mentions are disarmed, raw HTML tags/scripts are removed, only `https://` links are allowed, and normal Markdown lists and inline code continue rendering cleanly (#2587).
- fef400e: Add per-user `preferredTimezone` setting (defaulting to browser timezone), propagate it via `TimezoneProvider` to the shared `<TimeAgo />` component with explicit timezone tooltips and keyboard focus support, and unify remaining scan/delivery timestamps onto `<TimeAgo />` (#2590).
- 8a31178: Enforce structured logging across server modules (`@/lib/logger`) with ESLint `console.log` / `no-console` rules and extend log redaction to cover diff content, source snippets, and sensitive HTTP headers (#2595).
- f341617: Harden boot-time environment validation in `src/lib/env.ts` with grouped missing/malformed error reporting, PostgreSQL URI checks, secret redaction, generated environment documentation (`docs/environment-variables.md`), and `.env.example` synchronization checks (#2594).
- c92d6cb: Add deterministic light and dark compressed Playwright visual regression baselines for Mission Control, Findings, Defense Strategy, and Vault Logs (`e2e/__screenshots__/` via `scripts/compress-screenshots.mjs`), trigger `.github/workflows/visual-regression.yml` automatically on UI PRs with diff-report artifact uploads, and document the baseline update workflow in `CONTRIBUTING.md` (#2606).

### Patch Changes

- 97ac4ba: Harden production session cookie defaults (`Secure`, `HttpOnly`, `SameSite=Lax`) and add cross-origin CSRF protection in edge middleware and server actions with regression tests (#2604).
- 9dc42b4: Harden `/dashboard/findings/[id]` and findings table secret redaction: decrypt encrypted findings at rest on `[id]/page.tsx`, apply server-side `maskFindingText` before serializing snippets/explanations/remediation/notes/audit trails into Client Components, copy only masked snippets in `CodeContextViewer`, render parent scan links on detail pages, and add regression tests (#2599).
- 77370aa: Document same-repo vs. fork pull request behavior in `docs/fork-pull-requests.md`, prevent external fork PR senders from claiming unlinked base repositories via lazy-linking in `worker.ts`, reinforce the `UNTRUSTED DATA BOUNDARY` rule in the LLM scanner prompt, and add sanitized fork PR webhook fixture and test suites (`pull_request.fork.opened.json`, `worker.fork-pr.test.ts`) (#2597).
- 1454f4e: Harden Prisma schema drift and destructive migration CI checks against a throwaway PostgreSQL shadow database: wire `SHADOW_DATABASE_URL` into `prisma.config.ts`, fetch full history in `prisma-drift-check`, detect multi-line destructive DDL statements reliably without silent git-diff skips, and document schema drift & migration safety rules in `docs/safe-migrations.md` and `CONTRIBUTING.md` (#2602).

## 3.26.0

### Minor Changes

- 05d374e: Add shared Zod request schemas (`src/lib/validation/schemas.ts`) and unified multi-source validation (`validateRequest` in `src/lib/middleware/validate.ts`) returning standard HTTP `400 BAD_REQUEST` errors with field-level `details` across migrated public API routes, with consistent strict unknown-field handling documented in `docs/api.md` (#2546).
- adcf691: Add deterministic hunk-hash cache and incremental diff change detector (`src/lib/armor/hunk-cache.ts`) wired into `src/lib/armor/diff.ts`.
- 9dcd9ed: Add deterministic CWE-to-OWASP Top 10 and MITRE ATT&CK taxonomy enricher (`src/lib/armor/taxonomy-enricher.ts`) wired into `src/lib/cwe.ts`.
- 382b224: Record `affectedCount` / `skippedCount` and a `BULK_FINDING_TRIAGE` summary entry in Vault Logs (`AuditLog`), enforce per-repository RBAC permissions in `setFindingStatuses`, and improve keyboard & screen reader accessibility for bulk finding selection and triage actions (`#2549`).
- 5415f12: Add `secureflow completion <bash|zsh|fish>` command generating shell completion scripts for all registered commands, subcommands, and flags, and document per-shell installation in `packages/cli/README.md`.
- 3e9bac9: Add a per-user `prCommentFormat` setting (`"detailed"` [default] or `"compact"`) persisted on `User` and configurable in Dashboard Settings. In compact mode, SecureFlow skips inline code-suggestion review comments and posts a concise summary comment with severity counts, top finding, and a dashboard link without code snippets.
- 9ac74b8: Manage Groq scan fallback chains via a centralized model catalog, programmatic overrides, and availability-aware routing (instead of fallback environment variables), validate Groq `AI_MODEL` names, and record `ScanResult.modelUsed` on completed scans (#2494).
- 390fa24: Record first-seen and last-seen commit metadata per finding fingerprint and reopen resolved findings that reappear on later pushes
- 9454938: Add deterministic PR sticky-comment severity renderer and 64KB size-budgeter (`src/lib/github/comment-budgeter.ts`) wired into `src/lib/github/sticky-comment.ts`.
- 22dc87e: Handle `SIGTERM`/`SIGINT` in the server entrypoint (`instrumentation.ts` + `src/lib/server/shutdown.ts`): reject new webhooks and `/api/ready` with `503` (`Retry-After: 30`), wait for running scans up to configurable `SHUTDOWN_GRACE_PERIOD_MS`, and mark unfinished Check Runs (`conclusion: "failure"`) and `ScanJob` rows as failed so no scan stays stuck in-progress (#2547).
- cc99668: Enforce custom policy name uniqueness (case-insensitive) and explicit server-side max-length limits (`POLICY_NAME_MAX_LENGTH=128`, `POLICY_DESCRIPTION_MAX_LENGTH=4096`) in `createPolicy`/`editPolicy`, returning structured `fieldErrors` displayed inline next to each relevant field in `PolicyCreateModal` and `PolicyEditModal`.
- 5544eae: Record per-stage scan durations (`diffFetchMs`, `llmMs`, `postingMs`, `totalMs`) in `ScanResult.gateConfig.stageTimings`, extract them via `src/lib/scans/stage-timings.ts`, and display scan history with empty state and stage timings on `/dashboard/pull-requests/[id]` (`#2550`).
- ef28614: Create a `queued` GitHub Check Run upon webhook acceptance, update it through `in_progress` scan stages with rate-limit backoff/debouncing, and conclude with clear messages on completion, failure, or timeout (#2553).
- 5ae9f44: Add deterministic recorded-response prompt precision/recall evaluator (`scripts/eval-prompts.ts` and `src/lib/armor/prompt-eval.ts`) with per-category metrics, synthetic secret validation, CI workflow integration, and documented manual live mode (`#2552`).
- c33cc65: Add deterministic webhook scan job coalescer and stale-SHA supersede evaluator (`src/lib/queue/job-coalescer.ts`) wired into `src/lib/queue/webhook-scan-job.ts`.
- 37fdccf: Add guard rails to AI remediation patch generation (#1709): secrets are masked and input size is bounded before anything reaches the provider, hostile code or descriptions and sensitive target paths (`.env`, CI, keys, VCS) fail closed without a model call, and generated patches are rejected unless they are a small single-file unified diff for the finding's own file (`src/lib/patch/remediation-guard.ts`).
- 570dce3: Add deterministic Semver range matcher and dependency upgrade-path advisor (`src/lib/rules/semver-advisor.ts`) wired into `src/lib/rules/dependency-cve-rules.ts`.
- ba66786: Store per-scan `startedAt`, `completedAt`, `durationMs`, and nullable provider-reported `promptTokens`, `completionTokens`, and `totalTokens` on `ScanResult` with a Prisma migration, surface scan duration and token usage on Scan Details (`/dashboard/scans/[id]`) and Analytics (`/dashboard/analytics`), and display missing usage as `"Unknown"` instead of `0` (#2544).
- 8bf9e42: Add authenticated user-scoped SSE scan status stream (`/api/scans/stream`), worker lifecycle event publishing, and live dashboard updates with per-tab singleton connection management, exponential backoff reconnects, and manual refresh fallback (#2554).
- 11659f7: Distinguish a secret removed from code from one confirmed rotated (#2466). A resolved SECRET finding now shows "Rotation pending" until a triager confirms rotation (who, when, and a redacted note, stored on `FindingTriage` and audit logged). Detecting the same fingerprint again reopens the finding and clears the confirmation, in both the queue worker and the scan engine.
- 74293ae: Add automatic idle session timeout (`SESSION_IDLE_TIMEOUT_SECONDS` / `SESSION_IDLE_WARNING_SECONDS`) across dashboard routes with cross-tab activity synchronization and a keyboard-accessible warning countdown dialog.
- 5de1c34: Integrate the in-memory Test Policy playground into the policy editor modal and enrich playground results with full finding fields (`confidence`, `confidenceReason`, `cwe`, `codeSnippet`, `remediation`).
- b3ad404: Harden user privacy data export secret scrubbing (`SECRET` finding snippets, encrypted-at-rest fields, webhook query parameters, chat alert channels, suppression rules), complete `chatAlertChannel` transaction deletion cleanup, and add settings UI tests (`#2551`).
- f5c877b: Add sanitized sample GitHub webhook JSON fixtures under `src/app/api/webhooks/github/__fixtures__/` (`pull_request` opened/synchronize/reopened/closed/unknown-action and `installation` created/deleted/unknown-action) along with a refresh README and route/worker fixture test suites.
- c34abe6: Support configurable PR arrival rates in the k6 webhook load test (`load-tests/webhook.k6.js`), add a fail-safe `MOCK_LLM` mode with Docker Compose load-test override (`docker-compose.loadtest.yml`), and document baseline throughput results in `docs/load-testing.md` (#2548).
- 8aab01e: feat(webhooks): support zero-downtime GitHub webhook secret rotation without additional environment variables via comma/newline-separated secret rings in `GITHUB_WEBHOOK_SECRET` / `GITHUB_WEBHOOK_SECRET_FILE`, automatic Redis grace-window syncing, constant-time multi-secret verification, and warn-level `previous` audit logging (#2504).

### Patch Changes

- dca1966: Document pinned base image digest updates in `Dockerfile`, strip static source maps before copying into `runner`, optimize non-root ownership and `--chmod=0755` `COPY` layers across `migrator` and `runner`, and exclude non-runtime directories/artifacts from `.dockerignore` (#2537).
- d6dfe82: fix(cli): close secret-redaction gaps in report output (#2453). `--format json` now masks source lines and suppression justifications, SARIF masks suppression justifications and fix text, and the masker also covers encrypted, PGP and truncated private keys, Stripe webhook secrets, Slack app tokens and passwords inside URLs.
- 6f6a4be: Add `scripts/backup.sh`, `scripts/restore.sh`, and `docs/backup-restore.md` (linked from `README.md`) covering Docker Compose and managed Postgres (Neon/Supabase) backups, credential-safe `pg_dump`/`pg_restore`, empty-database restores, and post-restore Prisma migration handling (#2536).

## 3.25.0

### Minor Changes

- ec56e24: feat(privacy): add self-service Settings Privacy data export and idempotent account deletion (#2409)
- 83b6cd5: Add deterministic prompt-injection and jailbreak sanitizer (`src/lib/armor/prompt-injection-guard.ts`) wired into `src/lib/armor/scanner.ts`.
- 87c9a00: Add deterministic secret-format verifier and placeholder entropy classifier (`src/lib/armor/secret-verifier.ts`) wired into `src/lib/armor/secret-detector.ts`.
- 4eff56d: feat(webhooks): persist durable ScanJob rows on webhook ingest and recover stuck RUNNING jobs
- 9784e19: Add tamper-evident hash-chain integrity verifier and Merkle checkpoint builder (`src/lib/admin/audit-chain.ts`) wired into `src/app/api/admin/audit/verify/route.ts` and `src/lib/admin/queries.ts`.
- 5e92a8d: Enforce automatic SHA-256 hash chaining on all Prisma AuditLog writes, verify full multi-batch chains in `npm run audit:verify`, add `npm run audit:backfill` for pre-chain rows, and document the migration and verification workflow (#2511).
- 2e74f62: feat(baseline): trigger default-branch baseline scans on app install, enforce text/size budgets, tag source=BASELINE, and add rate-limited re-run controls
- f467a4a: Filter GitHub Check Run annotations to lines within the PR diff, sort annotations highest severity first across 50-item API batches, and append the count of unannotated findings to the check run summary (#2403).
- 0218f57: feat(checks): map line-backed findings to severity-sorted, 50-item batched Check Run annotations and list line-less/out-of-diff findings in the Check Run summary (#2502).
- aed8af8: Add deterministic SOC 2, ISO 27001, and PCI-DSS control mapper and evidence bundle builder (`src/lib/compliance/control-mapper.ts`) wired into `src/app/api/compliance/export/route.ts`.
- 435f21d: Mention PR authors and affected CODEOWNERS once when a new CRITICAL finding is detected
- 1a2ac16: feat(policies): add Defense Strategy custom policy create/delete controls and seeded Postgres Playwright E2E suite (#2506)
- ab01f51: Add deterministic GitHub Check Run annotation batcher and payload-size budgeter (`src/lib/github/check-annotation-batcher.ts`) wired into `src/lib/scanner/check-run.ts`.
- ced4015: feat(helm): disable PodDisruptionBudgets by default and add app/worker DB, GitHub, and Groq egress NetworkPolicies (#2505)
- 9d39d08: Add deterministic request fingerprint and atomic idempotency state machine (`src/lib/idempotency/request-guard.ts`) wired into `src/app/api/findings/bulk-remediate/route.ts` and `src/app/api/webhooks/github/route.ts`.
- 55bea8d: Detect newly added dependencies declaring preinstall, install, postinstall, hasInstallScript, or requiresBuild hooks across package.json and lockfile diffs without network calls (#2512).
- ae81e51: feat(dashboard): add Mission Control findings-per-severity trend chart with selectable time range, repository filter, empty state, and accessible data table (#2503).
- 8c2306a: fix(ui): audit and harden mobile/tablet responsive layouts, drawer scrolling, 44px touch targets, and Playwright viewport coverage across Mission Control, Breach Attempts, Defense Strategy, and Vault Logs (#2410)
- e31c8bd: Add deterministic security alert router with severity thresholds and quiet-hours bypass (`src/lib/notifications/alert-router.ts`) wired into `src/lib/actions/notifications.ts`.
- d7c7734: Add deterministic unified diff hunk validator and patch safety verifier (`src/lib/patch/patch-safety.ts`) wired into `src/app/api/findings/[id]/remediate/apply/route.ts`.
- 5d0e941: Add deterministic policy conflict detector and precedence resolver (`src/lib/policies/conflict-resolver.ts`) wired into `src/app/api/policies/preview-impact/route.ts` and `src/app/api/policies/import/preview/route.ts`.
- 36aa124: feat(policies): record PolicyVersion on create and toggle, support import conflict strategies, lossless export, and toggle-aware rollback
- 27167f4: feat(webhooks): handle GitHub `issue_comment` events for `/secureflow rescan` on pull requests with collaborator write-access enforcement, per-PR rate limiting, and in-place sticky comment updates (#2500).
- c003c6a: Add per-tenant quota overrides, burst headroom, and `RateLimit-Policy` header formatting to `src/lib/rate-limit/sliding-window.ts` and wire into `src/lib/middleware/rate-limit.ts`.
- bc0c1e0: Add deterministic VEX status evaluator and suppression matcher (`src/lib/sbom/vex-evaluator.ts`) wired into `src/lib/queue/sbomWorker.ts`.
- 9096998: Add deterministic finding deduplication and cross-commit fingerprint normalizer (`src/lib/scanner/finding-dedup.ts`) wired into `src/lib/scanner/scan-persistence.ts` and `src/lib/scanner/scanEngine.ts`.
- 95d44f6: Add deterministic scan-to-scan diff comparator (`src/lib/scans/scan-diff.ts`) wired into `src/app/api/scans/compare/route.ts`.
- 4e53b18: Support gitignore-style negation rules in .secureflowignore and list excluded files in the PR comment summary
- e6a456a: Add deterministic SSRF-safe outbound URL validator (`src/lib/security/ssrf-guard.ts`) wired into `src/lib/webhooks/outbound-security.ts`.
- ec677f0: feat(setup): add GitHub App setup diagnostics panel to verify permissions, webhook events, environment configuration, and last received webhook (#2408)
- 727e99f: feat(worker): support `secureflow-skip` label alias alongside configurable draft/label PR skipping and record Vault Logs audit entries with skip actor and timestamp (#2501).
- daf14ec: feat(scanner): track latest PR head SHA and fence/supersede stale synchronize scans (#2507)
- 658c250: Enforce single-hunk diff validation for inline GitHub `suggestion` blocks so multi-hunk fixes retain standard text formatting, and block redacted secret markers from suggested code (#2510).
- dda2a73: Add deterministic suppression rule blast-radius guard and TTL validator (`src/lib/suppression-rules/scope-guard.ts`) wired into `src/app/api/findings/bulk-dismiss/route.ts` and `src/lib/actions/triage.ts`.
- 96c6300: Add deterministic false-positive drift analyzer and rule precision scorer (`src/lib/triage/precision-scorer.ts`) wired into `src/lib/triage/queries.ts` and `src/app/api/policies/effectiveness/route.ts`.
- ce72ba7: feat(retention,webhooks): purge old `WebhookEvent` delivery-ID records in `cleanupDataRetention` using configurable `WEBHOOK_EVENT_RETENTION_DAYS` and expand retention + webhook idempotency test coverage (#2498).
- 8e6f47e: Add deterministic outbound webhook replay-nonce guard and dual-secret signature verifier (`src/lib/webhooks/outbound-replay-guard.ts`) wired into `src/lib/webhooks/outbound-dispatcher.ts` and `src/lib/webhooks/outbound-signature.ts`.
- b9db05b: Extend .secureflow.yml support with repository-scoped minimum blocking severity overrides and custom/org policy enablement by name

### Patch Changes

- 5667fd1: Preserve baseline findings outside successful scan coverage, require explicit deletion pruning, keep rule identities separate, and atomically replace validated baseline files. Support staged-content baseline updates without treating unscanned files as fixed.
- 63a6709: perf: cut Vercel Fluid CPU usage by skipping the proxy for health, readiness and webhook receiver routes and letting the CDN cache the public leaderboard JSON (#2427)

## 3.24.0

### Minor Changes

- 0eaa5a9: Add full-stack PostgreSQL Playwright E2E test (`e2e/webhook-pr-pipeline.spec.ts`) covering signed GitHub pull_request webhooks, mocked Octokit & Groq servers, PR comment & check run verification, negative webhook cases, dashboard visibility, CI Postgres job, and CONTRIBUTING docs (#2370).
- c36a086: Add deterministic secret entropy and false-positive context filter wired into ArmorIQScanner (#2375).
- e50fdbe: feat(alerts): support multi-channel Slack, Discord, and Microsoft Teams webhooks with min severity, encrypted storage, SSRF allowlist, masked UI, test dispatch, and failure audit logging (#2357)
- 238affb: Enhance `secureflow install-hook` and `secureflow uninstall-hook` with Husky (`.husky/pre-commit`) and `.git/hooks` support, byte-for-byte backup restoration, idempotent re-installation, cross-platform Git Bash compatibility, `SECUREFLOW_SKIP=1` explicit logged bypass, offline hardcoded secret detection in `scanFile`, configurable fail-open/fail-closed API handling, and updated CLI docs/unit tests (#2364).
- da1443e: Audit and remediate WCAG 2.1 AA dashboard accessibility across Mission Control, Breach Attempts, Analytics, Defense Strategy, Vault Logs, Admin Portal, and Login, including heist theme contrast tokens, skip-to-content navigation, modal/drawer focus management, accessible labels, Recharts data table summaries, and expanded Playwright axe + keyboard-only E2E coverage (#2360).
- 85fbf58: Add deterministic security digest prioritizer with fingerprint deduplication and SLA highlights (#2322).
- 12c44b6: Update `action.yml` and `scripts/action-runner.js` with `api-url`, `api-key` (masked and redacted from logs), `fail-on-severity`, `paths-ignore`, `cli-version`, PR diff scanning (`--since`), `GITHUB_STEP_SUMMARY` job summaries, and `findings-count`/`highest-severity` outputs; add `.github/workflows/action-test.yml`, README usage + release/tagging docs, and unit tests (#2365).
- d878e4f: Add CODEOWNERS-aware security reviewer router with path precedence, team/user separation, and fallback defaults (#2320).
- ff06f9d: Refactor `GET /api/health` to a dependency-free liveness probe, add `GET /api/ready` with Prisma `SELECT 1` and required env checks (`*_FILE` supported), move authenticated component status to `GET /api/status`, configure Docker Compose and Helm `readinessProbe`/`livenessProbe` on `/api/ready` and `/api/health`, and document all probes in `openapi.yaml`, generated API client, and `docs/api.md` (#2362).
- fdae06b: Add internationalization (i18n) support with English (`en`), Hindi (`hi`), and Spanish (`es`) message catalogs under `messages/`, a live dashboard language switcher persisted per user (`User.preferredLocale` + cookie), English fallback for missing keys, key-parity validation (`npm run lint:i18n`), and i18n contributor documentation.
- 7efb6f9: feat(api): support Idempotency-Key on resource-creating POST endpoints with 24h per-user storage and stable X-SecureFlow-Delivery webhook header (#2138).
- 332caee: Add deterministic incident blast-radius classifier and escalation recommender (#2324).
- 5aefe11: Add per-hunk content and policy scan caching with prompt-version invalidation on PR synchronize (#2368).
- fc3827a: Add per-installation monthly LLM token budgets (`monthlyTokenBudget`, `budgetExhaustedAction`, and `InstallationTokenUsage`), admin progress UI in `/admin/settings`, 80%/100% admin notifications, automatic UTC monthly counter reset, audit logging, and deterministic-only PR fallback notices or scan pausing when budgets are exhausted.
- fcec828: Add OrganizationMember RBAC roles (OWNER, ADMIN, VIEWER) with Prisma migration backfilling existing users to OWNER, role enforcement across server actions and API routes, dashboard UI control gating, and Vault Logs auditing for role changes.
- e0324e0: Detect added or bumped vulnerable dependencies in PR diffs against the OSV.dev batch API with caching, default policy toggle support, and README policy table update (#2355).
- 9873652: Add policy pack dependency validator and circular prerequisite detector wired into dependency-graph (#2376).
- 9fafafb: Support multi-line diff range anchoring (`resolveAnchorRange`, `start_line`/`line` on `RIGHT` side), allow concrete single-file suggestions across severities when enabled inside the diff, paginate `listReviewComments` for re-scan duplicate suppression, align `scanEngine.ts` summary fallback when posting batched inline PR review suggestions, and restore missing exports in `src/lib/scanner/gate-config.ts` (#2363).
- 747c44e: feat(config): support repository `.secureflow.yml` config from base branch, Zod validation with PR error fallback comments, policy/severity/ignore overrides, and CLI `--init` / `validate` integration (#2356)
- 65dbfd9: Add HMAC-SHA256 signed shareable security report token generator and expiry/scope verifier (#2325).
- 0556b55: Add deterministic MTTR percentile (p50/p90/p99) and risk burn-down velocity calculator (#2380).
- 66d6268: Add legal-hold, open-incident lock, and regulatory compliance-floor guard for data retention (#2323).
- 17abfec: Map finding code snippets and policy metadata into SARIF 2.1.0 output, add SARIF schema validation tests, and document CLI/Code Scanning usage (#2353).
- 7cf793a: Add deterministic SPDX license compatibility matrix and copyleft risk evaluator (#2377).
- eff2c71: Add deterministic scan-phase timing budget allocator and graceful timeout degradation planner (#2326).
- 2ce6ee5: Add constant-time API key prefix parser and hierarchical RBAC scope evaluator wired into hmacSigner (#2379).
- 11f22dc: Add skip-secureflow label skipping with neutral check runs and per-repository dashboard controls for draft and label PR filtering (#2369).
- 17c3ae3: Harden isolated in-memory policy testing endpoint (raw byte cap, filename sanitization, CRLF normalization, prompt-injection screening on snippet/policy inputs, rate-limit headers, zero DB/GitHub writes) and enhance Test Policy panel with custom and built-in policy selection, accessible SeverityBadge output, line ranges, client-side over-limit validation, and inline error feedback (#2361).
- ecafab2: Enforce database-backed X-GitHub-Delivery deduplication via WebhookEvent unique constraints and release unprocessed claims on mid-scan failures (#2354).
- 8435dca: Add deterministic DLQ replay classifier and poison-pill quarantine evaluator wired into dlq.ts (#2378).
- 7494ae8: Add outbound webhook exponential backoff with full jitter and Retry-After clamping (#2321).
- 38bb5da: Add bidirectional cursor pagination, composite Prisma indexes, approximate count estimation for 100k+ tables, URL-preserved audit log filters/pagination, EXPLAIN benchmark queries, and 100k seed options (#2371).

### Patch Changes

- d9d9174: feat(scanner): add token-budget diff chunking by file and hunk with bounded concurrency and skipped-file reporting (#2359)
- c6002a3: feat(export): add streaming user-scoped /api/audit/export route and align findings/audit CSV & JSON exports (#2358)

## 3.23.0

### Minor Changes

- 03b67c9: feat(rules): detect default credential pairs and weak literal passwords in config, seed, Docker Compose, and CI files without duplicating secret pre-scanner findings (#2165).
- 9612f32: feat(ui): support forced-colors and high-contrast mode in dashboard (#2168)
- a6fd5d2: feat(policies): add curated framework policy presets for Next.js, Express, Django, and Spring with per-repository toggles, `.secureflow.json` configuration, onboarding manifest detection, PR summary reporting, and CI schema validation (#2166).
- 862317f: Add opt-in `GITHUB_WEBHOOK_IP_ALLOWLIST_ENABLED` setting to fetch and cache GitHub's `/meta` webhook IPv4/IPv6 CIDR ranges on a schedule with last-good fallback, reject non-GitHub requests before body parsing using `TRUSTED_PROXY_HOP_COUNT`/`TRUSTED_PROXY_IPS`, and log rejections in delivery diagnostics (`IP_NOT_ALLOWED`).
- f3dbf7a: feat(scans): add opt-in post-merge default-branch push scanning (#2167)
- 8f15143: feat(rules): flag responses that expose stack traces, exception objects, or internal error details (#2164)
- 3c579ad: Virtualize the Security Findings table with `@tanstack/react-virtual` so large datasets (10,000+ rows) render only visible rows plus overscan while preserving sticky column headers, keyboard navigation, ARIA grid semantics (`aria-rowcount`, `aria-rowindex`), sorting, filtering, and full-dataset bulk selection.

### Patch Changes

- 9228233: docs(privacy): add data handling and privacy guide (#2169)
- b846b7f: Fill baseline scan file budgets with readable blobs after individual content failures.
- c321ab5: Calculate 8-week repository health trend checkpoints from as-of triage, blocked PR, and resolution timestamps (#2307).
- f608019: Sort repository findings newest-first per fingerprint so current and weekly health scores reflect the latest severity regardless of DB row order (#2306).
- 5fe541b: Exclude local workspace, path, and git-sourced packages from published Cargo.lock registry dependencies (#2305).
- c9f0eeb: Identify direct dependencies from pnpm v9 workspace `importers:` sections in `parsePnpmLockYaml` (#2304).
- c4e6768: test(pr): add reviewed snapshot tests, secret leakage checks, and GitHub payload size-limit guards for PR comments and check-runs (#2140).
- 69e9a5e: test(core): add fast-check property-based tests for unified diff parsing, ignore matching, and finding fingerprinting, and fix CRLF handling in parseUnifiedPatch (#2139).
- d38b0d5: test(resilience): add failure injection integration tests for Redis, database and LLM outages (#2103)

## 3.22.0

### Minor Changes

- 34b5e12: feat(github): audit GitHub App granted permissions and warn about missing or excessive permissions (#2101)
- 5c29b28: Make PR scan enqueue idempotent across concurrent webhook and API deliveries (#2233).
- 6fc8669: feat(rules): deterministic checks for CORS and cookie misconfiguration (#2163)
- 9874607: feat(rules): detect open redirect patterns where a user-controlled URL is used without an allowlist (#2161)
- d30f1ae: feat(rules): detect SSRF-prone code that requests user-supplied URLs without validation (#2162)
- f224801: Fence stale PR scans against superseded head SHAs before publishing verdicts (#2234).

### Patch Changes

- f33e059: Reject active scheduler job ID replacement while preserving waiting job replacement.
- 576147f: Evaluate baseline gates against canonical finding identities and highest duplicate severities.
- 3fee1aa: Validate cached finding payloads before reuse and count only valid database hits.
- bf107d2: Reserve half-open webhook recovery probes and ignore stale responses across circuit transitions.
- 30ff564: Keep concurrently refreshed scan cache rows when cleaning expired snapshots.
- 79f691d: Treat malformed explanation cache entries as misses so scans can regenerate valid responses.
- 3c095ec: Preserve highest SARIF severity and deterministically merge duplicate finding metadata.
- 7edeb07: Validate nested SARIF inputs and report field paths before finding normalization.
- 78defbc: Match unchanged SBOM dependency versions before pairing remaining upgrades and removals.
- a67373d: Fence scan publication when PR lease ownership is lost or its confirmed lifetime expires.
- 83f0e7f: Keep transient scan failures pending through retry backoff and clear obsolete terminal fields on retry.
- 35b4ea4: Cancel delayed scheduler retries on clear or replacement and ignore stale executor completion.
- 6c55103: Transfer interrupted active jobs to delayed recovery and fence their original processors during shutdown.
- 906672c: Recover failed webhook jobs with atomic BullMQ retry and serialize replay requests.
- 5d9c788: Share PR scan capacity across worker replicas and enforce the installation limit for queued scans.

## 3.21.0

### Minor Changes

- 608fdf4: feat(rules): scan CI workflows by default and add security rules for actions, triggers, and permissions (#2002)

  - Enable default scanning for workflow files located under `.github/workflows/`, `workflows/`, and `.workflows/`.
  - Add security rule for actions not pinned to an immutable full 40-character commit SHA (mutable tags/branches).
  - Add security rule for `pull_request_target` combined with checking out the untrusted PR head.
  - Add security rule for missing or overly broad (`write-all`) permissions.
  - Add security rule for script injection via untrusted `${{ github.event.* }}` context expressions inside `run:` steps.
  - Provide deterministic line numbers, severity levels, explanations, and actionable example fixes for every rule.
  - Include comprehensive vulnerable and safe test fixtures for each rule.

- 29a5f76: feat(forge): serve the Model Context Protocol over HTTP from the Forge app handler (#2237)

### Patch Changes

- b596d20: Invalidate cached detection results when the detector revision, model fallback chain,
  effective scan settings, policy fields, or file content changes.

## 3.20.0

### Minor Changes

- b7a81d1: feat(audit): SHA-256 binary Merkle tree checkpoints and O(log N) inclusion proofs integrated into compliance auditor exports (#2174)
- 3025274: Add tamper-evident portable Merkle inclusion proof bundle generator and offline batch verifier (#2228).
- 45e399b: feat(auth): hierarchical API token scope attenuation and resource-bound permission enforcement (#2175)
- 2e39530: Add deterministic baseline diff and regression gate evaluator integrated with baseline-scanner (#2226).
- 9b220b0: Add worker pool for concurrent file scanning with --concurrency option, deterministic output ordering, file size limits, and isolated error reporting.
- 6c21f12: Add OpenVEX v0.2.0 exploitability document generator mapping finding triage and SBOM advisories (#2191).
- 12b3675: feat(repositories): add step-by-step connect repository wizard with workflow generation, secrets guide, and scan confirmation
- 2291eb5: feat(docs): publish docs folder as searchable VitePress static documentation site with Netlify deployment and CI link checks (#2107)
- f6f9143: Add unified diff patch conflict detector and fuzzy offset auto-remediation applier (#2202).
- 09a19a3: Add policy conflict detector and effective-rule precedence resolver across ORG, REPO, and BRANCH scopes (#2225).
- d3062c2: Scans now check QNX 8.0 buildfiles, makefiles, scripts, CMake files and CI jobs for unpinned tool versions, missing target architectures and hardcoded credentials, with masked output. Adds a manual sample workflow and invalidates cached scan results through a new ruleset version (#2212).
- 8813eec: Add QNX driver and real-time rules for C / C++ sources: devctl and message length validation, client supplied copy and allocation sizes, unchecked `MsgReceive` and device mappings, allocation or blocking calls on real-time paths, and `InterruptAttach` use. Cached scan results are invalidated by the new ruleset version (#2211).
- 75c2a98: `secureflow doctor` now checks the QNX SDP 8.0 host toolchain (`QNX_HOST`, `QNX_TARGET`, `qcc`, `q++`, SDP version, QEMU or target connection) for QNX projects, with new `--qnx` and `--qnx-target` flags. Status labels are colored when the terminal supports it (#2210).
- c95e11c: Add adaptive watermark backpressure controller and priority load-shedding for scan queues (#2190).
- 1f6d3bd: Add adaptive sliding-window rate limiter with bounded eviction and quota headers (#2227).
- f1e61ea: feat(rules): detect privilege escalation policies in IAM and Kubernetes RBAC IaC manifests (#2160)
- 364bce1: Add deterministic prototype pollution and unsafe object merge detector (CWE-1321) wired into pattern security rules (#2208).
- 9a67346: Add CycloneDX 1.5 and SPDX 2.3 SBOM exporter with PURL, license, and dependency graph serialization (#2189).
- 38e86b1: feat(sbom): deterministic typosquatting, homoglyph, and dependency confusion detector integrated into SBOM supply-chain matching (#2176)
- 2601404: Add deterministic SARIF 2.1.0 importer and rule-severity normalizer for third-party static analysis ingestion (#2204).
- 6900cfe: feat(security): bounded TTL nonce and delivery-ID anti-replay store integrated into inbound webhook admission (#2188)
- c7fa6f1: Add inline source-code pragma suppression parser with rule-ID scoping, expiry dates, and audit trail (#2203).
- 7ebe16a: Add deterministic triage SLA aging and breach-escalation engine with severity budgets (#2209).

### Patch Changes

- 2f570f9: feat(landing): link the `@secureflow/api-client` npm package and the SecureFlow Security Scan GitHub Action (Marketplace) from the landing page navbar and the docs site version menu (#2170)
- 354497e: Fix `scan --staged` saving the diff-filtered result into the scan cache, which made a later full scan
  miss older violations in the same file. Entries already written this way can be removed with
  `secureflow cache-clear` (#2194).
- bd31652: Fix the Docker build failing in the `deps` stage, where the root `postinstall` needed files that
  stage never copies. The hook is now skipped there and `prisma generate` runs in `builder` as before (#2195).

## 3.19.0

### Minor Changes

- d4f292b: Add CI migration safety check (`npm run db:check-migration-safety`) that scans new migration SQL for destructive operations (`DROP TABLE`, `DROP COLUMN`, `ALTER COLUMN ... TYPE`, renames) and requires an explicit approved marker comment with a reason, along with safe migration guidance and expand-and-contract documentation in CONTRIBUTING (#2104).
- e05d864: docs(api): document API versioning policy and add RFC 8594 Deprecation and Sunset response headers (#2106)
- 1368fdd: feat(gate): break-glass override label with required reason, expiry and audit entry (#2094)

  - Implemented break-glass override evaluation in `src/lib/scanner/breakglass-override.ts`.
  - Supports configurable label (e.g. `secureflow:override`, `security-override`).
  - Verifies user authorization against configured `allowedRoles` (admin, maintainer, owner, write) and `allowedUsers`.
  - Requires a comment with a justification / reason for the override.
  - Automatically revokes the override when new commits are pushed or when the configured duration expires (defaults to 120 minutes).
  - When active, the GitHub check-run passes with a prominent `OVERRIDDEN` banner and conclusion `success`.
  - Adds an override banner to the PR comment and records an audit log entry in the database.
  - Integrated into `gate-config.ts`, `check-run.ts`, and `scanEngine.ts`.
  - Comprehensive unit tests in `src/lib/scanner/breakglass-override.test.ts`.

- 93177fc: feat(alerts): add Slack and Discord chat alerts for new critical findings with retry and deduplication
- 46f837b: Add `secureflow doctor` / `secureflow-cli doctor` command to diagnose environment variables, PostgreSQL and Redis connectivity, Prisma migration status, LLM key presence, and GitHub App permissions/webhook configuration with secret redaction (#2100).
- d016528: feat(cli): add doctor command for pre-scan diagnostics on Node version, git, config, and AI endpoint reachability
- ff8a675: feat(cli): deterministic secret redaction across SARIF reports and JsonExporter while preserving pre-redaction partialFingerprints (#2080)
- 325a5fd: feat(cli): add --watch mode with debounced file rescan, resolved finding tracking, and ignore filters
- a34f702: feat(rules): license compliance check for newly added dependencies (#2093)

  - Implemented deterministic license compliance checks in `src/lib/rules/license-rules.ts`.
  - Inspects newly added dependencies in manifest and lockfiles (`package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`).
  - Compares dependency licenses with a per-repository `allowList` and `denyList` configured in `.secureflow.json`.
  - Reports denied licenses as findings with package name and SPDX license ID (`SEC_LICENSE_DENIED`).
  - Reports unknown licenses as `'unknown'` (`SEC_LICENSE_UNKNOWN`) and does not treat them as denied.
  - Operates offline and deterministic by default without external registry calls, supported by offline known package dictionary and optional `packageLicenseOverrides`.
  - Integrated into `gate-config.ts`, `armor/scanner.ts`, and `scanner/scanEngine.ts`.
  - Added comprehensive unit tests in `src/lib/rules/license-rules.test.ts`.

- 65a9add: feat(rules): detect hidden Unicode characters and homoglyph identifiers in added code (#2089)

  Adds a new deterministic rule module (`src/lib/rules/unicode-rules.ts`) that scans only added
  lines in pull-request diffs for three classes of invisible/deceptive Unicode attacks:

  **SEC_UNICODE_BIDI_CONTROL** – Trojan Source (CVE-2021-42574)
  Detects bidirectional override and isolate control characters (U+202A–U+202E, U+2066–U+2069,
  U+200E, U+200F, U+061C) that change the visual rendering order of code, making malicious logic
  appear as harmless comments or strings. These are flagged as HIGH severity in **all** files,
  including documentation, because a bidi override in source code is unambiguously malicious.

  **SEC_UNICODE_ZERO_WIDTH** – Invisible zero-width characters (CVE-2021-42694)
  Detects zero-width spaces (U+200B), zero-width non-joiners/joiners (U+200C/U+200D), byte-order
  marks (U+FEFF), word-joiners (U+2060), soft hyphens (U+00AD) and similar invisible characters
  that can alter string values or parser interpretation while remaining invisible in diff views.
  Flagged as HIGH severity in code files.

  **SEC_UNICODE_HOMOGLYPH_IDENTIFIER** – Look-alike / mixed-script identifiers
  Detects identifiers that mix Cyrillic or Greek characters visually identical to Latin letters
  (e.g. Cyrillic 'а' U+0430 for Latin 'a', Greek 'ο' U+03BF for Latin 'o') allowing attackers
  to introduce shadow variables or function calls that look identical in review.

  ### Non-Latin file exemption

  Documentation, localization, and translation files are excluded from homoglyph/zero-width
  checks via a documented allow-list (`docs/**`, `*.md`, `locales/**`, `i18n/**`, `.po`, `.strings`,
  etc.). Custom allow patterns can be configured per repository via `.secureflow.json`.

  ### Configuration (`.secureflow.json`)

  ```json
  {
    "unicode": {
      "enabled": true,
      "disabledRules": ["SEC_UNICODE_HOMOGLYPH_IDENTIFIER"],
      "allowPatterns": ["legacy/unicode/**"]
    }
  }
  ```

  ### Integration
  - Wired into `scanEngine.ts` (`processScanJob`) with fingerprint-based deduplication against LLM findings.
  - Wired into `armor/scanner.ts` (`scanPullRequest`) in `allDeterministicFindings`.
  - `gate-config.ts` gains `resolveUnicodeRuleOptions()` and new `GateConfig` fields
    `unicodeRulesEnabled` and `unicodeAllowPatterns`.
  - All exports re-exported through `armor/scanner.ts`.

  ### Tests (`src/lib/rules/unicode-rules.test.ts`) – 15 tests all passing
  - Bidi controls produce HIGH findings naming code points (U+202E, U+2066, U+2069).
  - Zero-width chars produce HIGH findings naming code points (U+200B, U+200D, U+FEFF).
  - Cyrillic and Greek homoglyphs in Latin identifiers produce HIGH findings.
  - Allowed documentation/localization files are not flagged for homoglyphs.
  - Bidi controls are still flagged even in documentation files.
  - Custom `allowPatterns` from options are respected.
  - `disabledRules` and `enabled: false` both suppress findings correctly.
  - Config parsing from `.secureflow.json` via `parseSecureFlowConfig` + `resolveUnicodeRuleOptions`.
  - Multi-file runner gathers findings from all files.

- 1ba3949: feat(rules): deterministic pre-scan for dangerous API usage and disabled security controls (#2088)
- f5c51c5: feat(findings): add server-side pagination with page size selector, skeleton rows, and large dataset seed script
- 0580466: Add Columns & View menu with column visibility toggles, comfortable/compact row density switch, per-user localStorage persistence, and reset action for the Findings table (#2099).
- 96f32f5: feat(ci): add action.yml composite GitHub Action with inputs, outputs, PR comment automation, and documentation
- f20a780: feat(rules): add deterministic obfuscation, outbound destination, and sensitive filename detection (#2090 #2091 #2092)

  ## Obfuscation Detection (#2090)

  New rule module `src/lib/rules/obfuscation-rules.ts` with rule IDs:
  - `SEC_OBFUSC_DECODE_EXECUTE` — detects decode-and-execute patterns (`eval(atob(...))`, `exec(base64.b64decode(...))`, `Function(...)`, `eval(Buffer.from(...))`, PHP `eval(gzinflate(...))`)
  - `SEC_OBFUSC_LONG_BASE64_BLOB` — detects very long (≥ 200 chars) contiguous base64 strings not preceded by a data-URI prefix
  - `SEC_OBFUSC_LONG_HEX_BLOB` — detects very long (≥ 200 chars) contiguous hex strings

  Rules are skipped for lockfiles and configurable ignore paths. Minimum blob length is configurable.

  ## Outbound Destination Detection (#2091)

  New rule module `src/lib/rules/outbound-rules.ts` with rule IDs:
  - `SEC_OUTBOUND_RAW_IP` — detects raw IPv4 addresses in added lines (excludes RFC-1918 private ranges, loopback, and link-local)
  - `SEC_OUTBOUND_URL_SHORTENER` — detects URLs using well-known shortening services (bit.ly, t.co, tinyurl, etc.)
  - `SEC_OUTBOUND_PASTE_SITE` — detects URLs using paste / file-sharing sites (pastebin.com, hastebin, file.io, etc.)

  Custom allowed hosts configurable via `allowedHosts` in `.secureflow.json`.

  ## Sensitive Filename Detection (#2092)

  New rule module `src/lib/rules/sensitive-file-rules.ts` with rule ID:
  - `SEC_SENSITIVE_FILE_NAME` — detects committed files whose name or extension indicates secrets (`.env`, `id_rsa`, `.pem`, `.key`, `.p12`, `.sqlite`, etc.)

  Example/sample variants (`.env.example`, `.env.sample`, `.env.template`) are explicitly excluded. Custom allow-lists supported via `allowedFilenames` / `allowedPatterns`.

  ## Integration

  All three rule sets are integrated into the main scan pipeline (`src/lib/armor/scanner.ts` and `src/lib/scanner/scanEngine.ts`) and exported from the public scanner API. Rules run deterministically on added lines only and their findings are merged with LLM findings via fingerprint deduplication.

  ## Tests

  69 new unit tests covering all rule IDs, boundary conditions, ignore/allow overrides, and disabled-rule configurations:
  - `src/lib/rules/obfuscation-rules.test.ts` (16 tests)
  - `src/lib/rules/outbound-rules.test.ts` (17 tests)
  - `src/lib/rules/sensitive-file-rules.test.ts` (36 tests)

- aa5a945: feat(policies): link findings to policy guidance pages with 'How to fix' and short explanation (#2098)
- c295af8: feat(github): post inline review comments on exact diff line for critical and high findings with cap limit and duplicate prevention
- 349656b: feat(pr): optional PR review mode that requests changes when a scan is blocked (#2095)

  - Added opt-in pull request review mode in `src/lib/github/pull-request-review.ts`.
  - Submits a pull request review with `REQUEST_CHANGES` when the scan verdict is blocked in opt-in repositories.
  - Dismisses previous `CHANGES_REQUESTED` review(s) when the next scan passes.
  - Guaranteed never to submit an automatic `APPROVE` review under any circumstances.
  - Handles missing GitHub permissions or API failures gracefully with a logged warning, preventing scan job failures.
  - Supported configuration in `.secureflow.json` under `pullRequestReview`.
  - Integrated with `gate-config.ts` and `scanEngine.ts`.
  - Comprehensive unit tests in `src/lib/github/pull-request-review.test.ts`.

- c12f3b9: feat(github): maintain a single sticky PR comment tagged with hidden HTML marker, reflecting latest commit SHA and scan time
- 0a9d87b: feat(rules): add Docker Compose, Kubernetes privilege/capability escalation, and Terraform IAM wildcard security rules (#2111)
- 8b6a6e7: feat(sbom): add Yarn (Classic & Berry), Rust Cargo.lock, and Go go.sum lockfile parsers for multi-ecosystem SBOM scanning (#2081)
- db932f6: feat(sbom): deterministic SBOM snapshot diffing, version downgrade detection, and license drift analyzer integrated into scan comparison (#2110)
- e47a59f: feat(sbom): SPDX license expression parser and copyleft compliance policy engine integrated into SBOM format detection (#2079)
- 1c9086c: Generate and publish typed TypeScript API client in `packages/api-client` from `openapi.yaml` with typed fetch wrapper, example documentation using Personal API Token, and CI drift check (`npm run client:check-drift`) (#2105).
- 725c6ec: feat(webhooks): zero-downtime dual-key HMAC secret rotation with time-bounded grace windows (#2109)

### Patch Changes

- 61125d0: fix(github): fall back to per-file pagination when GitHub refuses to return the full PR diff (#2015)
- 2866bbf: Standardize VRAM test harness assertions and align `LOCAL_AI_MAX_QUEUE_WAIT_MS`, local fallback model chains, and insufficient-VRAM error reporting with `docs/local-inference.md` and `docs/helm-local-inference-vram-hpa.md` (#1950).

## 3.18.0

### Minor Changes

- c20a9a1: feat(cli): atomic write-into-place, cooperative lockfile protocol, and SHA-256 payload checksums for multi-process scan cache (#2070)
- 89413ed: Add JUnit XML (`--format junit`) and Markdown (`--format markdown`) report output formats with deterministic test reporting, secret masking, and CI/CD snippet documentation (#2021).
- c559ecf: feat(policies): DAG cycle detection and topological dependency graph resolver integrated into policy import validation and compliance evaluation (#2071)
- cf743e4: feat(rate-limit): O(1) space token bucket rate limiter with bounded LRU eviction integrated into Redis fallback (#2072)
- f347cba: feat(webhooks): dead-letter queue (DLQ), durable replay, and circuit breaker for outbound webhook deliveries (#2061)

  - Added `src/lib/webhooks/circuit-breaker.ts` implementing destination host circuit breakers with `CLOSED` -> `OPEN` -> `HALF_OPEN` state transitions, failure thresholds, and cooldown timers to prevent cascading socket exhaustion.
  - Integrated circuit breaker pre-flight checks and full-jitter exponential backoff in `src/lib/webhooks/outbound-dispatcher.ts`.
  - Added `src/lib/webhooks/dlq.ts` providing a durable dead-letter queue (DLQ) state machine, quarantine tracking, and single/batch replay capabilities.
  - Added admin management API routes for DLQ inspection and replay at `GET/DELETE /api/webhooks/dlq`, `POST /api/webhooks/dlq/replay`, and `POST /api/webhooks/dlq/[id]/replay`.
  - Documented all DLQ and admin webhook endpoints in `openapi.yaml`.
  - Integrated full DLQ management UI directly into `src/components/settings/outbound-webhooks-card.tsx` with live quarantined entry inspection, circuit breaker state badges, single-delivery redelivery, batch replays, and entry purging.

- 008a4c9: Harden streaming AI explanation and heist message flows against adversarial prompt-injection payloads across backoff and fallback paths, and add red-team regression coverage (#1949).

## 3.17.0

### Minor Changes

- 9c79012: feat(rules): AST-based semantic taint analysis for unescaped template string and dynamic query construction in CLI scanner (#2062)

  - Added `cli/src/ast-analyzer.ts` implementing intra-procedural AST taint propagation tracking sources (`process.env`, secret identifiers, user input) into sensitive sinks (database queries, shell executions, and credential loggers).
  - Added detection for rule `SECUREFLOW-010` (dynamic database query construction with unescaped taint), `SECUREFLOW-011` (credential identifier logged via template/concatenation), and `SECUREFLOW-012` (shell command execution taint).
  - Added sanitizer recognition (`maskSecret`, `redact`, `hash`, `encodeURIComponent`, `escape`) to eliminate false positives on sanitized expressions.
  - Integrated AST taint scanning seamlessly into `scanFile` for `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, and `.cjs` source files with full inline suppression support.

- 697ae7e: feat(cli): findings baseline file (.secureflow-baseline.json) and baseline management commands to suppress legacy violations (#2060)

  - Added `cli/src/baseline.ts` engine implementing SHA-256 fingerprinting, snippet normalization, and line-shift resilience for legacy finding suppression.
  - Added CLI subcommands `secureflow baseline create [path]` and `secureflow baseline update [path]`.
  - Added `--baseline [path]` scan argument allowing developers and CI workflows to fail only on newly introduced security findings.
  - Added SARIF v2.1.0 `baselineState` (`new`, `existing`, `absent`, `updated`) property integration and schema validation.

## 3.16.0

### Minor Changes

- 39bae6b: Add `secureflow scan --staged` mode and `secureflow hook install`/`uninstall` git pre-commit hook manager (#2020)
- f1e6951: feat(analytics): policy effectiveness report with hit counts and dismissal rate per policy (#2019)

  - Added policy effectiveness analytics service calculating total findings, false positive share, resolved share, open count, and average resolution time over selectable evaluation periods (7d, 30d, 90d).
  - Added classification thresholds: policies with >= 50% false-positive rate (minimum 3 findings) are flagged as `noisy`; policies with 0 findings in the period are marked as `inactive`.
  - Added CSV export functionality with formula-injection mitigation by neutralizing cells starting with `=`, `+`, `-`, or `@`.
  - Added authenticated API endpoints `/api/policies/effectiveness` and `/api/policies/effectiveness/export`.
  - Added `PolicyEffectivenessCard` UI to the Policies dashboard with metric counters, period switching, status filters, search input, and direct CSV download.

## 3.15.0

### Minor Changes

- 36f7713: feat(analytics): directory hotspot view showing where findings concentrate (#2018)
- d1878c1: feat(cli): add inline comment suppression directive engine to CLI scanner (#2051)
- 7df156a: feat(findings): git file rename and deletion tracking in auto-resolve engine to prevent orphaned findings and duplicate regressions (#2052)
- 2167bc5: feat(sbom): parse package-lock.json and pnpm-lock.yaml for resolved transitive dependency vulnerability scanning (#2050)

## 3.14.0

### Minor Changes

- b404179: feat(cli): project-specific custom regex rules with ReDoS protection

  - Added support for defining custom regex security rules in `.secureflow.json` (`rules` / `customRules`) with unique `id`, `pattern`, `globs`, `severity`, and `message`.
  - Added startup AST validation of custom rules reporting schema and syntax errors with line and column numbers.
  - Integrated ReDoS and catastrophic backtracking protection using sandboxed VM execution with configurable timeouts (`timeoutMs`, default 100ms) and string length bounds.
  - Added custom rule labeling across all terminal, SARIF, Markdown, HTML, and CSV exporters (`[Custom Rule: <id>]`).
  - Evaluated custom rule findings against configured `--fail-on` gating thresholds.
  - Documented two comprehensive examples (internal token format and banned APIs) in `README.md` and `cli/README.md`.

- 27cbf69: feat(security): encrypt stored code snippets and explanations at rest with an application key (#2016)

  - Encrypted `codeSnippet` and `explanation` columns in Findings table with AES-256-GCM using `ENCRYPTION_KEY` / `ENCRYPTION_KEY_FILE`.
  - Stored `encryptionKeyId` per row for unambiguous key mapping and seamless key rotation.
  - Added transparent decryption on finding reads via Prisma query extension and API/actions endpoints.
  - Maintained backward compatibility for existing unencrypted findings.
  - Added CLI migration script (`scripts/migrate-encrypt-findings.ts`) to encrypt existing records in batches.
  - Provided comprehensive documentation for zero-downtime key rotation (`docs/security/finding-encryption.md`).
  - Added strict startup validation failing clearly if encryption is enabled without a valid encryption key.

- 6601c63: feat(webhook): admin 'Redeliver' action for stored deliveries in the diagnostics page (#2013)

  - Added `redeliverWebhookDelivery` service executing `POST /app/hook/deliveries/{delivery_id}/attempts` using GitHub App credentials and JWT.
  - Added `/api/admin/webhooks/[id]/redeliver` API route protected by admin session authorization.
  - Added rate limiting (10 attempts per minute per admin) and audit logging (`WEBHOOK_REDELIVER` action in `AuditLog`).
  - Added responsive 'Redeliver' button to delivery diagnostics page for eligible rejected, failed, or repository-disabled events.
  - Handled errors gracefully including missing permissions, expired 3-day retention windows, and network failures.

- 861d82f: fix(github): handle primary and secondary GitHub API rate limits with throttling and retry-after (#2014)

  - Integrated `@octokit/plugin-throttling` with handlers for GitHub primary and secondary API rate limits.
  - Bounded retry-after delays with configurable maximums and automatic retries.
  - Delayed and backed off queue jobs rather than moving them to DLQ on rate limits.
  - Added GitHub API throttle metrics exposed in Prometheus (`secureflow_github_throttle_primary_total` and `secureflow_github_throttle_secondary_total`).
  - Sanitized logged limit requests by redacting tokens, authorization headers, and excluding payloads.

### Patch Changes

- 21a4dd6: ci(security): harden SecureFlow's GitHub Actions workflows with SHA pinning, least privilege, actionlint, and zizmor (#2017)

  - Pinned every third-party GitHub action to immutable 40-character commit SHAs with semantic version comments across all 13 workflows.
  - Enforced top-level `permissions: contents: read` across all workflow files and restricted write permissions strictly to the jobs that require them.
  - Added `actionlint` and `zizmor` lint jobs to the Core CI pipeline to enforce workflow correctness and security best practices on pull requests and pushes.
  - Fixed CodeQL initialization inputs and sanitized script inputs to prevent template injection vulnerabilities.
  - Added `persist-credentials: false` to checkouts to safeguard GitHub Actions tokens.

- 61fcf12: docs: add architecture guide and component data flow (#2046)

  - Comprehensive architectural specification explaining how the CLI, GitHub Action, Dashboard, and AI layer connect.
  - End-to-end data flow Mermaid diagrams illustrating the full pipeline from code push to dashboard display.
  - Failure handling topology, dead-letter queues (DLQ), and circuit breaker documentation.
  - Contributor extension guide with step-by-step instructions for adding rules, AI providers, and dashboard pages.
  - Updated README.md with cross-links to the Architecture & Contributor Guide.

- c26b638: Report safe stderr diagnostics when threat-intelligence cache or local CISA
  catalog deserialization fails, distinguish ordinary absence from unreadable or
  invalid files, and document offline recovery without changing valid fallback
  policies.
- c838faf: chore(helm): [NSoC_2026] validate networkpolicy and egress templates against retention cronjob and worker pods (#1954)

## 3.13.0

### Minor Changes

- b644f7d: feat(cli): add scan progress indicator, --quiet, and --verbose flags

  - Display real-time progress indicator on stderr during file scanning when attached to an interactive terminal, automatically disabled when output is piped or redirected.
  - Add `--quiet` (`-q`) flag to suppress progress, spinners, and informational logs, outputting only scan summaries and errors.
  - Add `--verbose` flag to display per-file execution timing and skipped file details.
  - Disallow combining `--quiet` and `--verbose` with a clear usage error.

- c56d35f: feat(scanner): second verification pass for CRITICAL findings before a PR is blocked (#2007)
- 8bc8978: Attach standard CWE identifiers (e.g. CWE-798, CWE-89) to findings, include them as SARIF rule tags, add them to compliance exports, and display them as clickable MITRE badges in the findings dashboard (#2008).
- 88dc2c2: feat(rules): flag risky newly added dependencies in package manifests (typosquatting, install scripts) (#2003)
- 5ff41e5: feat(scanner): configurable surrounding context lines for diff hunks (#2006)
- de154ce: feat(rules): deterministic infrastructure-as-code checks for Dockerfile, Kubernetes and Terraform changes (#2004)
- d8aa1d8: feat(config): installation-level default settings that repositories inherit and can override (#2010)
- e23fe41: feat(notifications): in-app notification center with @mentions in finding notes and assignment alerts (#1979)
- bf3e17d: feat(queue): per-installation concurrency limits and round-robin fair scheduling (#1980)
- d92cb5d: feat(github): add hidden HTML marker, commit SHA, and scan time to sticky PR comments
- 678e959: feat(scanner): configurable scan time budget and partial results (#1981)
- 9775e5e: feat(scanner): built-in default ignore patterns for lockfiles, minified bundles, vendored code and snapshots (#1983)
- 54f33ac: Add nightly scanner LLM stability evaluation check that re-scans golden fixtures across iterations, reports per-sample stability percentages, highlights runs below threshold, and publishes results to GitHub Actions job summaries (#2009).
- cd99460: feat(scans): scheduled baseline scan of the default branch (#2011)

  - Added opt-in scheduled baseline scanning for default branches in repositories.
  - Implemented baseline file limit bounds (1-200, default 50) and frequency scheduling (daily, weekly, monthly).
  - Distributed baseline scan jobs using fair queue scheduling across installations with concurrency limits.
  - Tagged baseline findings with `BASELINE` and stored them under dedicated baseline container (`prNumber: 0`), preventing them from blocking PR checks.
  - Added Baseline Findings dashboard tab and filterable queries in findings management.
  - Added scheduled baseline settings section and manual "Run Baseline Scan Now" action in settings dashboard.

- dd4da91: feat(config): skip draft pull requests and selected authors (bots) through .secureflow.json (#1982)
- ac0100a: feat(pr): post remediation as GitHub suggested-change blocks when the fix is a small safe edit (#2005)
- f4a6d7f: feat(ai): verify generated patches apply cleanly before showing them (#1977)
- f31e556: feat(rules): deterministic security checks for changed GitHub Actions workflows (#2002)

### Patch Changes

- 9c86afd: feat(pr): minimize outdated comments and delete-old-and-create sticky report on pushes (#2012)

  - Added `replaceSecureFlowComment` and `deleteCommentSafely` to delete old SecureFlow comments before posting a clean new report comment.
  - Added `minimizeOutdatedComment` using GitHub GraphQL `minimizeComment` mutation to mark stale comments as OUTDATED.
  - Added `findAllSecureFlowComments` to reliably discover all historical comments across pagination.
  - Added support for `replaceOldComments` option in `upsertSecureFlowComment`.
  - Handled graceful fallback when old comments were deleted or when deletion API permissions are restricted.

- e20ffff: verify(docker): [NSoC_2026] verify Dockerfile and heist prompt-guard suites without regression (#1794)

## 3.12.0

### Minor Changes

- 0fba786: Show CODEOWNERS attribution for active pull request findings using the base revision.
- 493232f: ci(release): sign container images with cosign and attach SBOM and provenance attestations (#1926)
- e52c1f7: feat(findings): create a GitHub issue from a finding with a redacted, pre-filled description (#1987)
- ce86d37: feat(triage): assign findings to a team member and add an 'Assigned to me' filter (#1921)
- 6dceb03: feat(triage): add reviewer notes (comment thread) to a finding (#1920)
- 6d57ec2: feat(triage): [NSoC_2026] finding triage dismissal, stable fingerprinting, and scan-time suppression (#1702)

  - Validate triage dismissal action with required category (`FALSE_POSITIVE`, `ACCEPTED_RISK`, `WONT_FIX`) and min 5 characters reason.
  - Enforce deterministic content fingerprinting ignoring line numbers to maintain suppression across line shifts.
  - Suppress dismissed findings in scan pipeline, preventing PR check blocks and excluding them from risk scores.
  - Display suppressed findings count in PR comment report.
  - Include end-to-end integration test coverage for all #1702 acceptance criteria.

- 62aaa6d: feat(scanner): handle zero analyzed files in PR scan with neutral check run and descriptive message
- 0180f10: feat(auth): add read-only Viewer and Triager roles for installation members (#1922)
- 6b077c4: feat(scans): compare two scans of the same pull request to show what is new, fixed or unchanged (#1923)
- c647920: feat(scanner): per-finding confidence score and configurable threshold for PR comment (#1924)
- ae063ad: feat(scanner): detect the language and framework of each changed file and pass it as scan context (#1925)
- fa10c3d: feat(config): [NSoC_2026] add schema.json for .secureflow.json validation (#1917)
- e850dc3: feat(webhook): add a webhook delivery diagnostics page showing recent events and why they were ignored (#1928)

### Patch Changes

- 5c2896a: Add devcontainer and Codespaces configuration with Docker Compose for one-click contributor setup (#1985).
- 94c2041: Add Helm values.schema.json validation and negative CI tests to reject invalid chart configurations (#1984).
- 2a63bea: Separate expired suppression rules from active rules in the admin console and require explicit renewal with a future expiry before editing them.
- 7f034f5: test(helm): add helm-unittest and chart-testing checks for the Helm chart in CI (#1927)

## 3.11.0

### Minor Changes

- fd11fd4: feat(cli): add LRU eviction, TTL expiry, max storage limits, and cache-prune/cache-stats commands to scan cache (#1934)
- 94726bd: feat(cli): add recursive directory scanning with workspace path sandboxing and non-git fallback (#1933)
- 491ecb1: feat(cli): add --fail-on severity thresholds, exit codes (0, 1, 2), and one-line severity count summary
- 1e57feb: feat(ui): make the dashboard tables usable on phones (card layout, sticky headers, horizontal scroll hints) (#1929)
- c9fb1c1: feat(policies): backtest a changed policy against recent scans to preview its impact (#1892)
- c8a0be0: Add Export CSV and Export JSON buttons to findings dashboard with active filters, sorting, and full streaming support
- a7ae4d0: feat(cli): support gitignore-style .secureflowignore with default ignores, negation, and verbose skipped file counts (#1827)

### Patch Changes

- d03d4bb: fix(armor): isolate deterministic secret fingerprints by repository and normalize whitespace line-drift (#1935)

## 3.10.0

### Minor Changes

- 4e87c9e: Add content hash and ruleset version caching to SecureFlow CLI. Results are stored in `<repoRoot>/.secureflow/cache` keyed by file SHA-256 and ruleset version, skipping unchanged files on repeat scans. Supports `--no-cache` to bypass caching, `secureflow cache-clear` to wipe stored entries, and safely ignores or cleans corrupted cache entries.
- 03e2599: feat(cli): integrate repository configuration generator and schema validator into secureflow CLI (#1898)

  - Enhanced `secureflow --init` to generate `.secureflow.json` and `.secureflowignore` with helpful comments and sensible defaults alongside git hook initialization.
  - Added interactive and non-interactive setup with language auto-detection and flags (`--severity`, `--ignore`, `--languages`, `--force`).
  - Enforced overwrite safety: existing configuration files are never overwritten without explicit user confirmation or `--force`.
  - Added `secureflow validate` / `secureflow-cli validate` to validate `.secureflow.json` and `.secureflowignore` against shared schemas.
  - Line-number error reporting: unknown keys, invalid severities, and invalid globs are reported with exact file, line, and column numbers, exiting non-zero on failure.
  - Shared schema and comment-stripping parser between server (`gate-config.ts`) and CLI via `secureflow-cli/contracts`.

- 66885ca: feat(triage): bulk dismiss several findings at once with one shared reason (#1889)
- fe24fd5: feat(observability): add OpenTelemetry distributed tracing across webhook, queue, scan, AI, and GitHub API (#1897)
- 90b8615: feat(config): support *_FILE variants for secrets in Docker and Kubernetes (#1893)
- 0e48258: feat(triage): installation-wide suppression rules for a finding type or file pattern (#1891)
- 81616d8: feat(triage): optional expiry date for dismissed findings with auto-reopen, audit logging, and dashboard filter (#1890)
- 0145d26: feat(api): add GET /api/version endpoint, dashboard footer version, and safe upgrade guide (#1896)
- c097ad9: feat(security): [NSoC_2026] add operator clearance, Groq action sanitization, CLI patch rate-limiting, and optimized incident logging (#1819)
- f25ff25: ops(db): add db:backup, db:restore and db:verify-backup CLI tools with safe restore guards and scheduled automation guides (#1895)

### Patch Changes

- cbf6e5e: fix(worker): graceful shutdown on SIGTERM/SIGINT with in-flight scan recovery and Helm termination grace period (#1894)

## 3.9.0

### Minor Changes

- 42e5e04: Add cursor pagination and broken-link pinpointing to /api/admin/audit/verify (#1796).
- f98cfbd: Add stale-while-revalidate fallback and threatIntelSource telemetry to threat intelligence cache during MCP scans (#1795).
- 43a42ef: feat(dashboard): per-repository security health overview with trend (#1870)
- 933cf49: feat(helm): [NSoC_2026] add local AI inference VRAM resource limits and queue HPA triggers to worker chart (#1797)
- 3c46ebf: Add automated bundle size budgets, @next/bundle-analyzer, and Lighthouse CI quality gates (#1872).

  - Added `@next/bundle-analyzer` integration opt-in via `ANALYZE=true` and `npm run analyze`.
  - Configured per-route JavaScript bundle size budgets and growth thresholds in `bundle-budget.json`.
  - Added `scripts/check-bundle-budgets.ts` to inspect Next.js build manifests and enforce budget thresholds in CI.
  - Configured Lighthouse CI audits on authentication and dashboard pages in `lighthouse-budget.json` and `.lighthouserc.json`.
  - Added `scripts/lighthouse-summary.ts` to output formatted audit results into GitHub Actions job summaries (`$GITHUB_STEP_SUMMARY`).
  - Added budget adjustment policies and justification documentation in `CONTRIBUTING.md`.

### Patch Changes

- 0badba3: Add Playwright visual regression snapshot testing for key dashboard pages (#1871).

  - Added `toHaveScreenshot` snapshot test suite (`e2e/visual-regression.spec.ts`) for key dashboard pages with masked dynamic content, frozen clock, and disabled animations.
  - Stored baseline snapshots in `e2e/__screenshots__/`.
  - Added dedicated `test:visual` and `test:visual:update` scripts.
  - Added opt-in CI workflow (`.github/workflows/visual-regression.yml`) with automated diff artifact uploading on failure.
  - Documented baseline review and update procedures in `CONTRIBUTING.md`.

## 3.8.0

### Minor Changes

- 0dbbe86: Improve accessibility (a11y) across severity badges, tables, and charts to comply with WCAG AA. Ensure interactive elements are keyboard reachable with visible focus rings, add ARIA labels to icon buttons, severity badges, and charts, enforce non-color indicators (icons and text) alongside severity colors, fix light-mode and dark-mode text contrast ratios, and provide automated axe-core audits.
- 79a54a1: Automatically mark findings as resolved when a later push removes them (#1869). After each completed full scan of a pull request, compares new finding fingerprints with open findings from earlier scans of the same pull request. Findings whose fingerprint is no longer detected are marked as `RESOLVED`, recording the resolving commit SHA, timestamp, and audit trail. Dismissed findings maintain their dismissed status, and failed or partial scans never resolve findings. The dashboard displays "resolved by commit <sha>" on finding badges and cards, and average resolution time is computed and surfaced in the analytics dashboard.
- 596ee63: Handle GitHub `check_run` and `check_suite` rerequested events to trigger manual scan re-runs (#1863). Clicking "Re-run" on a SecureFlow check run or check suite starts a new scan that updates the existing check run and pull request comment. Foreign check runs from third-party apps are safely ignored. Re-requests share the same signature verification, HMAC checking, delivery deduplication, and per-PR distributed locking as the synchronize path, preventing duplicate concurrent scans under rapid clicks. Audit logs record manual re-run triggers.
- 61be29a: Publish scan findings to GitHub Code Scanning via SARIF upload API (#1865). Adds a per-repository opt-in setting ("Publish findings to GitHub Code Scanning") in Settings (`/dashboard/settings`). Following a scan, findings are exported as SARIF v2.1.0 and uploaded to GitHub's code scanning API for the commit SHA and ref with stable tool name, rule IDs, and fingerprints to prevent duplicate alerts. Secret values and tokens are strictly sanitized using `maskFindingText` before upload. Missing permissions (`security_events: write`) or disabled Advanced Security are surfaced as actionable warnings on the repository card without failing the scan check run.
- 4018984: Track finding age and show overdue indicators by severity. Compute finding age from creation date, display age and overdue badges on the Findings dashboard, show overdue finding count on the Analytics page, and support configurable target thresholds via environment variables with validation.
- 9ff261b: docs(observability): ship a ready-made Grafana dashboard and optional Helm ConfigMap for existing metrics (#1784)
- cc3be99: feat(mcp): [NSoC_2026] gracefully handle client disconnections and add liveness checks (#1769)
- 0f4671f: Support GitHub Merge Queue by handling the `merge_group` webhook event (`checks_requested`). Automatically reports the required check run `SecureFlow Scan` on the merge group head SHA, reusing previous PR scan results when diff content is unchanged or executing a fast scan of the combined diff against the base-branch policy gate.
- bcb3ce7: Support signed outbound webhooks for scan and finding events (#1866). Allows users to register one or more HTTPS endpoints with selected events (`scan.completed`, `scan.blocked`, `finding.created`, `finding.dismissed`). Requests are signed with an `X-SecureFlow-Signature` HMAC-SHA256 header using a per-endpoint secret shown once at registration, and include event ID and timestamp for replay protection. Delivery is asynchronous with short timeout, retries with exponential backoff, and a delivery log visible in Settings. Enforces strict SSRF protection by blocking private, loopback, and link-local addresses upon saving and dispatch, with zero code snippets or secrets included in payloads.
- d3e0733: Add Personal API Tokens with granular scopes, expiry, and last-used tracking (#1867). Users can generate named Bearer tokens (`sft_...`) with customizable expiry (30, 90 days, or custom date) and granular permissions (`findings:read`, `findings:write`, `scans:read`, `scans:write`, `policies:read`, `policies:write`, `audit:read`). Tokens are displayed once at creation and stored exclusively as SHA-256 hashes in PostgreSQL. API routes enforce required scopes (returning 403 on insufficient permissions) and validate token status (returning 401 on expired or revoked tokens). Successful requests record `lastUsedAt` and `lastUsedIp`, rate limiting is enforced per token, and token creation/revocation lifecycle events are captured in the tamper-evident audit log.
- 00fde54: Scope policies to paths in `.secureflow.json` for monorepos (#1868). Extends `.secureflow.json` with an optional `policyScopes` list where each entry specifies file path globs and either `enable` or `disable` lists of policy names. Files matching a scope only receive the policies allowed for that scope before the diff is sent to the scanner. Scopes are read exclusively from the base branch, invalid globs and unknown policies produce warnings without crashing scans, and applied scopes are reported in pull request comments.
- b21ab06: feat(reports): generate weekly security digest summarizing findings and trends via Brevo mailing service (#1788)

### Patch Changes

- ed5f408: Add comprehensive contributor guide in CONTRIBUTING.md and link from README.md. Documents system prerequisites, 2-minute quickstart to set up and run tests with zero external credentials, instructions for building and running the CLI and Mission Control dashboard (mock mode, Docker Compose, local Postgres), explanations and concrete examples for `level1`, `level2`, and `level3` difficulty labels, branch naming conventions, Conventional Commits, and PR checklist guidance.

## 3.7.0

### Minor Changes

- f9cc22a: Follow NO_COLOR specification and automatically detect non-interactive terminals to disable ANSI color formatting, with `--color` to force color on and `--no-color` to explicitly disable it.
- 891037b: Add `--since REF` option to scan only files changed versus a git reference (e.g. `--since origin/main`). Includes added, copied, modified, and renamed files while skipping deleted files, and fails with clear user guidance when outside a git repository or when the specified git ref does not exist.
- 9fca054: Add environment variables (`AI_PROVIDER`, `AI_MODEL`, `AI_BASE_URL`) for remediation and explanation models with startup validation and verbose active model logging.
- 7fcdfb7: Add side-by-side vulnerable code and remediation review view per finding with highlighted affected lines, line number gutter, secret masking, one-click copy buttons for code and suggested fix, direct shareable URL route with copy link button, graceful empty state handling for missing code context, a dedicated not-found page for missing findings, and navigation links from the findings table rows.
- ec2109f: Refresh the latest scanned PR verdict and existing SecureFlow check after a repository owner suppresses or reopens a finding. Store scan context in Prisma migration `20261117084000_finding_triage_scan_context`, allow optional notes with a required dismissal category, and preserve suppression across rescans.
- cf20549: Support GitHub Enterprise Server through configurable API and web base URLs (#1809). Adds `GITHUB_API_URL` (defaulting to `https://api.github.com`) and `GITHUB_WEB_URL` (defaulting to `https://github.com` or custom instance origin), validates them with the typed environment schema, routes all Octokit and GitHub App client calls through the configured API base URL, ensures comments, notifications, and dashboard links use the configured web URL, rejects non-HTTPS URLs in production mode, and documents setup in `docs/setup.md`.
- f7504d0: Support reasons and expiry dates for `.secureflowignore` entries (#1811). Allows ignore patterns to specify an optional `reason` and optional `expires` date (via bracket syntax `[expires=YYYY-MM-DD]: <reason>`, comment syntax, colon separator, or JSON entries) while maintaining backward compatibility with plain patterns. Expired entries are no longer applied and are reported in the pull request comment so they can be reviewed. Entries without reasons emit a scan log warning, and invalid dates are reported safely without crashing the scan.
- 7e45a3d: Add saved filter views and shareable URL query state for the Findings table. Active filters (severity, status, repository, type, search, sort, date range) sync to URL parameters, query parameters are validated on the server with fallback to defaults, and users can save, apply, and delete private named filter views.
- 11cd06b: Add golden-file regression test suite for scanner prompts (#1807). Adds 12 code samples (positives and negatives covering hardcoded secrets, SQL injection, wildcard CORS, root containers, command injection, path traversal, and safe code) with recorded Groq LLM fixtures, CI unit tests running without network or real API keys, an opt-in live prompt regression runner (`npm run test:prompts:live`) with readable diff reporting and `--update` support, and updated documentation in CONTRIBUTING.md.
- a56ff09: Add Light, Dark, and System theme options in the application header with persistent user preference in localStorage. Default to system preference, avoid flash of wrong theme on first paint via inline blocking script, ensure high contrast across severity badges and UI cards in both themes, and handle dynamic system color-scheme changes.
- 7068da5: Add k6 load test suite for webhook endpoint with documented thresholds (#1810). Adds `load-tests/webhook.k6.js` and `load-tests/helpers/signature.js` to simulate ramping GitHub pull request webhook traffic with authentic HMAC-SHA256 signatures and synthetic repository data, defines p95 response time (< 500ms) and failure rate (< 1%) thresholds, adds an opt-in manual GitHub Actions workflow (`.github/workflows/webhook-load-test.yml`), and documents local Docker Compose execution and metric interpretation in `docs/load-testing.md`.

### Patch Changes

- dd6e654: Add comprehensive architecture documentation and Mermaid diagrams in docs/architecture.md (#1808). Includes end-to-end webhook-to-check-run sequence diagram, system component topology, failure routing (DLQ, circuit breaker), simplified PostgreSQL data model, and links from README.md and CONTRIBUTING.md.
- a792a38: Add snapshot test suite and deterministic fixtures for CLI output formatting to catch accidental layout, border, badge, and summary regressions with color disabled.
- 00aae29: Add Dependabot configuration for npm package folders and GitHub Actions with weekly grouped updates, add a scheduled and on-demand workflow running npm audit that fails on high or critical advisories, and document maintainer triage procedures.
- 5695aa6: feat(reports): [NSoC_2026] add themed heist metrics and one-click shareable report export (#1711)
- 4b196df: Sync severity, status, search text, and sort order with URL query parameters on the findings table. Restore active filters on page load, fallback invalid query parameters to defaults without crashing, enable browser back/forward history navigation, and add a Clear filters button.

## 3.6.0

### Minor Changes

- b2b554b: feat(cli): [NSoC_2026] allow choosing between Blank and Husky in secureflow --init (#1758)
- 79de755: feat(onboarding): add first-run checklist that confirms installation, policies and a test scan (#1787)
- 232d606: ci(db): fail build on schema-migration drift, add `npm run db:check-drift` script, and document in CONTRIBUTING.md (#1691)

### Patch Changes

- 6ca8597: fix(ai): wire request abort signals into local model generation and enforce semaphore-based VRAM concurrency queue (#1753)
- c08b715: fix: serve a neutral SVG when the public badge database lookup fails, and copy absolute badge URLs from the current app origin (#1791)
- 52170d5: feat(helm): [NSoC_2026] tighten worker pod egress rules and document required endpoints in deployment guide (#1767)

## 3.5.0

### Minor Changes

- 3d7ea4a: Implement circuit breaker protection and static fallback management for AI inference calls across remediation patch, security explanation, and Web3 explanation flows (#1768).
- 75c0e19: Implement automated DLQ replay mechanism and telemetry for ArmorIQ events (#1765)
- 282c068: Add native SARIF export format support in secureflow-cli (#1766)

## 3.4.0

### Minor Changes

- 83cbc3a: Enforce workspace path sandboxing and incremental diff scanning in MCP server (#1752)
- 8f8010c: Include cryptographic fingerprints and remediation patch hunks in SARIF exports (#1754)
- d121fa2: add stale-while-revalidate fallback and checksum verification to threat intel cache (#1750)

### Patch Changes

- e8f13a7: fix(armoriq): [NSoC_2026] queue unverified intents to DLQ on circuit breaker trip (#1751)
- 56d1a06: feat(testing): [NSoC_2026] display failed test file names at end of test run (#1719)
- 01f98ac: Restrict worker egress when chart NetworkPolicy is enabled: require explicit public IPv4 destination CIDRs, preserve DNS and same-release database connections, exclude private and metadata addresses, and test worker PDB selectors. No database migrations or AI flow changes.

  Restore CI validation with a non-production Helm secret fixture, readonly Vitest reporter inputs, and Prisma 7 drift options using a separate ephemeral shadow database.

## 3.3.0

### Minor Changes

- 6486f3b: feat(cli): [NSoC_2026] upgrade secureflow --init to run npm init and husky init before hook setup (#1731)

## 3.2.0

### Minor Changes

- 7a77aea: feat(cli): [NSoC_2026] design beautiful terminal greeting for secureflow --init (#1732)

## 3.1.0

### Minor Changes

- 3be7865: integrate ArmorIQ intent verification hooks and granular policy guardrails in CI (#1710)
- 5656a5f: add interactive TUI warning tables, progress spinners, and --init husky ergonomics (#1712)
- 69d2f56: add end-to-end Playwright testing and AI evaluation pipeline (#1714)

## 2.13.0

### Minor Changes

- 774bb2a: expose Web3 explanations and AI remediation patch tools in CLI MCP server (#1698)
- d1135f1: Add offline local-model and silent audio fallback for audio-debrief and explain-stream when cloud APIs or circuit breakers trip (#1701).
- d67ead6: Back circuit breaker state store with Redis across multi-replica Kubernetes pods with graceful in-memory fallback (#1699).

## 2.12.0

### Minor Changes

- 11fe32b: Support expiring inline suppression directives (`// secureflow-ignore[expires=YYYY-MM-DD]: reason`) with clock injection, boundary validation, and PR report updates.
- c5cf964: Expand MCP server with threat intelligence lookup, OASIS SARIF v2.1.0 export, and AI remediation patch generation tools (#1682).

## 2.11.0

### Minor Changes

- 6d63a45: Add fallback and VRAM pressure test suites for streaming AI flows (heist-message-stream and security-explanation-stream).

## 2.10.0

### Minor Changes

- 4951070: Add comprehensive rendering, skeleton layout, and aria-busy accessibility unit tests for Admin Portal loading states across admin, logs, queue, and users.
- 783e8da: Add SBOM scanning (`secureflow sbom <file>`) and Web3 smart contract explanation (`secureflow explain --web3`) subcommands with background job status polling and local resilience fallbacks.
- 79b099d: Implement deterministic secret pre-scanner (`src/lib/armor/precheck.ts`) running prior to LLM analysis for fast, offline-resilient credential detection and redaction.

## 2.9.0

### Minor Changes

- b784e7c: Add loading.tsx suspense skeleton and server component test suite page.test.tsx for dashboard/policies route.

## 2.8.1

### Patch Changes

- adeef61: Added dedicated resilience, circuit-breaker, and provider outage test suites for `/api/findings/[id]/explain-stream`, `/api/findings/[id]/audio-debrief`, `/api/voice-alerts/stream`, and `/api/heist-transmission` (#1553).
- 7a4ee45: Added comprehensive Playwright E2E test suite in `e2e/cli-scan-triage.spec.ts` covering CLI scan uploads (`/api/cli/scan`), findings validation, and dashboard finding triage dismissal persistence on reload (#1555).
- 6fff754: Reject conflicting Helm secret providers in schema validation and template rendering, including existing Secret references combined with controller-managed secrets.

## 2.8.0

### Minor Changes

- 3ec7145: Finding Triage & Dismissal (#1528):

  - Added `DISMISSED` triage status with dismissal reason categories (`FALSE_POSITIVE`, `ACCEPTED_RISK`, `WONT_FIX`).
  - Enforced required reason notes on dismissal actions.
  - Supported stable fingerprint-based scan-time suppression so dismissed findings do not block pull requests or Check Runs.
  - Added previously dismissed findings reporting in pull request comment summaries.
  - Recorded full audit trail in Vault Logs with actor, finding, dismissal reason, note, and timestamp.
  - Added dashboard triage controls for dismissing and reopening findings.

- 0006f70: Expose read-only MCP source scanning with bounded entropy sensitivity and redacted SARIF, JSON, text, CSV, HTML and Markdown exports.

## 2.7.0

### Minor Changes

- 2ee9608: feat(admin): add granular route-level error boundaries for /admin/logs, /admin/queue, and /admin/users (#1527)
- 948311f: Refine secret detection regex patterns and add entropy filtering to suppress benign placeholder tokens (#1512)
- 9788696: Add Playwright E2E test suites for GitHub webhooks, generic inbound webhooks, and compliance exports (#1524)

## 2.6.0

### Minor Changes

- 2a1f329: Add ArmorIQ circuit breaker protection and comprehensive resilience test suite for bulk remediation (#1488).
- d01dd1c: Add loading.tsx and page.test.tsx server component tests to dashboard/ai-health (#1498).
- f82dd2a: feat(api): add base REST handler for single finding at /api/findings/[id] (#1465)

  - Implement GET (fetch full finding detail with ownership check), PATCH (update triage status/severity), and DELETE (permanent removal with audit log)
  - All operations scope to the authenticated session user via the relation chain to prevent IDOR attacks
  - Dual-tier rate limiting: IP-based outer guard + per-user inner guard
  - New route test file with 17 test cases covering auth, ownership, validation, rate limiting, and success paths
  - Updated `docs/api.md` and `openapi.yaml` with full endpoint documentation

- d6117d6: feat(policy): configurable pull-request gate per repository via .secureflow.json (#1491, #1470)
- 89728c0: Add a bounded, validated get_remediation_context MCP tool for caller-provided history, with explicit application-rate denominators and no inferred production statistics. Document the stdio JSON-RPC tools and test calls through the real SDK transport.
- e45d814: Add optional expiry to finding dismissals with active suppression filtering and UI controls (#1503).
- 07eb7d2: feat(tts-cache): add database-backed persistence layer and rate limiting for ElevenLabs audio debriefs (#1377)

  - Add `AudioDebriefCache` Prisma model for durable audio storage mapped to finding content hashes
  - Implement `src/lib/findings/audio-debrief-db.ts` with multi-tier cache (in-memory -> Redis -> database)
  - Upgrade `getCachedAudioDebrief` and `setCachedAudioDebrief` to support persistent DB cache fallback
  - Add per-user rate limiting on `/api/voice-alerts/stream` to prevent reconnect quota exhaustion
  - Add comprehensive test coverage in `src/app/api/findings/[id]/audio-debrief/route.test.ts` and `src/app/api/voice-alerts/stream/route.test.ts`

- 4789a88: Add comprehensive unit test suites for db-client.ts, instrumentation.ts, and prompt-injection-payloads.ts (#1500).
- 9665a2e: feat(webhooks): add GitLab and Bitbucket webhook ingestion handlers (#1466)

  - Implement `src/app/api/webhooks/gitlab/route.ts` with X-Gitlab-Token timing-safe validation
  - Implement `src/app/api/webhooks/bitbucket/route.ts` with HMAC-SHA256 X-Hub-Signature verification
  - Add `src/lib/webhooks/gitlab-verification.ts` with verification helpers (timing-safe token comparison, event type guards, safe log labels)
  - Add `src/lib/webhooks/bitbucket-verification.ts` with HMAC helpers, signature parsing, and event routing
  - Add unit tests for both verification libraries (47 tests across 2 files)
  - Add integration route tests for both routes (19 tests across 2 files)
  - Updated `docs/api.md` and `openapi.yaml` with full endpoint documentation
  - New env vars: `GITLAB_WEBHOOK_TOKEN`, `BITBUCKET_WEBHOOK_SECRET`

### Patch Changes

- 32cb882: test(dashboard): add server page unit tests for Analytics and Audit routes (#1469)

  - Add `src/app/dashboard/analytics/page.test.tsx` testing server-side session authentication guards, query param range parsing (7, 30, 90 days), data aggregation prop forwarding to `AnalyticsClient`, and empty state handling
  - Add `src/app/dashboard/audit/page.test.tsx` testing session auth redirection, Prisma parallel counts for monitored repositories and recent system actions, user display name fallbacks, and prop passing to `AuditLogTable`

- 20fa9c8: Add scan/date and scan/severity/date Finding indexes for analytics windows and severity-bucket reads in migration 20261103070000_finding_analytics_indexes. Replace the redundant scan/severity index while preserving its equality prefix.
- 6cc851e: Add route-level `loading.tsx` and `error.tsx` boundaries to the finding detail and AI remediation pages.

## 2.5.0

### Minor Changes

- 52bd6fd: **Breaking for some senders.** `POST /api/webhooks` and `POST /api/webhooks/generic` no longer admit a legacy `sha256=` signature computed over the bare body. That digest covers no timestamp, so a captured request could be replayed at any later time by setting `X-SecureFlow-Timestamp` to the current time, and any timestamp-bound digest doubled as a bare digest of the body `<t>.<body>`. v1 signatures (`t=<unix>,v1=<hex>`) and legacy digests over `<unix>.<body>` (what `signOutboundWebhook` sends) are unaffected. Senders that cannot switch yet can be re-admitted with `WEBHOOK_ALLOW_UNBOUND_LEGACY_SIGNATURES=true`; `withWebhookGuard`, `verifyWebhookRequest` and `admitWebhookRequest` take an `allowUnboundLegacySignatures` option for the same purpose.

### Patch Changes

- fb937c4: Calls to the ArmorIQ control plane (`ArmorIQService.verifyIntentToken`, `ArmorIQService.getProtectedToken` and the intent token mint in `POST /api/findings/[id]/remediate/apply`) now go through a shared circuit breaker. After 3 consecutive upstream failures (timeouts, rate limits, 5xx or network errors) the circuit opens and callers fail fast and closed instead of each waiting out its own timeout: verification returns `{ valid: false, unavailable: true }` and the remediation apply route answers `503` without writing to GitHub. A probe is let through after 30 seconds. A token that ArmorIQ answers and rejects does not count as an outage. Tune with the new optional `ARMORIQ_CIRCUIT_FAILURE_THRESHOLD` and `ARMORIQ_CIRCUIT_RESET_TIMEOUT_MS`.
- e9e1836: The job-queue Redis client no longer falls back to `redis://localhost:6379` in production. With `REDIS_URL` unset it now throws a clear configuration error at startup instead of hanging every enqueue; development, tests and `next build` keep the local default. `REDIS_URL` must be a `redis://` or `rediss://` URL. The Upstash rate limiter now requires `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` together, and the URL must be https. docker-compose now runs a Redis service and sets `REDIS_URL` unless `.env` provides one. Error messages name variables, never values.
- 461c23e: Outbound webhooks (the outbound worker and Slack alerts) now connect only to the addresses that passed the destination checks. Dispatch previously validated the DNS answer and then let `fetch` resolve the hostname again, so a DNS server answering with a zero TTL could steer the connection to an internal address such as `169.254.169.254`. Requests are now sent by `pinnedTransport` (`src/lib/queue/outbound-dispatch.ts`), which keeps TLS certificate verification, SNI and the `Host` header bound to the hostname. The IPv6 classifier now also refuses NAT64, 6to4, SIIT and Teredo addresses that wrap a private IPv4 address, plus documentation and site-local ranges.
- b892094: The session returned by `/api/auth/session` and embedded in pages for `SessionProvider` no longer carries the user's GitHub OAuth access token. Server code that needs the token (repository sync on the dashboard, the sync server action and `POST /api/repositories/sync`) now reads it with `getSessionWithGitHubToken()` from `@/lib/github/user-access-token`, which takes it from the session callback within the same `auth()` call. The refresh token was never in the session and remains only in the encrypted JWT.
- 18bdcf1: Importing the scan engine (`src/lib/scanner/scanEngine.ts`) no longer starts the `github-webhooks` BullMQ consumer. The engine took `getGitHubAppCredentials` from `@/lib/queue/worker`, which constructs that Worker at module scope, so any process that loaded the engine — including one meant to run only the scan pool — also consumed webhook jobs. It now imports the helper from `@/lib/github/app-auth`, and a test fails if anything other than `scripts/start-worker.ts` imports a module that starts a consumer.
- 0729263: `POST /api/webhooks` and `POST /api/webhooks/generic` now cap the request body at 1 MiB (configurable with the new optional `WEBHOOK_MAX_BYTES`) and answer `413` above it. The guard read the whole body with `req.text()` before checking the signature, so an unauthenticated caller could make the process buffer an unbounded body. A declared `Content-Length` over the cap is refused without reading, and the bytes actually received are counted so chunked or mislabelled bodies are cut off too. The HMAC is now verified over the body bytes exactly as received rather than over a decoded string, which also stops bodies that are not valid UTF-8 from being rejected despite a correct signature.

## 2.2.2

### Patch Changes

- 14f6d3e: Read `.secureflowignore` from the pull request's base branch instead of its head. The file decides which files the scanner skips (and the `[placeholders]` section which findings it drops), but it was fetched at the PR's own head commit, so a pull request that added a `.secureflowignore` containing `**` had every file in it, `.env` included, silently skipped and still received a passing check run. The base branch is the trust anchor, since changing it takes a merge through the repository's own review. If the base branch cannot be determined, or the file cannot be read, the scan runs without ignore rules, which can only cover more, never less. The webhook worker now passes `baseRef` and leaves ignore loading to the scan engine, so the webhook and `/api/findings` paths share one implementation.
- 5715bbf: Recommend the fix for the release line a dependency is actually on. OSV advisories list one `fixed` version per maintained branch, and the first one was always reported, so `ws@8.16.0` was told to "update to 5.2.4 or higher" (a downgrade the installed version already satisfies). The fixed version is now chosen from the range containing the installed version, ignores `GIT` ranges whose `fixed` is a commit hash, and is never lower than the installed version.
- d812a43: Keep the per-PR scan lock held for as long as the scan runs. The lock was a fixed five-minute lease with no renewal, but a scan is not bounded by that (each LLM call may take two minutes and is retried), so a slow scan lost its lock mid-run and the next delayed job for the same PR started concurrently, producing the duplicate scans and comments the lock exists to prevent. The same flat lease also blocked a PR for the full five minutes after a worker crash. The lease is now 60 seconds, renewed every 20 seconds by a heartbeat that only extends a lock it still owns (atomic compare-and-extend in Lua), and stopped before the lock is released.
- 96b64b1: Let GitHub redeliver a failed webhook, and stop keeping every webhook payload in Redis forever. The ingest route enqueues under `delivery-<id>`, and a delivery whose job exhausted its attempts keeps that job ID, so GitHub's "Redeliver" button (which reuses the delivery ID) was deduplicated against the dead job, answered `202 queued`, and never ran. Only the DLQ requeue paths knew to replace a failed job; the route now does too, while waiting, active and completed jobs still collapse a replay. Separately, `github-webhooks` was the only queue with no `removeOnComplete`/`removeOnFail`, so BullMQ kept every job, full payload included, indefinitely. It now keeps completed jobs for 24 hours and failed jobs for 48 hours, matching the scan and SBOM queues; replay safety is unaffected because completed deliveries are recorded in `WebhookEvent` and failed ones in the DLQ.

## 2.2.0

### Minor Changes

- b3620a7: Expand the landing page footer into a multi-column layout with brand block, tagline, social icons and grouped navigation. Add privacy, terms and security pages.

### Patch Changes

- 4b8d086: Add multi-format (CSV & JSON) export capabilities to the Audit Log Dashboard table with structured JSON support and export dropdown controls.
- 651f064: Add Changesets-managed CHANGELOG.md for tracking features, database migrations, and AI flow updates across Docker image versions.
- ce543d8: Add `--fail-on=<SEVERITY>` command line flag to the SecureFlow CLI to configure custom severity threshold exit criteria.
- 068e898: Add GitHub-flavored Markdown (`--format markdown` or `--format md`) report export support to the SecureFlow CLI exporter module.
- 5a20029: Add configurable minimum severity threshold filtering (`minSeverity`) to the Slack webhook notification integration module.
- 0e64a02: Analytics charts now use UTC days throughout. The date range was built from the server's local midnight while rows were bucketed by their UTC date, so on a server east of UTC the range ended on the previous day and today's scans were missing from the daily, severity and velocity charts. Adds query-level tests for `scan-history.ts` (22% → 100% line coverage).
- 5e9ffec: Fall back to `llama-3.1-8b-instant` for the PR scan when `AI_MODEL` is not set. `AI_MODEL` is optional, but the scanner passed `process.env.AI_MODEL!` straight to Groq, so a deployment without it sent requests with no model and every scan failed.
- 93e4bd8: `AuditSanitizer.serializePayload` now preserves `Date` values. `JSON.stringify` converts a Date with `toJSON()` before the replacer sees it, so the `instanceof Date` branch never matched and Dates came back from `deserializePayload` as plain strings. The replacer now reads the original value.
- 5ac22f3: Session roles are re-read from the database at least every five minutes. They were copied into the JWT at sign-in and only refreshed when missing or on an explicit `update()`, so demoting an admin (or deleting a user) had no effect on that user's existing session, which lasts a year. Every admin check reads `session.user.roles`.
- 8fa0289: Fix bulk remediation answering 403 when a finding id is repeated, and cap a request at 100 findings (one dashboard page), since each finding starts its own AI call.
- 9a4ae2f: Fix the bulk remediation bar showing a combined patch generated for a previous selection after the selected findings change.
- cddc2dd: Let only one request probe the dependency while the circuit breaker is HALF_OPEN. Every caller in flight when `resetTimeoutMs` elapsed was admitted together, so the rate limiter's Redis breaker stopped shielding callers at exactly the moment Redis was least able to answer.
- 04d8d56: Stop the CLI from uploading staged lockfiles, binaries and oversized files to the AI scan endpoint; only files the local scan reads are sent.
- ecbd83b: Neutralise spreadsheet formulas in the CLI's `--format csv` report. A file path or source line starting with `=`, `+`, `-`, `@`, TAB or CR is now prefixed with `'`, the same defence the admin audit-log export already applies, so opening the report in Excel, LibreOffice or Google Sheets no longer evaluates it.
- c491ba6: Fix `--fail-on=NONE` in the CLI. It was accepted as a valid threshold but ranked below every severity, so instead of never blocking a commit it blocked on every finding — including LOW ones the default run ignores.
- 853cf54: Correct a `.secureflowignore` glob assertion that failed the Unit Tests job: `*.test.ts` does not match a file named `test.ts`, so `src/test.ts` must not be ignored.
- 511c2b8: `secureflow --local` no longer uploads staged files to the hosted SecureFlow API. The flag promised that no code leaves the machine, but it only set `LOCAL_AI_URL` in the CLI process. The CLI's AI pass is an HTTP upload to `/api/cli/scan`, so the code was still sent. Under `--local` that pass is now skipped; the local pattern scan still runs.
- c325cbe: Fix the CLI's Markdown report corrupting flagged source lines. A backtick in the line — a template literal, which is the common shape of a logged secret — closed the code span early and spilled the rest of the line into the table as prose, and backslashes were doubled inside a span whose contents render literally.
- 2592b9e: Restore Core CI. Five type errors in the CLI's SARIF validator failed `npm ci` repo-wide — `cli`'s `prepare` script runs `tsc` — so every job on `main` and on every open pull request stopped at "Install dependencies". Also fixes a `prefer-const` lint error in the `.secureflowignore` compiler.
- c34d020: Report the findings that actually decided a CLI scan's exit code. The blocked message only counted HIGH/CRITICAL AI findings, so `--fail-on=LOW` could block on a LOW finding while announcing "0 secret-logging violations", and the advisory summary interpolated an unset threshold as `--fail-on=null`.
- c02a16a: Validate each entry of `files` on `POST /api/cli/scan`, so a missing or non-string `path`/`content` returns 400 instead of a 500 or a scan of a nameless file.
- d064a73: Make the DLQ auto-retry limit and backoff apply. A requeued webhook that failed again re-entered the DLQ as a first-time entry: the count was not carried, so it was requeued on every poll without end. The count now travels on the requeued job, and the worker writes it back onto the new DLQ entry. Separately, a failed `remove()` no longer re-inserts a duplicate entry.
- 0fc24d6: Make DLQ requeues actually re-run the webhook. The failed original still held its `delivery-<id>` job id in the main queue, so BullMQ deduplicated the requeue against it and nothing was added — for both the admin "Requeue" actions and the automated DLQ retry worker.
- 03b3b67: Fix the explain-stream endpoint crashing with a `ReferenceError` whenever a cached AI explanation is found, so cache hits now stream the cached result instead of failing the request.
- 22e60b8: Fix `/api/findings/[id]/explain-stream` returning 500 for every request: the finding lookup selected fields that do not exist on the `Finding` model (`file`, `description`, `line`, `aiExplanation`), which Prisma rejects at runtime. The lookup now selects `fileLocation` and the owning user in one query, and again answers 404 for a missing finding and 403 for another user's finding.
- 8d84863: The security-explanation fallback chain now uses models Groq still serves (`openai/gpt-oss-120b`, `qwen/qwen3.6-27b`). All three previous fallbacks are shut down (`llama-3.3-70b-versatile` and `llama-3.1-8b-instant` on 2026-08-16, `mixtral-8x7b-32768` on 2025-03-20), so a rate-limited or timed-out primary model failed outright instead of failing over.
- fbad878: Show the Dependency Security card on the findings page. It filtered on a `DEPENDENCY_VULNERABILITY` finding type that does not exist (the SBOM worker stores dependency findings as `VULNERABILITY` with a `Dependency: name@version` snippet), so it never rendered. The card is now built from those rows, using the fields the page actually loads.
- ddc8671: Keep what the user typed in the findings search box when the debounced search is applied. The URL stores the trimmed term, and syncing the box back from it removed a trailing space, so pausing after "api " left "api" in the box before the next word. The debounce also no longer re-applies a term the URL already holds.
- ef5b712: With `AI_MODEL` unset, the Genkit instance and the heist transmission now default to `openai/gpt-oss-20b`, the default documented in `genkit.ts`, instead of `llama-3.1-8b-instant`, which the same file notes Groq deprecated. `defaultModel` also no longer turns a blank `AI_MODEL` into `groq/`, or an already-namespaced id into `groq/groq/…`.
- c846c06: Prefix `AI_MODEL` with the `groq/` namespace before handing it to Genkit. The documented value (`AI_MODEL=openai/gpt-oss-20b`) is a bare Groq id, which Genkit rejects with `NOT_FOUND`, so the heist message stream and the first model of the security-explanation fallback chain failed whenever `AI_MODEL` was set.
- 4401eae: The Groq SDK callers (PR scan, streamed explanations, prompt-injection classifier) now default to `openai/gpt-oss-20b` when `AI_MODEL` is unset, instead of `llama-3.1-8b-instant`, which Groq shut down on 2026-08-16. `docs/setup.md` and the README recommended the same retired model.
- 9ff8b5c: `/api/health` no longer calls Groq with the server's API key on every request. The endpoint is public and exempt from rate limiting, so anyone could use it to send an unlimited stream of authenticated requests on that key. The Groq probe result is now reused for 60 seconds, and concurrent checks share one request. Adds tests for `health-check.ts` (0% → 100%).
- 992da71: `/api/health` no longer returns raw component error messages to anonymous callers. Prisma's messages include the database host and port, and ioredis's describe the client's retry settings. Monitors still get each component's status and latency. Signed-in users, including the `/dashboard/status` refresh, still see the messages.
- 6baf966: Stop the public leaderboard endpoint from returning raw database error messages, which can name the database host, to unauthenticated callers over JSON and SSE.
- 590df7f: Fix local-model mode (`LOCAL_AI_URL`). `local-model.ts` imported a named `openAI` from `@genkit-ai/compat-oai`, which the package does not export, so building the local Genkit instance threw `openAI is not a function`. It now uses `openAICompatible` with the configured `baseURL`. This also clears the `npx tsc --noEmit` failure on `main`.
- 37c0cb2: Add a `.prettierignore` so `format:check` skips generated output. Prettier only reads the root `.gitignore`, so the compiled CLI in `cli/dist` was being checked — which made `.husky/pre-commit` unpassable, since its `npm run secureflow` step needs the very directory its `format:check` step rejected.
- 9e63c19: Look through every page of the signed-in user's GitHub App installations when resolving the installation from their OAuth token. Only the first 10 were read, so a user in more than ten organisations could be told the app was not installed and get no repositories synced.
- fda146b: Declare `timeoutMs` on `RetryConfig` so the per-attempt AI timeout added in #988 type-checks and is actually configurable, and name the 15s default `DEFAULT_ATTEMPT_TIMEOUT_MS`.
- 1140c01: Fix SBOM scan deduplication never matching an earlier enqueue: the audit lookup used a different `action` casing than the sanitizer stores, and the stored dedupe key had its commit SHA redacted.
- 167252a: Read npm version specifiers properly when building the SBOM. Stripping one leading character turned `>=1.2.3` into `=1.2.3` and `latest` into `atest`; OSV matches no advisory against a malformed version, so those dependencies were reported clean. `<4.17.21` was dropped to `4.17.21` and queried as the installed version.
- a47300e: Authenticate PR manifest SBOM scanning as the GitHub App installation. It built its Octokit from `GITHUB_TOKEN`, a variable that is in no env schema and set nowhere, so the client was anonymous — manifests in private repositories 404ed and the scan silently found nothing.
- 2238fd3: When a completed SBOM job is retried and its result has to be rebuilt from the database, only that manifest's dependency findings are used. The rebuild used to take the pull request's latest `ScanResult` whole, which could be the code scan or another manifest's scan. It also split scoped npm names (`@scope/pkg@1.0.0`) at the wrong `@`. A clean completed scan is now recovered from its ScanJob row instead of failing as unrecoverable.
- 8a6dc18: Stop the SBOM scan reporting `CLEAN` / `PASS` for a manifest it could not read. `POST /api/sbom/scan` now rejects file names other than `package.json` and `requirements.txt` with 400, and the SBOM worker marks the scan job `FAILED` for an unsupported manifest or a `package.json` that is not a JSON object (for example `null` or `[]`), instead of completing it with zero dependencies.
- 2199495: Fix pull request SBOM scans never being queued: the webhook built BullMQ job ids containing `:`, which BullMQ rejects, so every manifest scan failed before reaching the worker.
- 7cb672c: Fix SBOM scans that hit a transient error reporting CLEAN on retry: the worker now returns the ScanJob to PENDING so the retry can claim it and actually scan the manifest.
- 78d961e: Fail a scan when a chunk of the pull request cannot be analysed, instead of skipping that chunk. `processScanJob` caught the error `scanner.scanPullRequest` throws once its retries are exhausted and carried on, so an unavailable LLM produced a `PASS` check run with zero findings on both the webhook and the queued scan paths. It now throws `ScanIncompleteError`, which fails the job.
- d0752e3: Scan jobs that fail with `UnrecoverableError` (a results-persistence failure or an unusable installation id) are now recorded in the scan DLQ. BullMQ ends the retry chain after that first attempt, so `attemptsMade` (1) never reached `attempts` (2), and those jobs disappeared without a DLQ entry. The outbound and SBOM workers already handled this case.
- 3c5e6a8: The scan worker now uses the `SCAN_WORKER_CONCURRENCY` value validated at startup. `scanWorkerPool` re-read the variable with a bare `parseInt`, so an empty value (`SCAN_WORKER_CONCURRENCY=`) passed validation (falling back to 3), but it reached BullMQ as `NaN` and crashed the worker process with `concurrency must be a finite number greater than 0`.
- d399998: The BullMQ and rate-limit Redis clients no longer share a development-time singleton. Both cached themselves on `globalThis.redis`, so outside production whichever module loaded first handed its client to the other, and a BullMQ `Worker` given the rate-limit client (`maxRetriesPerRequest: 3`) throws. The rate limiter and health probe could also end up with the queue's never-give-up client, or with its `NEXT_PUBLIC_MOCK_DB` stub.
- b2eed5b: Read `/share/heist` links with the same parsers as the `/api/og/heist` preview card. The page and its metadata used the raw query, so `score=150` was described as 150 beside a card showing 100, `score=` was ranked D, and the title carried the uncapped, unsanitised project name. Repeated parameters now use their first value.
- c4d884d: Keep the Slack alert within Block Kit's 3,000-character section limit. Ten findings at the summary cap produced a ~4,000-character section, which Slack rejects as `invalid_blocks` — so the alert with the most findings was the one that never arrived.
- bab6ca7: Show the stored explanation when a live analysis fails partway. The panel said "Showing last known analysis" but kept displaying the fragment that arrived before the stream broke.
- 5239064: Correct the README after `TRUSTED_PROXY_HOP_COUNT` changed its default to `0` (it still said `1`, "the default" for Vercel), and log a one-time warning when forwarding headers arrive while neither `TRUSTED_PROXY_HOP_COUNT` nor `TRUSTED_PROXY_IPS` is set, because every client then shares one rate-limit bucket.
- 1b77364: `useTypewriter` restarts when its text is replaced instead of extended. It kept its character index across texts, so a shorter replacement never started typing (the previous text stayed on screen), and a longer one jumped straight to the old position.
- ddc899a: Fix pull request SBOM scans missing manifests beyond the first 30 changed files: the webhook now pages through the PR's files, as the PR scan worker already does.
- 42c3157: Fix pull request SBOM scans reading manifests by branch name on the base repository, which skipped fork PRs (404) or scanned an unrelated base branch; manifests are now read at the PR's head commit.
- f27d828: Stop the webhook scan requesting every AI explanation twice. `processScanJob` explained each active finding, and the webhook worker then discarded those results and explained the same findings again before posting. The engine takes a new `enrich` option, and the worker passes `enrich: false`.
- 1034d39: Restore dependency (SBOM) scanning of pull request manifests. #927 stopped the webhook route running `handlePullRequestSynchronize` inline so that the worker would own each delivery, but the worker never called it, so changed `package.json` / `requirements.txt` files were no longer scanned. The worker now runs it for `pull_request` `synchronize` deliveries, from `src/lib/sbom/pull-request-manifests.ts`.
- 02c6378: Cover `src/lib/utils/exportCsv.ts`, the audit log's client-side download helper, which shipped at 0% — including the BOM, the shared formula-injection defence, and the object-URL release on a failed click.
