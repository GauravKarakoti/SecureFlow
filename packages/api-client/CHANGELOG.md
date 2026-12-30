# @secureflow/api-client

## 1.9.0

### Minor Changes

- 820d082: Add loss-free canonical BigInt/Date JSON serializer and depth/cycle/prototype-pollution payload guard, wired into `jsonWithBigInt`, `canonicalJsonWithBigInt`, and `canonicalJsonPayloadSchema`.

## 1.8.0

### Minor Changes

- a0b31cb: feat(actions): add server-action quorum-gate verifier and bulk-mutation rate-guard

## 1.7.0

### Minor Changes

- d5b8663: feat(armor): add prompt-injection canary token, randomized boundary wrapper, and Bidi control sanitizer

## 1.6.1

### Patch Changes

- Updates

## 1.6.0

### Minor Changes

- 32f8782: feat(audit): add contiguous Merkle checkpoint sequence verifier and tampered-leaf diagnostic detector

## 1.5.0

### Minor Changes

- bc3a76e: Create `docs/adr/` with an MADR template (`docs/adr/template.md`), index (`docs/adr/index.md`), and the first four Architecture Decision Records covering BullMQ/Redis queueing (`ADR-0001`), multi-provider Genkit LLM orchestration (`ADR-0002`), PostgreSQL + Prisma ORM (`ADR-0003`), and Auth.js GitHub OAuth + RBAC (`ADR-0004`), and document ADR workflow in `CONTRIBUTING.md`, `README.md`, `docs/ARCHITECTURE.md`, and `docs/.vitepress/config.ts` (#2641).

## 1.4.0

### Minor Changes

- 8db3b3f: Add deterministic cryptographic intent-token replay and scope-attenuation verifier (`src/lib/armor/intent-verifier.ts`) wired into `src/lib/armor/intent-signing.ts`.

## 1.3.0

### Minor Changes

- 9398d5b: Add deterministic JWT misuse detection rules covering missing verification, insecure `none` algorithm, hardcoded/short signing secrets, and configurable excessive/missing token expirations for `jsonwebtoken` and `PyJWT`.
- 1679800: Add deterministic path traversal (`SEC_PATH_TRAVERSAL`) and unsafe archive extraction / zip slip (`SEC_ZIP_SLIP`) detection rules across Node.js and Python with sink/source reporting, one-line fixes, fixtures, and per-repository `.secureflow.json` toggles.
- 7e34ef6: Add deterministic ReDoS (`SEC_REDOS`, `CWE-1333`) static analysis for JavaScript/TypeScript regex literals and `RegExp(...)` plus Python `re` patterns in added PR lines, enforced under strict pattern length, AST node, and time budgets.
- b0c0461: Add deterministic weak cryptography and insecure randomness rules (`SEC_CRYPTO_WEAK_HASH`, `SEC_CRYPTO_WEAK_CIPHER_OR_ECB`, `SEC_CRYPTO_STATIC_IV`, `SEC_CRYPTO_INSECURE_RANDOM`, `SEC_CRYPTO_WEAK_RSA_KEY`) across JS/TS and Python with security-context scoping, fingerprint deduplication/merging, and `.secureflow.json` configuration.

## 1.2.0

### Minor Changes

- d40808e: feat(logging): central log redaction for tokens and secrets with tests that fail on leaks (#2102)

## 1.1.1

### Patch Changes

- 33003de: Document required secrets, environment variable placeholders, and offline local subset commands for `.github/workflows/ai-eval.yml`, `playwright.yml`, `webhook-load-test.yml`, and `codeql.yml` in `docs/setup.md` (#1953).

## 1.1.0

### Minor Changes

- 1c9086c: Generate and publish typed TypeScript API client in `packages/api-client` from `openapi.yaml` with typed fetch wrapper, example documentation using Personal API Token, and CI drift check (`npm run client:check-drift`) (#2105).
