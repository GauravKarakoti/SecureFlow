# @secureflow/api-client

## 1.2.0

### Minor Changes

- d40808e: feat(logging): central log redaction for tokens and secrets with tests that fail on leaks (#2102)

## 1.1.1

### Patch Changes

- 33003de: Document required secrets, environment variable placeholders, and offline local subset commands for `.github/workflows/ai-eval.yml`, `playwright.yml`, `webhook-load-test.yml`, and `codeql.yml` in `docs/setup.md` (#1953).

## 1.1.0

### Minor Changes

- 1c9086c: Generate and publish typed TypeScript API client in `packages/api-client` from `openapi.yaml` with typed fetch wrapper, example documentation using Personal API Token, and CI drift check (`npm run client:check-drift`) (#2105).
