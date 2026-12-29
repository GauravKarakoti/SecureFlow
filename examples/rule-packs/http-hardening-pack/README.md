# Organization HTTP Hardening Pack (`org-http-hardening`)

Example custom SecureFlow Rule Pack (`schemaVersion: 1.0`) demonstrating:

- **Metadata**: semantic versioning (`1.0.0`), author, description, and optional cryptographic signature.
- **Permissions**: explicit least-privilege declarations (`readFiles: true`, `readPatch: true`, `readContent: false`, `emitAnnotations: true`, `network: false`, `filesystem: false`, `env: false`, `timeoutMs: 500`, `maxMemoryMb: 32`).
- **Rules**: multi-line JS analyzers executed inside an isolated `worker_threads` + V8 `vm` sandbox:
  - `ORG_HTTP_INSECURE_ENDPOINT` (`HIGH`, CWE-319)
  - `ORG_COOKIE_NO_HTTPONLY` (`MEDIUM`, CWE-1004)
- **Tests**: bundled positive and negative test cases validated by the author test harness:

```bash
npm run pack:test -- examples/rule-packs/http-hardening-pack/pack.json
```
