# SecureFlow Browser Extension

Chrome and Firefox Manifest V3 browser extension that shows SecureFlow scan verdicts, severity counts, and top three findings directly on connected GitHub pull requests with a direct link to Mission Control.

## Build & Test

```bash
# Build Chrome (dist/chrome) and Firefox (dist/firefox) bundles
npm --workspace=packages/browser-extension run build

# Typecheck
npm --workspace=packages/browser-extension run typecheck

# Unit tests
npm --workspace=packages/browser-extension run test
```

## Privacy & Permissions

- Uses only `storage` permission to save your SecureFlow server URL and scoped Personal API Token (`scans:read`) in `storage.local`.
- Never reads or stores source code, diffs, or file snippets.
- Renders inside an isolated Shadow DOM host (`#secureflow-pr-summary-host`) so GitHub's layout is never altered.

See [the Browser Extension Publish Guide](../../docs/browser-extension.md) for Chrome Web Store and Firefox Add-ons submission instructions.
