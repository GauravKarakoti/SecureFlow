# SecureFlow Browser Extension

Chrome and Firefox Manifest V3 browser extension that shows SecureFlow scan verdicts, severity counts, and top three findings directly on connected GitHub pull requests with a direct link to Mission Control.

## Toolbar popup

Click the SecureFlow icon on a GitHub pull request to see its verdict, severity counts and top findings. The popup also has a shortcut to the extension settings.

## Build & Test

```bash
# Build Chrome (dist/chrome) and Firefox (dist/firefox) bundles
npm --workspace=browser-extension run build

# Typecheck
npm --workspace=browser-extension run typecheck

# Unit tests
npm --workspace=browser-extension run test
```

## Privacy & Permissions

- Uses the `storage` permission to save your SecureFlow server URL and scoped Personal API Token (`scans:read`) in `storage.local`.
- Uses the `activeTab` permission so the toolbar popup can read the address of the tab you open it on.
- Never reads or stores source code, diffs, or file snippets.
- Renders inside an isolated Shadow DOM host (`#secureflow-pr-summary-host`) so GitHub's layout is never altered.

See [the Browser Extension Publish Guide](../../docs/browser-extension.md) for Chrome Web Store and Firefox Add-ons submission instructions.

### Unpacked Install (From GitHub Releases)

1. Download `secureflow-chrome-v<ver>.zip` from the matching `extension-v<ver>` GitHub Release.
2. Extract it into its own folder (confirm `manifest.json` is at the top level of that folder).
3. Open `chrome://extensions` (or `brave://extensions` / `edge://extensions`), enable **Developer mode**, click **Load unpacked**, and select the extracted folder.
