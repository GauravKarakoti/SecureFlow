# Browser Extension (Chrome & Firefox)

The SecureFlow browser extension displays a compact, Shadow-DOM-isolated panel directly on connected GitHub pull request pages showing:

- **Gate verdict** (`PASS`, `REVIEW`, `BLOCK`, or `PENDING`)
- **Severity counts** (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)
- **Top three findings** (severity, type, file location, and line number — never raw code snippets)
- **Direct link to Mission Control** for full triage and remediation details

## Privacy & Security Architecture

- **Zero code storage**: The extension persists only your SecureFlow server URL and Personal API Token in browser `storage.local`. It never reads, sends, or stores repository source code or diff contents.
- **Scoped token authentication**: Uses a Personal API Token (`sft_...`) created in **Dashboard → Settings → Personal API Tokens** with the minimum required `scans:read` scope.
- **Shadow DOM layout isolation**: The panel mounts inside `#secureflow-pr-summary-host` using `attachShadow({ mode: "open" })` so neither GitHub Primer styles nor extension styles interfere with each other.
- **Connected repositories only**: Unconnected repositories return HTTP `404` (`connected: false`) and hide the panel cleanly. Invalid or expired tokens display a clear prompt linking to extension options.

## Local Build & Testing

From the repository root:

```bash
# Build Chrome (packages/browser-extension/dist/chrome) and Firefox (packages/browser-extension/dist/firefox)
npm --workspace=packages/browser-extension run build

# Run TypeScript check and unit tests
npm --workspace=packages/browser-extension run typecheck
npm --workspace=packages/browser-extension run test
```

### Loading Unpacked Locally

- **Chrome / Edge / Brave**: Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `packages/browser-extension/dist/chrome`.
- **Firefox**: Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on...**, and select `packages/browser-extension/dist/firefox/manifest.json`.

## Publishing Guide

### 1. Pre-Release Checklist

1. Bump `version` consistently in:
   - `packages/browser-extension/package.json`
   - `packages/browser-extension/manifest.json`
   - `packages/browser-extension/manifest.firefox.json`
2. Run typecheck, unit tests, and build:
   ```bash
   npm --workspace=packages/browser-extension run typecheck
   npm --workspace=packages/browser-extension run test
   npm --workspace=packages/browser-extension run build
   ```
3. Verify zero sensitive tokens exist in `dist/chrome` and `dist/firefox`.

### 2. Publishing to Chrome Web Store

1. Package the Chrome build output:
   ```bash
   cd packages/browser-extension/dist/chrome
   zip -r ../../secureflow-chrome-v0.1.0.zip .
   ```
2. Open the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole) and select **New Item** (or upload an updated package on the existing item).
3. Upload `secureflow-chrome-v0.1.0.zip`.
4. Under **Privacy practices**:
   - **Single purpose**: Display SecureFlow pull request security verdicts and top finding summaries on connected GitHub pull requests.
   - **Permissions justification**:
     - `storage`: Stores user-configured SecureFlow instance URL and scoped (`scans:read`) API token locally.
     - Host permissions (`https://github.com/*/*`, `https://www.secureflow.cv/*`, and optional self-hosted HTTPS URLs): Detects GitHub PR routes and fetches scan metadata from `/api/extension/pr-summary`.
   - **Data usage**: Certify that no source code, browsing history, or personal data is collected, sold, or shared.
5. Submit for review.

### 3. Publishing to Firefox Add-ons (AMO)

1. Package the Firefox build output and source archive (AMO reviews compiled extensions alongside buildable source):
   ```bash
   cd packages/browser-extension/dist/firefox
   zip -r ../../secureflow-firefox-v0.1.0.zip .
   ```
   Also create a clean source tarball/zip of `packages/browser-extension/` (excluding `node_modules/` and `dist/`) if requested by AMO reviewers, documenting the build command (`npm --workspace=packages/browser-extension run build`).
2. Verify `manifest.json` inside `dist/firefox/` contains `browser_specific_settings.gecko.id` (`pr-summary@secureflow.cv`) and `"data_collection_permissions": { "required": ["none"] }`.
3. Open [addons.mozilla.org Developer Hub](https://addons.mozilla.org/developers/), click **Submit a New Add-on** (or **Upload New Version**).
4. Upload `secureflow-firefox-v0.1.0.zip` and (when prompted for source code due to bundling) upload the clean source archive with the build command above.
5. Complete the AMO review questionnaire and publish after signing completes.
