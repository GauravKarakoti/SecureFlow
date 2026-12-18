# VS Code Extension

The **SecureFlow** VS Code extension (`packages/vscode-extension`) runs the SecureFlow CLI automatically on save or on demand, surfacing findings directly in the **Problems** panel with rich Markdown hover explanations and suggested fixes.

## Requirements & Settings

Install the SecureFlow CLI globally (or configure `secureflow.cliPath`):

```bash
npm install -g secureflow-cli
# or
brew install GauravKarakoti/tap/secureflow
```

Available settings (`File → Preferences → Settings → SecureFlow`):

| Setting               | Default        | Values                            | Description                                                                 |
| :-------------------- | :------------- | :-------------------------------- | :-------------------------------------------------------------------------- |
| `secureflow.scanMode` | `"onSave"`     | `"onSave"`, `"onDemand"`, `"off"` | Control whether files scan automatically on save, manually, or are disabled |
| `secureflow.cliPath`  | `"secureflow"` | string                            | Custom executable path or command for the CLI                               |
| `secureflow.enableAi` | `false`        | boolean                           | Enable `--ai` flag during CLI scans                                         |

## Repository Policy & Ignore Support

When scanning within a workspace, the extension reads `.secureflowignore` and `.secureflow.json` at the workspace root:

- Matching paths in `.secureflowignore` or `ignore` / `ignorePaths` in `.secureflow.json` are skipped cleanly without triggering CLI diagnostics.
- Disabled rules (`disabledRules`, `gate.disabledRules`, `rules.disabled`, `rules.disabledRules`) are filtered out.
- `--config` and `--ignore-file` flags are forwarded to the CLI when present.

## Local Build & Verification

```bash
npm --workspace=packages/vscode-extension run typecheck
npm --workspace=packages/vscode-extension run test
npm --workspace=packages/vscode-extension run build
```

This compiles `packages/vscode-extension/dist/extension.js` for the VS Code extension host.

## Publishing Guide

### 1. Pre-Publish Checklist

1. Bump `version` in `packages/vscode-extension/package.json`.
2. Verify `packages/vscode-extension/README.md`, `engines.vscode`, and `contributes` metadata are up to date.
3. Run typecheck, unit tests, and build:
   ```bash
   npm --workspace=packages/vscode-extension run typecheck
   npm --workspace=packages/vscode-extension run test
   npm --workspace=packages/vscode-extension run build
   ```
4. Package a `.vsix` archive locally with `@vscode/vsce` to verify contents:
   ```bash
   cd packages/vscode-extension
   npx @vscode/vsce package
   ```
   Verify `dist/extension.js`, `package.json`, and `README.md` are included and no temporary build artifacts or secrets are packaged.

### 2. Publishing to the Visual Studio Marketplace

1. Create a publisher (`secureflow`) in the [Visual Studio Marketplace Publisher Portal](https://marketplace.visualstudio.com/manage) and generate an Azure DevOps Personal Access Token (PAT) with **Marketplace → Manage** scope.
2. Authenticate and publish:
   ```bash
   cd packages/vscode-extension
   npx @vscode/vsce publish -p "$VSCE_PAT"
   ```
3. Confirm the release appears cleanly on the Marketplace and install-tests cleanly from a fresh VS Code profile (`code --install-extension secureflow.secureflow-vscode`).

### 3. Publishing to Open VSX Registry (VSCodium / Gitpod / Cursor / Windsurf)

1. Generate an access token in [Open VSX Registry](https://open-vsx.org/) under the `secureflow` namespace.
2. Publish the packaged `.vsix`:
   ```bash
   cd packages/vscode-extension
   npx ovsx publish secureflow-vscode-*.vsix -p "$OVSX_PAT"
   ```
