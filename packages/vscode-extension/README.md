# SecureFlow VS Code Extension

Run the SecureFlow CLI automatically on save or on demand inside Visual Studio Code, publishing security findings to the **Problems** panel with detailed hover explanations and suggested fixes.

## Features

- **Real-time Problems Diagnostics**: Maps CLI findings to the exact line numbers and severity levels (`CRITICAL`/`HIGH` → Error, `MEDIUM` → Warning, `LOW` → Info).
- **Rich Hover Tooltips**: Hover any flagged line to read the full explanation and suggested fix returned by SecureFlow.
- **Repository Config & Ignore Support**: Automatically respects `.secureflow.json` (disabled rules and ignore paths) and `.secureflowignore`.
- **Flexible Scan Modes**: Choose between `onSave` (default), `onDemand`, or `off`.
- **Missing CLI Guidance**: Displays clear installation instructions (`npm install -g secureflow-cli` or Homebrew) if the CLI binary is not found.

## Settings

| Setting               | Default        | Description                                             |
| :-------------------- | :------------- | :------------------------------------------------------ |
| `secureflow.scanMode` | `"onSave"`     | `"onSave"`, `"onDemand"`, or `"off"`                    |
| `secureflow.cliPath`  | `"secureflow"` | Path or executable name of the SecureFlow CLI           |
| `secureflow.enableAi` | `false`        | Pass `--ai` during scans when AI scanning is configured |

## Commands

- `SecureFlow: Scan Current File` (`secureflow.scanFile`)
- `SecureFlow: Scan Workspace` (`secureflow.scanWorkspace`)
- `SecureFlow: Clear Findings` (`secureflow.clearDiagnostics`)

## Build & Test

```bash
npm --workspace=packages/vscode-extension run typecheck
npm --workspace=packages/vscode-extension run test
npm --workspace=packages/vscode-extension run build
```

See [the VS Code Extension Publish Guide](../../docs/vscode-extension.md) for Visual Studio Marketplace and Open VSX publishing instructions.
