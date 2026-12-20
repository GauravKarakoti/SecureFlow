# SecureFlow JetBrains Plugin

Run the **SecureFlow CLI** directly from **IntelliJ IDEA**, **PyCharm**, **WebStorm**, and other JetBrains IDEs on save or on demand.

## Features

- **Editor Annotations**: Highlights security findings directly on the exact offending source lines (`CRITICAL` / `HIGH` as errors, `MEDIUM` as warnings, `LOW` / `INFO` as weak warnings) with explanations and remediation guidance.
- **SecureFlow Tool Window**: Groups findings by file, displays severity badges, full explanations, masked code snippets, and remediation steps, and navigates to the exact file and line on double-click or `Enter`.
- **On-Save & On-Demand Scanning**: Automatically scans saved files in `On Save` mode or runs manually from **Tools → SecureFlow**, the editor context menu, or the Tool Window toolbar.
- **Policy & Ignore Support**: Respects `.secureflow.json` (`disabledRules`, `ignore`, `ignorePaths`) and `.secureflowignore` at the project root, forwarding `--config` and `--ignore-file` to the CLI.
- **Missing CLI Guidance**: Detects missing `secureflow` CLI installations (`ENOENT` / exit code `127`) and shows clear install instructions (`npm install -g secureflow-cli` or Homebrew) plus a shortcut to settings.

## Settings (`Settings → Tools → SecureFlow`)

| Setting                                  | Default                 | Description                                         |
| :--------------------------------------- | :---------------------- | :-------------------------------------------------- |
| **Scan mode**                            | `On Save (Recommended)` | Choose `On Save`, `On Demand Only`, or `Off`        |
| **CLI executable path**                  | `secureflow`            | Command name or absolute path to the SecureFlow CLI |
| **Enable AI-assisted scanning (`--ai`)** | `false`                 | Passes `--ai` to the SecureFlow CLI                 |

## Local Build & Test

Requires **JDK 21** (compilation targets JVM 17 for IDE compatibility `2024.1+`) and **Gradle 8.14**:

```bash
cd jetbrains-plugin
gradle test buildPlugin verifyPluginConfiguration --no-daemon
```

To install the generated ZIP locally:

1. Build `jetbrains-plugin/build/distributions/secureflow-jetbrains-*.zip`.
2. Open your JetBrains IDE → **Settings → Plugins → ⚙️ → Install Plugin from Disk...** and select the ZIP.

See [docs/jetbrains-plugin.md](../docs/jetbrains-plugin.md) for the full configuration and JetBrains Marketplace publishing guide.
