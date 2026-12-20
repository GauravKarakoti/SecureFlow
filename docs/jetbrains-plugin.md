# JetBrains Plugin

The **SecureFlow** JetBrains plugin (`jetbrains-plugin`) brings local and AI-assisted SecureFlow CLI security scanning into **IntelliJ IDEA**, **PyCharm**, **WebStorm**, and any IntelliJ Platform IDE (`2024.1+` / build `241+`). Findings appear directly on the offending lines as editor annotations and in a dedicated **SecureFlow** tool window grouped by file with severity, explanation, and remediation guidance.

## Requirements & Settings

Install the SecureFlow CLI globally (or configure a custom binary path in IDE settings):

```bash
npm install -g secureflow-cli
# or
brew install GauravKarakoti/tap/secureflow
```

Available settings (**Settings / Preferences → Tools → SecureFlow**):

| Setting                                  | Default      | Values                             | Description                                                            |
| :--------------------------------------- | :----------- | :--------------------------------- | :--------------------------------------------------------------------- |
| **Scan mode**                            | `ON_SAVE`    | `On Save`, `On Demand Only`, `Off` | Automatically scan files on save, scan manually only, or disable scans |
| **CLI executable path**                  | `secureflow` | string                             | Custom executable name or absolute path to the SecureFlow CLI          |
| **Enable AI-assisted scanning (`--ai`)** | `false`      | boolean                            | Pass `--ai` when invoking `secureflow`                                 |

If the CLI binary cannot be found (`ENOENT` or exit `127`), SecureFlow displays an IDE notification and a Tool Window banner with installation commands and a one-click shortcut to **Settings → Tools → SecureFlow**.

## Editor Annotations & Tool Window

- **Line-Accurate Editor Annotations**: Findings returned by `secureflow --format json --quiet` are mapped from 1-based line numbers onto trimmed line ranges via `LocalInspectionTool`:
  - `CRITICAL` / `HIGH` → **Error** highlight
  - `MEDIUM` → **Warning** highlight
  - `LOW` / `INFO` → **Weak Warning** highlight
- **Grouped Tool Window (`SecureFlow`)**:
  - Groups findings by workspace-relative file path sorted alphabetically, ordered within each file by severity and line number.
  - Double-clicking a finding or pressing `Enter` jumps directly to the exact line in the editor.
  - The detail pane displays severity, rule ID, explanation, suggested remediation, and masked code snippet.
- **Actions (`Tools → SecureFlow` & Editor Context Menu)**:
  - **Scan Current File** (`SecureFlow.ScanCurrentFile`)
  - **Scan Project** (`SecureFlow.ScanProject`)
  - **Clear Findings** (`SecureFlow.ClearFindings`)

## Repository Policy & Ignore Support

When scanning inside a project root, the plugin inspects `.secureflowignore` and `.secureflow.json`:

- Matching paths in `.secureflowignore` or `ignore` / `ignorePaths` (`top-level` or `gate`) in `.secureflow.json` are skipped before invoking the CLI and filtered from results.
- Disabled rules (`disabledRules`, `gate.disabledRules`, `rules.disabled`, `rules.disabledRules`) are filtered out.
- `--config` and `--ignore-file` flags are forwarded automatically when the corresponding files exist at the project root.

## Local Build & Verification

Requires **JDK 21** (compiled targeting Java 17 bytecode for JetBrains `241+`) and **Gradle 8.14**:

```bash
cd jetbrains-plugin
gradle test buildPlugin verifyPluginConfiguration --no-daemon
```

The installable distribution archive is created at:

```text
jetbrains-plugin/build/distributions/secureflow-jetbrains-<version>.zip
```

Install locally via **Settings → Plugins → ⚙️ → Install Plugin from Disk...**.

## Publishing Guide (JetBrains Marketplace)

### 1. Pre-Publish Checklist

1. Bump `pluginVersion` in `jetbrains-plugin/gradle.properties`.
2. Update `<description>` / compatibility (`pluginSinceBuild`) in `jetbrains-plugin/gradle.properties` and `jetbrains-plugin/src/main/resources/META-INF/plugin.xml`.
3. Verify the test suite, plugin configuration, and archive build pass cleanly:
   ```bash
   cd jetbrains-plugin
   gradle test buildPlugin verifyPluginConfiguration --no-daemon
   ```
4. Inspect `jetbrains-plugin/build/distributions/secureflow-jetbrains-*.zip` to confirm only `META-INF/plugin.xml` and plugin JARs are packaged with no secrets or temporary files.

### 2. Signing the Plugin Archive

JetBrains Marketplace requires plugins to be cryptographically signed using a code-signing certificate chain and private key:

1. Generate an RSA private key (`private.pem`) and X.509 certificate chain (`chain.crt`) according to the [JetBrains Plugin Signing guide](https://plugins.jetbrains.com/docs/intellij/plugin-signing.html).
2. Export Base64-encoded signing credentials as environment variables (or configure them as masked GitHub Actions secrets):
   ```bash
   export CERTIFICATE_CHAIN="$(base64 -w0 chain.crt)"
   export PRIVATE_KEY="$(base64 -w0 private.pem)"
   export PRIVATE_KEY_PASSWORD="your-key-passphrase"
   ```
3. Run the Gradle signing task and verify the signed archive in `jetbrains-plugin/build/distributions/`:
   ```bash
   cd jetbrains-plugin
   gradle signPlugin --no-daemon
   ```

### 3. Publishing to JetBrains Marketplace

1. Sign in to [JetBrains Marketplace](https://plugins.jetbrains.com/), register the **SecureFlow** vendor/organization (`dev.secureflow.jetbrains`), and generate a Permanent Token under **Profile → My Tokens**.
2. Export the token without committing it to version control:
   ```bash
   export JETBRAINS_MARKETPLACE_TOKEN="perm:..."
   ```
3. Run `publishPlugin` (which automatically runs `signPlugin` before uploading):
   ```bash
   cd jetbrains-plugin
   gradle publishPlugin --no-daemon
   ```
   For a first release, you can also upload the signed ZIP manually in the JetBrains Marketplace **Upload Plugin** portal under IDE **Tools & Utilities**.
4. Verify the listing appears cleanly in **Settings → Plugins → Marketplace** inside IntelliJ IDEA, PyCharm, and WebStorm and confirm **Scan Current File** / **Scan on Save** annotations work on a sample file.
