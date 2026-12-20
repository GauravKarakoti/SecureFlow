package dev.secureflow.jetbrains.cli

import com.intellij.execution.configurations.GeneralCommandLine
import com.intellij.execution.process.CapturingProcessHandler
import dev.secureflow.jetbrains.config.PolicyConfigLoader
import dev.secureflow.jetbrains.config.SimpleJsonParser
import dev.secureflow.jetbrains.model.CliRunOutcome
import dev.secureflow.jetbrains.model.CommandRunner
import dev.secureflow.jetbrains.model.FindingSeverity
import dev.secureflow.jetbrains.model.SecureFlowFinding
import dev.secureflow.jetbrains.model.SpawnResult
import dev.secureflow.jetbrains.model.WorkspacePolicyConfig
import java.nio.charset.StandardCharsets
import java.nio.file.Paths

object SecureFlowCliRunner {

    const val CLI_INSTALL_URL = "https://www.npmjs.com/package/secureflow-cli"
    const val CLI_INSTALL_MESSAGE =
        "SecureFlow CLI was not found on your PATH. Install it via `npm install -g secureflow-cli` or `brew install GauravKarakoti/tap/secureflow`, or configure CLI Path in Settings -> Tools -> SecureFlow."

    private const val PROCESS_TIMEOUT_MS = 120_000

    val defaultRunner = CommandRunner { command, args, workingDirectory ->
        try {
            val commandLine = GeneralCommandLine()
                .withExePath(command)
                .withParameters(args)
                .withWorkDirectory(workingDirectory)
                .withCharset(StandardCharsets.UTF_8)
                .withParentEnvironmentType(GeneralCommandLine.ParentEnvironmentType.CONSOLE)

            val handler = CapturingProcessHandler(commandLine)
            val output = handler.runProcess(PROCESS_TIMEOUT_MS)
            SpawnResult(
                exitCode = output.exitCode,
                stdout = output.stdout,
                stderr = output.stderr,
                errorCode = if (output.isTimeout) "ETIMEDOUT" else null,
            )
        } catch (err: Exception) {
            val message = err.message ?: "ENOENT"
            val errorCode = if (isMissingErrorText(message)) "ENOENT" else err::class.simpleName
            SpawnResult(
                exitCode = null,
                stdout = "",
                stderr = message,
                errorCode = errorCode,
            )
        }
    }

    private fun isMissingErrorText(text: String): Boolean {
        return Regex(
            "ENOENT|No such file|Cannot run program|not found|is not recognized",
            RegexOption.IGNORE_CASE,
        ).containsMatchIn(text)
    }

    fun isMissingCliFailure(result: SpawnResult): Boolean {
        return result.errorCode == "ENOENT" ||
            result.exitCode == 127 ||
            isMissingErrorText(result.stderr)
    }

    fun buildCliArgs(
        targetPath: String,
        policyConfig: WorkspacePolicyConfig,
        enableAi: Boolean = false,
    ): List<String> {
        val args = mutableListOf(targetPath, "--format", "json", "--quiet")
        if (!policyConfig.secureFlowJsonPath.isNullOrBlank()) {
            args.add("--config")
            args.add(policyConfig.secureFlowJsonPath)
        }
        if (!policyConfig.secureFlowIgnorePath.isNullOrBlank()) {
            args.add("--ignore-file")
            args.add(policyConfig.secureFlowIgnorePath)
        }
        if (enableAi) {
            args.add("--ai")
        }
        return args
    }

    fun parseCliJsonOutput(
        stdout: String,
        workspaceRoot: String,
        policyConfig: WorkspacePolicyConfig? = null,
    ): List<SecureFlowFinding> {
        val trimmed = stdout.trim()
        if (trimmed.isEmpty()) return emptyList()

        val arrayIdx = trimmed.indexOf('[')
        val objIdx = trimmed.indexOf('{')
        val jsonStart = listOf(arrayIdx, objIdx).filter { it >= 0 }.minOrNull()
            ?: throw IllegalArgumentException("SecureFlow CLI did not output valid JSON.")

        val parsed = SimpleJsonParser.parse(trimmed.substring(jsonStart))
        val disabledRules = policyConfig?.disabledRules ?: emptySet()
        val ignorePatterns = policyConfig?.ignorePatterns ?: emptyList()
        val findings = mutableListOf<SecureFlowFinding>()

        when (parsed) {
            is List<*> -> {
                for (entry in parsed) {
                    if (entry !is Map<*, *>) continue
                    val rawPath = entry["path"]?.toString()?.takeIf { it.isNotBlank() } ?: continue
                    val absPath = resolveWorkspacePath(workspaceRoot, rawPath)
                    if (PolicyConfigLoader.isPathIgnored(absPath, workspaceRoot, ignorePatterns)) {
                        continue
                    }

                    val violations = entry["violations"] as? List<*> ?: continue
                    for (rawViolation in violations) {
                        if (rawViolation !is Map<*, *>) continue
                        val ruleId = rawViolation["ruleId"]?.toString()?.takeIf { it.isNotBlank() }
                            ?: "console-secret-logging"
                        if (disabledRules.contains(ruleId)) continue

                        val line = positiveInt(rawViolation["line"], 1)
                        val endLine = positiveInt(rawViolation["endLine"], line).coerceAtLeast(line)
                        val reason = rawViolation["reason"]?.toString()?.trim()?.takeIf { it.isNotEmpty() }
                        val explanation = rawViolation["explanation"]?.toString()?.trim()
                            ?.takeIf { it.isNotEmpty() }
                            ?: reason
                            ?: "Potential security issue detected."

                        findings.add(
                            SecureFlowFinding(
                                filePath = absPath,
                                line = line,
                                endLine = endLine,
                                severity = FindingSeverity.fromString(rawViolation["severity"]),
                                ruleId = ruleId,
                                title = if (reason != null) "SecureFlow: $reason" else "SecureFlow: $ruleId",
                                explanation = explanation,
                                suggestedFix = inferSuggestedFix(rawViolation, ruleId),
                                helpUrl = rawViolation["helpUrl"]?.toString()?.takeIf { it.isNotBlank() },
                                maskedSnippet = rawViolation["text"]?.toString(),
                            ),
                        )
                    }
                }
            }

            is Map<*, *> -> {
                val rawFindings = parsed["findings"] as? List<*> ?: return emptyList()
                for (raw in rawFindings) {
                    if (raw !is Map<*, *>) continue
                    val rawLocation = (raw["fileLocation"] ?: raw["path"])?.toString()?.takeIf { it.isNotBlank() }
                        ?: continue
                    val absPath = resolveWorkspacePath(workspaceRoot, rawLocation)
                    if (PolicyConfigLoader.isPathIgnored(absPath, workspaceRoot, ignorePatterns)) {
                        continue
                    }

                    val ruleId = (raw["ruleId"] ?: raw["type"])?.toString()?.takeIf { it.isNotBlank() }
                        ?: "secureflow-finding"
                    if (disabledRules.contains(ruleId)) continue

                    val line = positiveInt(raw["lineStart"], 1)
                    val endLine = positiveInt(raw["lineEnd"], line).coerceAtLeast(line)
                    val title = raw["type"]?.toString()?.takeIf { it.isNotBlank() } ?: ruleId
                    val explanation = (raw["explanation"] ?: raw["description"])?.toString()?.trim()
                        ?.takeIf { it.isNotEmpty() }
                        ?: "Security issue detected."
                    val suggestedFix = (raw["remediation"] ?: raw["guidance"])?.toString()?.trim()
                        ?.takeIf { it.isNotEmpty() }
                        ?: "Review and remediate finding."

                    findings.add(
                        SecureFlowFinding(
                            filePath = absPath,
                            line = line,
                            endLine = endLine,
                            severity = FindingSeverity.fromString(raw["severity"]),
                            ruleId = ruleId,
                            title = title,
                            explanation = explanation,
                            suggestedFix = suggestedFix,
                            helpUrl = raw["helpUrl"]?.toString()?.takeIf { it.isNotBlank() },
                            maskedSnippet = raw["codeSnippet"]?.toString(),
                        ),
                    )
                }
            }
        }

        return findings
    }

    fun runCliScan(
        cliPath: String,
        targetPath: String,
        workspaceRoot: String,
        enableAi: Boolean = false,
        runner: CommandRunner = defaultRunner,
        policyConfig: WorkspacePolicyConfig = PolicyConfigLoader.loadWorkspacePolicyConfig(workspaceRoot),
    ): CliRunOutcome {
        val normalizedTarget = Paths.get(targetPath).toAbsolutePath().normalize().toString()
        val normalizedRoot = Paths.get(workspaceRoot).toAbsolutePath().normalize().toString()

        if (normalizedTarget != normalizedRoot &&
            PolicyConfigLoader.isPathIgnored(normalizedTarget, normalizedRoot, policyConfig.ignorePatterns)
        ) {
            return CliRunOutcome.Ignored(
                "Skipped file matched .secureflowignore / .secureflow.json ignore rules.",
            )
        }

        val effectiveCli = cliPath.trim().ifEmpty { "secureflow" }
        val args = buildCliArgs(normalizedTarget, policyConfig, enableAi)
        val result = runner.run(effectiveCli, args, normalizedRoot)

        if (isMissingCliFailure(result)) {
            return CliRunOutcome.CliNotFound(CLI_INSTALL_MESSAGE)
        }

        if (result.stdout.trim().isNotEmpty()) {
            return try {
                val findings = parseCliJsonOutput(result.stdout, normalizedRoot, policyConfig)
                CliRunOutcome.Success(findings)
            } catch (_: Exception) {
                CliRunOutcome.ParseError("Failed to parse JSON output from SecureFlow CLI.")
            }
        }

        if (result.exitCode != null && result.exitCode != 0) {
            val detail = result.stderr.trim().ifEmpty {
                "SecureFlow CLI exited with code ${result.exitCode}."
            }
            return CliRunOutcome.ExecutionError(detail)
        }

        return CliRunOutcome.Success(emptyList())
    }

    private fun resolveWorkspacePath(workspaceRoot: String, candidate: String): String {
        val path = Paths.get(candidate)
        return if (path.isAbsolute) {
            path.normalize().toString()
        } else {
            Paths.get(workspaceRoot).resolve(path).toAbsolutePath().normalize().toString()
        }
    }

    private fun positiveInt(value: Any?, fallback: Int): Int {
        val num = when (value) {
            is Number -> value.toInt()
            is String -> value.trim().toIntOrNull()
            else -> null
        }
        return if (num != null && num > 0) num else fallback
    }

    private fun inferSuggestedFix(violation: Map<*, *>, ruleId: String): String {
        for (key in listOf("remediation", "guidance", "fix")) {
            val candidate = violation[key]?.toString()?.trim()
            if (!candidate.isNullOrEmpty()) return candidate
        }
        if (ruleId == "console-secret-logging") {
            return "Remove sensitive variables from console logging or redact secrets before logging."
        }
        return "Move secrets to environment variables or a secret manager and address the flagged pattern."
    }
}
