package dev.secureflow.jetbrains.model

enum class ScanMode(val label: String) {
    ON_SAVE("On Save (Recommended)"),
    ON_DEMAND("On Demand Only"),
    OFF("Off");

    companion object {
        fun fromString(raw: String?): ScanMode {
            val normalized = raw?.trim()?.uppercase()?.replace('-', '_') ?: return ON_SAVE
            return entries.firstOrNull {
                it.name == normalized || it.name.replace("_", "") == normalized
            } ?: ON_SAVE
        }
    }
}

enum class FindingSeverity(val rank: Int) {
    CRITICAL(0),
    HIGH(1),
    MEDIUM(2),
    LOW(3),
    INFO(4);

    companion object {
        fun fromString(raw: Any?): FindingSeverity {
            val normalized = raw?.toString()?.trim()?.uppercase() ?: return HIGH
            return entries.firstOrNull { it.name == normalized } ?: HIGH
        }
    }
}

data class WorkspacePolicyConfig(
    val secureFlowJsonPath: String?,
    val secureFlowIgnorePath: String?,
    val ignorePatterns: List<String>,
    val disabledRules: Set<String>,
)

data class SecureFlowFinding(
    val filePath: String,
    val line: Int,
    val endLine: Int,
    val severity: FindingSeverity,
    val ruleId: String,
    val title: String,
    val explanation: String,
    val suggestedFix: String,
    val helpUrl: String? = null,
    val maskedSnippet: String? = null,
)

data class FileFindingsGroup(
    val filePath: String,
    val displayPath: String,
    val findings: List<SecureFlowFinding>,
)

sealed class CliRunOutcome {
    data class Success(val findings: List<SecureFlowFinding>) : CliRunOutcome()
    data class Ignored(val message: String) : CliRunOutcome()
    data class CliNotFound(val message: String) : CliRunOutcome()
    data class ParseError(val message: String) : CliRunOutcome()
    data class ExecutionError(val message: String) : CliRunOutcome()
}

data class SpawnResult(
    val exitCode: Int?,
    val stdout: String,
    val stderr: String,
    val errorCode: String? = null,
)

fun interface CommandRunner {
    fun run(command: String, args: List<String>, workingDirectory: String): SpawnResult
}
