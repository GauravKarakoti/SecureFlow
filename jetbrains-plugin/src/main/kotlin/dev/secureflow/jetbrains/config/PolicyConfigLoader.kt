package dev.secureflow.jetbrains.config

import dev.secureflow.jetbrains.model.WorkspacePolicyConfig
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths

object PolicyConfigLoader {

    private val INLINE_COMMENT_REGEX = Regex("\\s+#.*$")
    private val TRAILING_METADATA_REGEX = Regex("\\s+\\[[^\\]]+]$")
    private val REGEX_ESCAPE_CHARS = setOf('.', '+', '^', '$', '{', '}', '(', ')', '|', '[', ']', '\\')

    fun parseSecureFlowIgnoreContent(content: String): List<String> {
        val patterns = mutableListOf<String>()
        for (rawLine in content.split(Regex("\\r?\\n"))) {
            var line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            line = line
                .replace(INLINE_COMMENT_REGEX, "")
                .replace(TRAILING_METADATA_REGEX, "")
                .trim()
            if (line.isNotEmpty()) {
                patterns.add(line)
            }
        }
        return patterns
    }

    fun globToRegex(glob: String): Regex {
        val normalized = glob
            .replace('\\', '/')
            .removePrefix("./")
            .trim()
        val regexStr = StringBuilder("^")
        var i = 0
        while (i < normalized.length) {
            val ch = normalized[i]
            if (ch == '*' && i + 1 < normalized.length && normalized[i + 1] == '*') {
                if (i + 2 < normalized.length && normalized[i + 2] == '/') {
                    regexStr.append("(?:.*/)?")
                    i += 3
                    continue
                }
                regexStr.append(".*")
                i += 2
                continue
            }
            if (ch == '*') {
                regexStr.append("[^/]*")
                i++
                continue
            }
            if (ch == '?') {
                regexStr.append("[^/]")
                i++
                continue
            }
            if (ch in REGEX_ESCAPE_CHARS) {
                regexStr.append('\\')
            }
            regexStr.append(ch)
            i++
        }
        regexStr.append('$')
        return Regex(regexStr.toString(), RegexOption.IGNORE_CASE)
    }

    fun isPathIgnored(
        filePath: String,
        workspaceRoot: String,
        ignorePatterns: List<String>,
    ): Boolean {
        if (ignorePatterns.isEmpty()) return false
        val rootPath = Paths.get(workspaceRoot).toAbsolutePath().normalize()
        val targetPath = Paths.get(filePath).let {
            if (it.isAbsolute) it.normalize() else rootPath.resolve(it).normalize()
        }

        val rel = try {
            rootPath.relativize(targetPath).toString().replace('\\', '/').removePrefix("./")
        } catch (_: IllegalArgumentException) {
            targetPath.toString().replace('\\', '/')
        }
        val basename = targetPath.fileName?.toString() ?: rel

        for (rawPattern in ignorePatterns) {
            val pattern = rawPattern
                .replace('\\', '/')
                .removePrefix("./")
                .trimEnd('/')
            if (pattern.isEmpty()) continue
            if (rel == pattern || rel.startsWith("$pattern/") || basename == pattern) {
                return true
            }
            val regex = globToRegex(pattern)
            if (regex.matches(rel) || regex.matches(basename)) {
                return true
            }
        }
        return false
    }

    fun loadWorkspacePolicyConfig(workspaceRoot: String): WorkspacePolicyConfig {
        val rootPath = Paths.get(workspaceRoot)
        val jsonPath = rootPath.resolve(".secureflow.json")
        val ignorePath = rootPath.resolve(".secureflowignore")

        val hasJson = Files.isRegularFile(jsonPath)
        val hasIgnore = Files.isRegularFile(ignorePath)

        val ignorePatterns = mutableListOf<String>()
        val disabledRules = LinkedHashSet<String>()

        if (hasIgnore) {
            try {
                val rawIgnore = Files.readString(ignorePath)
                ignorePatterns.addAll(parseSecureFlowIgnoreContent(rawIgnore))
            } catch (_: Exception) {
                // Unreadable .secureflowignore should not block scans.
            }
        }

        if (hasJson) {
            try {
                val rawJson = Files.readString(jsonPath)
                val parsed = SimpleJsonParser.parse(SimpleJsonParser.stripJsonComments(rawJson))
                if (parsed is Map<*, *>) {
                    collectStringList(parsed["ignore"], ignorePatterns)
                    collectStringList(parsed["ignorePaths"], ignorePatterns)
                    collectStringSet(parsed["disabledRules"], disabledRules)

                    val gate = parsed["gate"]
                    if (gate is Map<*, *>) {
                        collectStringList(gate["ignore"], ignorePatterns)
                        collectStringList(gate["ignorePaths"], ignorePatterns)
                        collectStringSet(gate["disabledRules"], disabledRules)
                    }

                    val rules = parsed["rules"]
                    if (rules is Map<*, *>) {
                        collectStringSet(rules["disabled"], disabledRules)
                        collectStringSet(rules["disabledRules"], disabledRules)
                    }
                }
            } catch (_: Exception) {
                // Malformed .secureflow.json is ignored gracefully so scanning continues.
            }
        }

        return WorkspacePolicyConfig(
            secureFlowJsonPath = if (hasJson) jsonPath.toAbsolutePath().normalize().toString() else null,
            secureFlowIgnorePath = if (hasIgnore) ignorePath.toAbsolutePath().normalize().toString() else null,
            ignorePatterns = ignorePatterns,
            disabledRules = disabledRules,
        )
    }

    private fun collectStringList(candidate: Any?, sink: MutableList<String>) {
        if (candidate !is List<*>) return
        for (item in candidate) {
            val trimmed = item?.toString()?.trim()
            if (!trimmed.isNullOrEmpty()) {
                sink.add(trimmed)
            }
        }
    }

    private fun collectStringSet(candidate: Any?, sink: MutableSet<String>) {
        if (candidate !is List<*>) return
        for (item in candidate) {
            val trimmed = item?.toString()?.trim()
            if (!trimmed.isNullOrEmpty()) {
                sink.add(trimmed)
            }
        }
    }
}
