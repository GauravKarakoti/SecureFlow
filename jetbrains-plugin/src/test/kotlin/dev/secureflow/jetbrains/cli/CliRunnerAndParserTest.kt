package dev.secureflow.jetbrains.cli

import dev.secureflow.jetbrains.model.CliRunOutcome
import dev.secureflow.jetbrains.model.CommandRunner
import dev.secureflow.jetbrains.model.FindingSeverity
import dev.secureflow.jetbrains.model.SpawnResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.nio.file.Files

class CliRunnerAndParserTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun `parses CLI array JSON output and applies policy ignore and disabledRules`() {
        val root = tempFolder.root.toPath()
        Files.writeString(root.resolve(".secureflowignore"), "ignored/**\n")
        Files.writeString(
            root.resolve(".secureflow.json"),
            """
            {
              "disabledRules": ["DISABLED_RULE"]
            }
            """.trimIndent(),
        )

        val stdout = """
            Running SecureFlow local scanner...
            [
              {
                "path": "src/api/client.ts",
                "violations": [
                  {
                    "ruleId": "SEC_HARDCODED_KEY",
                    "line": 12,
                    "endLine": 12,
                    "severity": "critical",
                    "reason": "Hardcoded API key",
                    "explanation": "Literal API credentials detected in client code.",
                    "remediation": "Load credentials from environment variables."
                  },
                  {
                    "ruleId": "DISABLED_RULE",
                    "line": 20,
                    "severity": "low",
                    "reason": "Ignored by policy"
                  }
                ]
              },
              {
                "path": "ignored/sample.ts",
                "violations": [
                  {
                    "ruleId": "SEC_HARDCODED_KEY",
                    "line": 3,
                    "severity": "high",
                    "reason": "Should be skipped"
                  }
                ]
              }
            ]
        """.trimIndent()

        var capturedArgs: List<String> = emptyList()
        val runner = CommandRunner { _, args, _ ->
            capturedArgs = args
            SpawnResult(exitCode = 1, stdout = stdout, stderr = "")
        }

        val outcome = SecureFlowCliRunner.runCliScan(
            cliPath = "secureflow",
            targetPath = root.resolve("src/api/client.ts").toString(),
            workspaceRoot = root.toString(),
            enableAi = true,
            runner = runner,
        )

        assertTrue(capturedArgs.contains("--config"))
        assertTrue(capturedArgs.contains("--ignore-file"))
        assertTrue(capturedArgs.contains("--ai"))

        assertTrue(outcome is CliRunOutcome.Success)
        val findings = (outcome as CliRunOutcome.Success).findings
        assertEquals(1, findings.size)
        val finding = findings.first()
        assertEquals("SEC_HARDCODED_KEY", finding.ruleId)
        assertEquals(FindingSeverity.CRITICAL, finding.severity)
        assertEquals(12, finding.line)
        assertEquals("Load credentials from environment variables.", finding.suggestedFix)
    }

    @Test
    fun `parses object findings JSON format`() {
        val root = tempFolder.root.toPath()
        val payload = """
            {
              "findings": [
                {
                  "fileLocation": "app/main.py",
                  "ruleId": "SEC_PY_UNSAFE_YAML_LOAD",
                  "type": "Unsafe YAML Deserialization",
                  "severity": "HIGH",
                  "lineStart": 7,
                  "lineEnd": 8,
                  "description": "yaml.load() without SafeLoader permits arbitrary code execution.",
                  "remediation": "Use yaml.safe_load() instead.",
                  "helpUrl": "https://secureflow.cv/rules/SEC_PY_UNSAFE_YAML_LOAD"
                }
              ]
            }
        """.trimIndent()

        val findings = SecureFlowCliRunner.parseCliJsonOutput(payload, root.toString())
        assertEquals(1, findings.size)
        assertEquals(7, findings[0].line)
        assertEquals(8, findings[0].endLine)
        assertEquals(FindingSeverity.HIGH, findings[0].severity)
        assertEquals("Use yaml.safe_load() instead.", findings[0].suggestedFix)
    }

    @Test
    fun `skips scanning files matched by secureflowignore before invoking CLI`() {
        val root = tempFolder.root.toPath()
        Files.writeString(root.resolve(".secureflowignore"), "dist/**\n")
        var invoked = false
        val runner = CommandRunner { _, _, _ ->
            invoked = true
            SpawnResult(exitCode = 0, stdout = "[]", stderr = "")
        }

        val outcome = SecureFlowCliRunner.runCliScan(
            cliPath = "secureflow",
            targetPath = root.resolve("dist/bundle.js").toString(),
            workspaceRoot = root.toString(),
            runner = runner,
        )

        assertTrue(outcome is CliRunOutcome.Ignored)
        assertEquals(false, invoked)
    }

    @Test
    fun `returns missing CLI instructions on ENOENT or exit code 127`() {
        val root = tempFolder.root.toPath()
        val enoentOutcome = SecureFlowCliRunner.runCliScan(
            cliPath = "secureflow",
            targetPath = root.resolve("src/app.ts").toString(),
            workspaceRoot = root.toString(),
            runner = CommandRunner { _, _, _ ->
                SpawnResult(exitCode = null, stdout = "", stderr = "Cannot run program \"secureflow\": ENOENT", errorCode = "ENOENT")
            },
        )

        assertTrue(enoentOutcome is CliRunOutcome.CliNotFound)
        val message = (enoentOutcome as CliRunOutcome.CliNotFound).message
        assertTrue(message.contains("npm install -g secureflow-cli"))
        assertTrue(message.contains("brew install GauravKarakoti/tap/secureflow"))

        val exit127Outcome = SecureFlowCliRunner.runCliScan(
            cliPath = "secureflow",
            targetPath = root.resolve("src/app.ts").toString(),
            workspaceRoot = root.toString(),
            runner = CommandRunner { _, _, _ ->
                SpawnResult(exitCode = 127, stdout = "", stderr = "command not found")
            },
        )
        assertTrue(exit127Outcome is CliRunOutcome.CliNotFound)
    }
}
