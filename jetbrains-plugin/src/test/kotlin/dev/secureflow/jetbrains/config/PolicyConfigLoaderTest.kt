package dev.secureflow.jetbrains.config

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.nio.file.Files

class PolicyConfigLoaderTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun `parses secureflowignore comments, inline notes, and expiry tags`() {
        val raw = """
            # Comment line
            node_modules/

            dist/** # build artifacts
            test/fixtures/fake-key.ts [expires:2027-01-01]
        """.trimIndent()

        val patterns = PolicyConfigLoader.parseSecureFlowIgnoreContent(raw)
        assertEquals(
            listOf("node_modules/", "dist/**", "test/fixtures/fake-key.ts"),
            patterns,
        )
    }

    @Test
    fun `loads policy config from secureflow json and ignore file without breaking urls`() {
        val root = tempFolder.root.toPath()
        Files.writeString(
            root.resolve(".secureflowignore"),
            "secrets/local/**\n**/*.pem\n",
        )
        Files.writeString(
            root.resolve(".secureflow.json"),
            """
            {
              // Repository policy config (#3007)
              "docsUrl": "https://secureflow.cv/docs",
              "ignore": ["generated/**"],
              "disabledRules": ["SEC_LOW_INFO"],
              "gate": {
                "ignorePaths": ["vendor/**"],
                "disabledRules": ["GATE_RULE_1"]
              },
              "rules": {
                "disabled": ["RULES_DISABLED_1"],
                "disabledRules": ["RULES_DISABLED_2"]
              }
            }
            """.trimIndent(),
        )

        val config = PolicyConfigLoader.loadWorkspacePolicyConfig(root.toString())
        assertNotNull(config.secureFlowJsonPath)
        assertNotNull(config.secureFlowIgnorePath)
        assertTrue(config.ignorePatterns.containsAll(listOf("secrets/local/**", "**/*.pem", "generated/**", "vendor/**")))
        assertEquals(
            setOf("SEC_LOW_INFO", "GATE_RULE_1", "RULES_DISABLED_1", "RULES_DISABLED_2"),
            config.disabledRules,
        )

        assertTrue(PolicyConfigLoader.isPathIgnored("secrets/local/dev.env", root.toString(), config.ignorePatterns))
        assertTrue(PolicyConfigLoader.isPathIgnored("certs/server.pem", root.toString(), config.ignorePatterns))
        assertTrue(PolicyConfigLoader.isPathIgnored("generated/schema.ts", root.toString(), config.ignorePatterns))
        assertFalse(PolicyConfigLoader.isPathIgnored("src/app.ts", root.toString(), config.ignorePatterns))
    }
}
