package dev.secureflow.jetbrains.annotator

import com.intellij.codeInspection.ProblemHighlightType
import dev.secureflow.jetbrains.model.FindingSeverity
import dev.secureflow.jetbrains.model.SecureFlowFinding
import dev.secureflow.jetbrains.service.SecureFlowProjectService
import org.junit.Assert.assertEquals
import org.junit.Test

class LineRangeCalculatorAndToolWindowTest {

    @Test
    fun `maps 1-based line numbers to trimmed character offsets cleanly`() {
        val doc = "line one\n    const token = 'secret'\r\nline three"
        val span = LineRangeCalculator.computeLineRange(doc, line = 2, endLine = 2)

        assertEquals("const token = 'secret'", doc.substring(span.startOffset, span.endOffset))
    }

    @Test
    fun `clamps out-of-range line numbers safely within document bounds`() {
        val doc = "first\nsecond"
        val beforeStart = LineRangeCalculator.computeLineRange(doc, line = -5, endLine = 0)
        assertEquals("first", doc.substring(beforeStart.startOffset, beforeStart.endOffset))

        val pastEnd = LineRangeCalculator.computeLineRange(doc, line = 99, endLine = 105)
        assertEquals("second", doc.substring(pastEnd.startOffset, pastEnd.endOffset))
    }

    @Test
    fun `maps severities to IntelliJ highlight types`() {
        assertEquals(ProblemHighlightType.ERROR, LineRangeCalculator.toProblemHighlightType(FindingSeverity.CRITICAL))
        assertEquals(ProblemHighlightType.ERROR, LineRangeCalculator.toProblemHighlightType(FindingSeverity.HIGH))
        assertEquals(ProblemHighlightType.WARNING, LineRangeCalculator.toProblemHighlightType(FindingSeverity.MEDIUM))
        assertEquals(ProblemHighlightType.WEAK_WARNING, LineRangeCalculator.toProblemHighlightType(FindingSeverity.LOW))
        assertEquals(ProblemHighlightType.WEAK_WARNING, LineRangeCalculator.toProblemHighlightType(FindingSeverity.INFO))
    }

    @Test
    fun `groups findings by file and orders by severity and line number`() {
        val root = "/workspace/app"
        val fileB = "/workspace/app/src/z_last.ts"
        val fileA = "/workspace/app/src/a_first.ts"

        val findingsByFile = mapOf(
            fileB to listOf(
                SecureFlowFinding(fileB, 10, 10, FindingSeverity.MEDIUM, "R_MED", "Medium issue", "desc", "fix"),
            ),
            fileA to listOf(
                SecureFlowFinding(fileA, 30, 30, FindingSeverity.LOW, "R_LOW", "Low issue", "desc", "fix"),
                SecureFlowFinding(fileA, 5, 5, FindingSeverity.CRITICAL, "R_CRIT", "Critical issue", "desc", "fix"),
                SecureFlowFinding(fileA, 2, 2, FindingSeverity.HIGH, "R_HIGH", "High issue", "desc", "fix"),
            ),
            "/workspace/app/src/empty.ts" to emptyList(),
        )

        val groups = SecureFlowProjectService.groupFindingsByFile(findingsByFile, root)
        assertEquals(2, groups.size)
        assertEquals("src/a_first.ts", groups[0].displayPath)
        assertEquals("src/z_last.ts", groups[1].displayPath)
        assertEquals(
            listOf("R_CRIT", "R_HIGH", "R_LOW"),
            groups[0].findings.map { it.ruleId },
        )
    }
}
