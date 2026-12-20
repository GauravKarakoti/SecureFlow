package dev.secureflow.jetbrains.annotator

import com.intellij.codeInspection.ProblemHighlightType
import dev.secureflow.jetbrains.model.FindingSeverity
import dev.secureflow.jetbrains.model.SecureFlowFinding

data class LineSpan(val startOffset: Int, val endOffset: Int)

object LineRangeCalculator {

    /**
     * Converts 1-based line numbers into character offsets `[startOffset, endOffset)`
     * within [documentText], trimming leading horizontal whitespace on the start line
     * when the line contains non-whitespace characters.
     */
    fun computeLineRange(
        documentText: CharSequence,
        line: Int,
        endLine: Int = line,
    ): LineSpan {
        val totalLen = documentText.length
        if (totalLen == 0) {
            return LineSpan(0, 0)
        }

        val lineStarts = mutableListOf(0)
        for (idx in 0 until totalLen) {
            if (documentText[idx] == '\n') {
                lineStarts.add(idx + 1)
            }
        }

        val maxLineIndex = (lineStarts.size - 1).coerceAtLeast(0)
        val startLineIndex = (line - 1).coerceIn(0, maxLineIndex)
        val endLineIndex = (endLine - 1).coerceIn(startLineIndex, maxLineIndex)

        var rawStart = lineStarts[startLineIndex]
        val firstLineEnd = lineEndOffset(documentText, lineStarts, startLineIndex)

        while (rawStart < firstLineEnd && (documentText[rawStart] == ' ' || documentText[rawStart] == '\t')) {
            rawStart++
        }
        val effectiveStart = if (rawStart < firstLineEnd) rawStart else lineStarts[startLineIndex]
        val effectiveEnd = lineEndOffset(documentText, lineStarts, endLineIndex)
            .coerceIn(effectiveStart, totalLen)

        return if (effectiveStart < effectiveEnd) {
            LineSpan(effectiveStart, effectiveEnd)
        } else {
            val fallbackStart = effectiveStart.coerceIn(0, totalLen - 1)
            val fallbackEnd = (fallbackStart + 1).coerceAtMost(totalLen)
            LineSpan(fallbackStart, fallbackEnd)
        }
    }

    private fun lineEndOffset(
        text: CharSequence,
        lineStarts: List<Int>,
        lineIndex: Int,
    ): Int {
        val nextStart = if (lineIndex + 1 < lineStarts.size) lineStarts[lineIndex + 1] - 1 else text.length
        var end = nextStart
        if (end > lineStarts[lineIndex] && end <= text.length && end > 0 && text[end - 1] == '\r') {
            end--
        }
        return end.coerceAtLeast(lineStarts[lineIndex])
    }

    fun toProblemHighlightType(severity: FindingSeverity): ProblemHighlightType {
        return when (severity) {
            FindingSeverity.CRITICAL,
            FindingSeverity.HIGH,
            -> ProblemHighlightType.ERROR

            FindingSeverity.MEDIUM -> ProblemHighlightType.WARNING

            FindingSeverity.LOW,
            FindingSeverity.INFO,
            -> ProblemHighlightType.WEAK_WARNING
        }
    }

    fun formatAnnotationMessage(finding: SecureFlowFinding): String {
        return "[SecureFlow ${finding.severity.name}] ${finding.title} (${finding.ruleId}) — Fix: ${finding.suggestedFix}"
    }
}
