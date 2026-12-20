package dev.secureflow.jetbrains.annotator

import com.intellij.codeInspection.InspectionManager
import com.intellij.codeInspection.LocalInspectionTool
import com.intellij.codeInspection.ProblemDescriptor
import com.intellij.openapi.components.service
import com.intellij.openapi.util.TextRange
import com.intellij.psi.PsiDocumentManager
import com.intellij.psi.PsiFile
import dev.secureflow.jetbrains.service.SecureFlowProjectService

/**
 * Universal file-level inspection surfacing cached SecureFlow CLI findings
 * as native editor annotations across IntelliJ IDEA, PyCharm, WebStorm, and
 * other JetBrains IDEs.
 */
class SecureFlowInspection : LocalInspectionTool() {

    override fun runForWholeFile(): Boolean = true

    override fun checkFile(
        file: PsiFile,
        manager: InspectionManager,
        isOnTheFly: Boolean,
    ): Array<ProblemDescriptor>? {
        val virtualFile = file.virtualFile ?: return null
        val project = file.project
        if (project.isDisposed || file.textLength <= 0) return null

        val findings = project.service<SecureFlowProjectService>().getFindingsForFile(virtualFile.path)
        if (findings.isEmpty()) return null

        val document = PsiDocumentManager.getInstance(project).getDocument(file)
            ?: file.viewProvider.document
        val documentText: CharSequence = document?.charsSequence ?: file.text

        val descriptors = findings.mapNotNull { finding ->
            val span = LineRangeCalculator.computeLineRange(documentText, finding.line, finding.endLine)
            val start = span.startOffset.coerceIn(0, file.textLength)
            val end = span.endOffset.coerceIn(start, file.textLength)
            if (start >= end) {
                return@mapNotNull null
            }
            manager.createProblemDescriptor(
                file,
                TextRange(start, end),
                LineRangeCalculator.formatAnnotationMessage(finding),
                LineRangeCalculator.toProblemHighlightType(finding.severity),
                isOnTheFly,
            )
        }

        return if (descriptors.isEmpty()) null else descriptors.toTypedArray()
    }
}
