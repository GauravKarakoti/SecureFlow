package dev.secureflow.jetbrains.listener

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.service
import com.intellij.openapi.editor.Document
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.fileEditor.FileDocumentManagerListener
import com.intellij.openapi.project.ProjectManager
import com.intellij.openapi.roots.ProjectFileIndex
import dev.secureflow.jetbrains.model.ScanMode
import dev.secureflow.jetbrains.service.SecureFlowProjectService
import dev.secureflow.jetbrains.settings.SecureFlowSettingsState

class SecureFlowSaveListener : FileDocumentManagerListener {

    override fun beforeDocumentSaving(document: Document) {
        val settings = SecureFlowSettingsState.getInstance()
        if (settings.scanMode != ScanMode.ON_SAVE) return

        val file = FileDocumentManager.getInstance().getFile(document) ?: return
        if (!file.isInLocalFileSystem || file.isDirectory) return

        // Defer until after the current WriteAction completes so the saved file on disk matches the editor.
        ApplicationManager.getApplication().invokeLater {
            if (!file.isValid) return@invokeLater
            for (project in ProjectManager.getInstance().openProjects) {
                if (project.isDisposed) continue
                val inProject = ApplicationManager.getApplication().runReadAction<Boolean> {
                    !project.isDisposed && ProjectFileIndex.getInstance(project).isInContent(file)
                }
                if (inProject) {
                    project.service<SecureFlowProjectService>().scanFileAsync(file)
                }
            }
        }
    }
}
