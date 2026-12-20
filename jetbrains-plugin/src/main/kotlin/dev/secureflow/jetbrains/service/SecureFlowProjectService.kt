package dev.secureflow.jetbrains.service

import com.intellij.codeInsight.daemon.DaemonCodeAnalyzer
import com.intellij.ide.BrowserUtil
import com.intellij.notification.NotificationAction
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.Disposable
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.Service
import com.intellij.openapi.options.ShowSettingsUtil
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VirtualFile
import dev.secureflow.jetbrains.cli.SecureFlowCliRunner
import dev.secureflow.jetbrains.model.CliRunOutcome
import dev.secureflow.jetbrains.model.FileFindingsGroup
import dev.secureflow.jetbrains.model.ScanMode
import dev.secureflow.jetbrains.model.SecureFlowFinding
import dev.secureflow.jetbrains.settings.SecureFlowConfigurable
import dev.secureflow.jetbrains.settings.SecureFlowSettingsState
import java.nio.file.Paths
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

data class SecureFlowSnapshot(
    val groups: List<FileFindingsGroup>,
    val totalFindings: Int,
    val statusMessage: String,
    val missingCliMessage: String?,
)

fun interface FindingsUpdateListener {
    fun onFindingsUpdated(snapshot: SecureFlowSnapshot)
}

@Service(Service.Level.PROJECT)
class SecureFlowProjectService(private val project: Project) : Disposable {

    private val findingsByFile = ConcurrentHashMap<String, List<SecureFlowFinding>>()
    private val listeners = CopyOnWriteArrayList<FindingsUpdateListener>()
    private val missingCliNotified = AtomicBoolean(false)

    @Volatile
    private var missingCliMessage: String? = null

    @Volatile
    private var statusMessage: String = "Ready. Save a file or run SecureFlow: Scan Project."

    fun addListener(listener: FindingsUpdateListener) {
        listeners.add(listener)
        listener.onFindingsUpdated(currentSnapshot())
    }

    fun removeListener(listener: FindingsUpdateListener) {
        listeners.remove(listener)
    }

    fun getFindingsForFile(filePath: String): List<SecureFlowFinding> {
        val normalized = normalizePath(filePath)
        return findingsByFile[normalized].orEmpty()
    }

    fun currentSnapshot(): SecureFlowSnapshot {
        val groups = groupFindingsByFile(findingsByFile, project.basePath)
        val total = groups.sumOf { it.findings.size }
        return SecureFlowSnapshot(
            groups = groups,
            totalFindings = total,
            statusMessage = statusMessage,
            missingCliMessage = missingCliMessage,
        )
    }

    fun clearFindings() {
        findingsByFile.clear()
        missingCliMessage = null
        statusMessage = "Findings cleared."
        notifyAndRestartDaemon()
    }

    fun scanFileAsync(virtualFile: VirtualFile) {
        if (project.isDisposed || virtualFile.isDirectory) return
        val settings = SecureFlowSettingsState.getInstance()
        if (settings.scanMode == ScanMode.OFF) {
            statusMessage = "SecureFlow scanning is disabled in Settings (Scan mode: Off)."
            notifyListenersOnly()
            return
        }

        val workspaceRoot = project.basePath ?: virtualFile.parent?.path ?: return
        val targetPath = normalizePath(virtualFile.path)

        runBackgroundScan(
            title = "SecureFlow: Scanning ${virtualFile.name}",
            targetPath = targetPath,
            workspaceRoot = workspaceRoot,
            singleFilePath = targetPath,
            cliPath = settings.cliPath,
            enableAi = settings.enableAi,
        )
    }

    fun scanProjectAsync() {
        if (project.isDisposed) return
        val settings = SecureFlowSettingsState.getInstance()
        if (settings.scanMode == ScanMode.OFF) {
            statusMessage = "SecureFlow scanning is disabled in Settings (Scan mode: Off)."
            notifyListenersOnly()
            return
        }

        val workspaceRoot = project.basePath ?: return
        runBackgroundScan(
            title = "SecureFlow: Scanning Project",
            targetPath = normalizePath(workspaceRoot),
            workspaceRoot = normalizePath(workspaceRoot),
            singleFilePath = null,
            cliPath = settings.cliPath,
            enableAi = settings.enableAi,
        )
    }

    private fun runBackgroundScan(
        title: String,
        targetPath: String,
        workspaceRoot: String,
        singleFilePath: String?,
        cliPath: String,
        enableAi: Boolean,
    ) {
        statusMessage = "$title..."
        notifyListenersOnly()

        ProgressManager.getInstance().run(
            object : Task.Backgroundable(project, title, true) {
                override fun run(indicator: ProgressIndicator) {
                    indicator.isIndeterminate = true
                    val outcome = SecureFlowCliRunner.runCliScan(
                        cliPath = cliPath,
                        targetPath = targetPath,
                        workspaceRoot = workspaceRoot,
                        enableAi = enableAi,
                    )

                    if (project.isDisposed) return

                    when (outcome) {
                        is CliRunOutcome.Success -> {
                            missingCliNotified.set(false)
                            missingCliMessage = null
                            applyFindings(outcome.findings, singleFilePath)
                            val count = findingsByFile.values.sumOf { it.size }
                            val fileCount = findingsByFile.size
                            statusMessage = if (count == 0) {
                                "No findings detected."
                            } else {
                                "Detected $count finding(s) across $fileCount file(s)."
                            }
                            notifyAndRestartDaemon()
                        }

                        is CliRunOutcome.Ignored -> {
                            if (singleFilePath != null) {
                                findingsByFile.remove(singleFilePath)
                            }
                            missingCliMessage = null
                            statusMessage = outcome.message
                            notifyAndRestartDaemon()
                        }

                        is CliRunOutcome.CliNotFound -> {
                            missingCliMessage = outcome.message
                            statusMessage = "SecureFlow CLI not found."
                            notifyListenersOnly()
                            if (missingCliNotified.compareAndSet(false, true)) {
                                showMissingCliNotification(outcome.message)
                            }
                        }

                        is CliRunOutcome.ParseError,
                        is CliRunOutcome.ExecutionError,
                        -> {
                            val errMsg = when (outcome) {
                                is CliRunOutcome.ParseError -> outcome.message
                                is CliRunOutcome.ExecutionError -> outcome.message
                                else -> "SecureFlow scan failed."
                            }
                            statusMessage = errMsg
                            notifyListenersOnly()
                            showErrorNotification(errMsg)
                        }
                    }
                }
            },
        )
    }

    private fun applyFindings(findings: List<SecureFlowFinding>, singleFilePath: String?) {
        if (singleFilePath != null) {
            findingsByFile.remove(singleFilePath)
        } else {
            findingsByFile.clear()
        }

        val grouped = findings.groupBy { normalizePath(it.filePath) }
        for ((path, list) in grouped) {
            findingsByFile[path] = list.sortedWith(compareBy({ it.severity.rank }, { it.line }, { it.ruleId }))
        }
    }

    private fun notifyAndRestartDaemon() {
        val snapshot = currentSnapshot()
        ApplicationManager.getApplication().invokeLater {
            if (project.isDisposed) return@invokeLater
            DaemonCodeAnalyzer.getInstance(project).restart()
            for (listener in listeners) {
                listener.onFindingsUpdated(snapshot)
            }
        }
    }

    private fun notifyListenersOnly() {
        val snapshot = currentSnapshot()
        ApplicationManager.getApplication().invokeLater {
            if (project.isDisposed) return@invokeLater
            for (listener in listeners) {
                listener.onFindingsUpdated(snapshot)
            }
        }
    }

    private fun showMissingCliNotification(message: String) {
        ApplicationManager.getApplication().invokeLater {
            if (project.isDisposed) return@invokeLater
            NotificationGroupManager.getInstance()
                .getNotificationGroup("SecureFlow")
                .createNotification("SecureFlow CLI Not Found", message, NotificationType.ERROR)
                .addAction(
                    NotificationAction.createSimpleExpiring("Open Install Guide") {
                        BrowserUtil.browse(SecureFlowCliRunner.CLI_INSTALL_URL)
                    },
                )
                .addAction(
                    NotificationAction.createSimpleExpiring("Configure CLI Path") {
                        ShowSettingsUtil.getInstance()
                            .showSettingsDialog(project, SecureFlowConfigurable::class.java)
                    },
                )
                .notify(project)
        }
    }

    private fun showErrorNotification(message: String) {
        ApplicationManager.getApplication().invokeLater {
            if (project.isDisposed) return@invokeLater
            NotificationGroupManager.getInstance()
                .getNotificationGroup("SecureFlow")
                .createNotification("SecureFlow Scan Error", message, NotificationType.WARNING)
                .notify(project)
        }
    }

    override fun dispose() {
        listeners.clear()
        findingsByFile.clear()
    }

    companion object {
        fun normalizePath(filePath: String): String {
            return try {
                Paths.get(filePath).toAbsolutePath().normalize().toString()
            } catch (_: Exception) {
                filePath
            }
        }

        fun groupFindingsByFile(
            findingsByFile: Map<String, List<SecureFlowFinding>>,
            workspaceRoot: String?,
        ): List<FileFindingsGroup> {
            val rootPath = workspaceRoot?.let {
                try {
                    Paths.get(it).toAbsolutePath().normalize()
                } catch (_: Exception) {
                    null
                }
            }

            return findingsByFile.entries
                .filter { it.value.isNotEmpty() }
                .map { (filePath, items) ->
                    val displayPath = if (rootPath != null) {
                        try {
                            val rel = rootPath.relativize(Paths.get(filePath).toAbsolutePath().normalize())
                            rel.toString().replace('\\', '/')
                        } catch (_: Exception) {
                            filePath
                        }
                    } else {
                        filePath
                    }
                    FileFindingsGroup(
                        filePath = filePath,
                        displayPath = displayPath,
                        findings = items.sortedWith(
                            compareBy({ it.severity.rank }, { it.line }, { it.ruleId }),
                        ),
                    )
                }
                .sortedBy { it.displayPath }
        }
    }
}
