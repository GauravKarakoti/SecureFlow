package dev.secureflow.jetbrains.toolwindow

import com.intellij.icons.AllIcons
import com.intellij.ide.BrowserUtil
import com.intellij.openapi.Disposable
import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.ActionPlaces
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.DefaultActionGroup
import com.intellij.openapi.components.service
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.options.ShowSettingsUtil
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.ui.ColoredTreeCellRenderer
import com.intellij.ui.JBColor
import com.intellij.ui.JBSplitter
import com.intellij.ui.SimpleTextAttributes
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.treeStructure.Tree
import com.intellij.util.ui.JBUI
import dev.secureflow.jetbrains.cli.SecureFlowCliRunner
import dev.secureflow.jetbrains.model.FileFindingsGroup
import dev.secureflow.jetbrains.model.FindingSeverity
import dev.secureflow.jetbrains.model.SecureFlowFinding
import dev.secureflow.jetbrains.service.FindingsUpdateListener
import dev.secureflow.jetbrains.service.SecureFlowProjectService
import dev.secureflow.jetbrains.service.SecureFlowSnapshot
import dev.secureflow.jetbrains.settings.SecureFlowConfigurable
import java.awt.BorderLayout
import java.awt.FlowLayout
import java.awt.event.KeyAdapter
import java.awt.event.KeyEvent
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import javax.swing.JButton
import javax.swing.JEditorPane
import javax.swing.JPanel
import javax.swing.JTree
import javax.swing.event.HyperlinkEvent
import javax.swing.tree.DefaultMutableTreeNode
import javax.swing.tree.DefaultTreeModel

class SecureFlowToolWindowPanel(private val project: Project) : JPanel(BorderLayout()), Disposable {

    private val rootNode = DefaultMutableTreeNode("SecureFlow Findings")
    private val treeModel = DefaultTreeModel(rootNode)
    private val tree = Tree(treeModel)
    private val statusLabel = JBLabel("Ready")
    private val missingCliPanel = JPanel(BorderLayout())
    private val missingCliText = JBLabel()
    private val detailsPane = JEditorPane("text/html", "").apply {
        isEditable = false
        border = JBUI.Borders.empty(8)
        text = emptyDetailsHtml()
        addHyperlinkListener { event ->
            if (event.eventType == HyperlinkEvent.EventType.ACTIVATED && event.url != null) {
                BrowserUtil.browse(event.url)
            }
        }
    }

    private val listener = FindingsUpdateListener { snapshot ->
        renderSnapshot(snapshot)
    }

    init {
        val headerPanel = JPanel(BorderLayout())
        headerPanel.add(createToolbarPanel(), BorderLayout.WEST)
        statusLabel.border = JBUI.Borders.emptyRight(8)
        headerPanel.add(statusLabel, BorderLayout.EAST)

        configureMissingCliBanner()

        val topContainer = JPanel(BorderLayout()).apply {
            add(headerPanel, BorderLayout.NORTH)
            add(missingCliPanel, BorderLayout.CENTER)
        }
        add(topContainer, BorderLayout.NORTH)

        configureFindingsTree()

        val splitter = JBSplitter(false, 0.55f).apply {
            firstComponent = JBScrollPane(tree)
            secondComponent = JBScrollPane(detailsPane)
        }
        add(splitter, BorderLayout.CENTER)

        project.service<SecureFlowProjectService>().addListener(listener)
    }

    private fun createToolbarPanel(): JPanel {
        val group = DefaultActionGroup().apply {
            add(
                object : AnAction(
                    "Scan Current File",
                    "Run SecureFlow CLI on the active editor file",
                    AllIcons.Actions.Execute,
                ) {
                    override fun getActionUpdateThread(): ActionUpdateThread = ActionUpdateThread.BGT

                    override fun actionPerformed(e: AnActionEvent) {
                        val file = FileEditorManager.getInstance(project).selectedFiles.firstOrNull() ?: return
                        project.service<SecureFlowProjectService>().scanFileAsync(file)
                    }
                },
            )
            add(
                object : AnAction(
                    "Scan Project",
                    "Run SecureFlow CLI across the project directory",
                    AllIcons.Actions.Find,
                ) {
                    override fun getActionUpdateThread(): ActionUpdateThread = ActionUpdateThread.BGT

                    override fun actionPerformed(e: AnActionEvent) {
                        project.service<SecureFlowProjectService>().scanProjectAsync()
                    }
                },
            )
            add(
                object : AnAction(
                    "Clear Findings",
                    "Clear current findings and annotations",
                    AllIcons.Actions.GC,
                ) {
                    override fun getActionUpdateThread(): ActionUpdateThread = ActionUpdateThread.BGT

                    override fun actionPerformed(e: AnActionEvent) {
                        project.service<SecureFlowProjectService>().clearFindings()
                    }
                },
            )
            add(
                object : AnAction(
                    "Settings",
                    "Configure SecureFlow scan mode and CLI path",
                    AllIcons.General.Settings,
                ) {
                    override fun getActionUpdateThread(): ActionUpdateThread = ActionUpdateThread.BGT

                    override fun actionPerformed(e: AnActionEvent) {
                        ShowSettingsUtil.getInstance().showSettingsDialog(
                            project,
                            SecureFlowConfigurable::class.java,
                        )
                    }
                },
            )
        }

        val toolbar = ActionManager.getInstance().createActionToolbar(
            ActionPlaces.TOOLBAR,
            group,
            true,
        )
        toolbar.targetComponent = this
        return JPanel(BorderLayout()).apply {
            add(toolbar.component, BorderLayout.CENTER)
        }
    }

    private fun configureMissingCliBanner() {
        missingCliPanel.isVisible = false
        missingCliPanel.border = JBUI.Borders.empty(6, 8)
        missingCliPanel.background = JBColor(0xFFF3CD, 0x3D2E14)

        val buttons = JPanel(FlowLayout(FlowLayout.RIGHT, 6, 0)).apply {
            isOpaque = false
            add(
                JButton("Install CLI Guide").apply {
                    addActionListener { BrowserUtil.browse(SecureFlowCliRunner.CLI_INSTALL_URL) }
                },
            )
            add(
                JButton("Configure Path...").apply {
                    addActionListener {
                        ShowSettingsUtil.getInstance().showSettingsDialog(
                            project,
                            SecureFlowConfigurable::class.java,
                        )
                    }
                },
            )
        }

        missingCliPanel.add(missingCliText, BorderLayout.CENTER)
        missingCliPanel.add(buttons, BorderLayout.EAST)
    }

    private fun configureFindingsTree() {
        tree.isRootVisible = false
        tree.showsRootHandles = true
        tree.emptyText.text = "No SecureFlow findings. Save a file or run Scan Project."

        tree.cellRenderer = object : ColoredTreeCellRenderer() {
            override fun customizeCellRenderer(
                tree: JTree,
                value: Any?,
                selected: Boolean,
                expanded: Boolean,
                leaf: Boolean,
                row: Int,
                hasFocus: Boolean,
            ) {
                val node = value as? DefaultMutableTreeNode ?: return
                when (val userObject = node.userObject) {
                    is FileFindingsGroup -> {
                        icon = AllIcons.FileTypes.Any_type
                        append(userObject.displayPath, SimpleTextAttributes.REGULAR_BOLD_ATTRIBUTES)
                        append(
                            " (${userObject.findings.size})",
                            SimpleTextAttributes.GRAYED_ATTRIBUTES,
                        )
                    }

                    is SecureFlowFinding -> {
                        icon = when (userObject.severity) {
                            FindingSeverity.CRITICAL, FindingSeverity.HIGH -> AllIcons.General.Error
                            FindingSeverity.MEDIUM -> AllIcons.General.Warning
                            FindingSeverity.LOW, FindingSeverity.INFO -> AllIcons.General.Information
                        }
                        val sevAttr = when (userObject.severity) {
                            FindingSeverity.CRITICAL, FindingSeverity.HIGH ->
                                SimpleTextAttributes(SimpleTextAttributes.STYLE_BOLD, JBColor.RED)
                            FindingSeverity.MEDIUM ->
                                SimpleTextAttributes(SimpleTextAttributes.STYLE_BOLD, JBColor.ORANGE)
                            FindingSeverity.LOW, FindingSeverity.INFO ->
                                SimpleTextAttributes.GRAYED_BOLD_ATTRIBUTES
                        }
                        append("[${userObject.severity.name}] ", sevAttr)
                        append("Line ${userObject.line}: ", SimpleTextAttributes.GRAYED_ATTRIBUTES)
                        append(userObject.title, SimpleTextAttributes.REGULAR_ATTRIBUTES)
                        append(" (${userObject.ruleId})", SimpleTextAttributes.GRAYED_SMALL_ATTRIBUTES)
                    }
                }
            }
        }

        tree.addTreeSelectionListener {
            val node = tree.lastSelectedPathComponent as? DefaultMutableTreeNode
            val finding = node?.userObject as? SecureFlowFinding
            detailsPane.text = if (finding != null) formatFindingDetailsHtml(finding) else emptyDetailsHtml()
            detailsPane.caretPosition = 0
        }

        tree.addMouseListener(
            object : MouseAdapter() {
                override fun mouseClicked(e: MouseEvent) {
                    if (e.clickCount == 2) {
                        navigateSelectedFinding()
                    }
                }
            },
        )

        tree.addKeyListener(
            object : KeyAdapter() {
                override fun keyPressed(e: KeyEvent) {
                    if (e.keyCode == KeyEvent.VK_ENTER) {
                        navigateSelectedFinding()
                    }
                }
            },
        )
    }

    private fun navigateSelectedFinding() {
        val node = tree.lastSelectedPathComponent as? DefaultMutableTreeNode ?: return
        val finding = node.userObject as? SecureFlowFinding ?: return
        val vf = LocalFileSystem.getInstance().findFileByPath(finding.filePath) ?: return
        OpenFileDescriptor(project, vf, (finding.line - 1).coerceAtLeast(0), 0).navigate(true)
    }

    private fun renderSnapshot(snapshot: SecureFlowSnapshot) {
        statusLabel.text = snapshot.statusMessage

        val missingMsg = snapshot.missingCliMessage
        if (!missingMsg.isNullOrBlank()) {
            missingCliText.text =
                "<html><b>CLI Missing:</b> ${escapeHtml(missingMsg)}</html>"
            missingCliPanel.isVisible = true
        } else {
            missingCliPanel.isVisible = false
        }

        rootNode.removeAllChildren()
        for (group in snapshot.groups) {
            val fileNode = DefaultMutableTreeNode(group)
            for (finding in group.findings) {
                fileNode.add(DefaultMutableTreeNode(finding))
            }
            rootNode.add(fileNode)
        }
        treeModel.reload()
        for (row in 0 until tree.rowCount) {
            tree.expandRow(row)
        }
    }

    private fun emptyDetailsHtml(): String {
        return "<html><body style='font-family:sans-serif;padding:4px;'>" +
            "<p>Select a finding from the grouped file tree to inspect its severity, explanation, and remediation guidance.</p>" +
            "</body></html>"
    }

    private fun formatFindingDetailsHtml(finding: SecureFlowFinding): String {
        val helpLink = if (!finding.helpUrl.isNullOrBlank()) {
            "<p><b>Documentation:</b> <a href=\"${escapeHtml(finding.helpUrl)}\">${escapeHtml(finding.helpUrl)}</a></p>"
        } else {
            ""
        }
        val snippetBlock = if (!finding.maskedSnippet.isNullOrBlank()) {
            "<p><b>Snippet:</b></p><pre style='padding:6px;border:1px solid #555;'>${escapeHtml(finding.maskedSnippet)}</pre>"
        } else {
            ""
        }
        return "<html><body style='font-family:sans-serif;padding:4px;'>" +
            "<h3 style='margin-top:0;'>${escapeHtml(finding.title)}</h3>" +
            "<p><b>Severity:</b> ${escapeHtml(finding.severity.name)} &nbsp;|&nbsp; " +
            "<b>Rule:</b> <code>${escapeHtml(finding.ruleId)}</code> &nbsp;|&nbsp; " +
            "<b>Line:</b> ${finding.line}</p>" +
            "<p><b>File:</b> <code>${escapeHtml(finding.filePath)}</code></p>" +
            "<p><b>Explanation:</b><br/>${escapeHtml(finding.explanation)}</p>" +
            "<p><b>Remediation:</b><br/>${escapeHtml(finding.suggestedFix)}</p>" +
            snippetBlock +
            helpLink +
            "</body></html>"
    }

    private fun escapeHtml(raw: String): String {
        return raw
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
    }

    override fun dispose() {
        project.service<SecureFlowProjectService>().removeListener(listener)
    }
}
