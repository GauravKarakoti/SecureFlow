package dev.secureflow.jetbrains.settings

import com.intellij.openapi.options.Configurable
import com.intellij.openapi.ui.ComboBox
import com.intellij.ui.SimpleListCellRenderer
import com.intellij.ui.components.JBCheckBox
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBTextField
import com.intellij.util.ui.FormBuilder
import dev.secureflow.jetbrains.model.ScanMode
import javax.swing.JComponent
import javax.swing.JPanel

class SecureFlowConfigurable : Configurable {

    private var scanModeCombo: ComboBox<ScanMode>? = null
    private var cliPathField: JBTextField? = null
    private var enableAiCheckBox: JBCheckBox? = null
    private var panel: JPanel? = null

    override fun getDisplayName(): String = "SecureFlow"

    override fun createComponent(): JComponent {
        val combo = ComboBox(ScanMode.entries.toTypedArray()).apply {
            renderer = SimpleListCellRenderer.create<ScanMode> { label, value, _ ->
                label.text = value?.label ?: ""
            }
        }
        val pathField = JBTextField()
        val aiCheck = JBCheckBox("Enable AI-assisted scanning (--ai)")
        val installHint = JBLabel(
            "<html><small>Install CLI: <code>npm install -g secureflow-cli</code> or " +
                "<code>brew install GauravKarakoti/tap/secureflow</code></small></html>",
        )

        scanModeCombo = combo
        cliPathField = pathField
        enableAiCheckBox = aiCheck

        val built = FormBuilder.createFormBuilder()
            .addLabeledComponent("Scan mode:", combo, 1, false)
            .addLabeledComponent("CLI executable path:", pathField, 1, false)
            .addComponentToRightColumn(installHint, 1)
            .addComponent(aiCheck, 1)
            .addComponentFillVertically(JPanel(), 0)
            .panel

        panel = built
        reset()
        return built
    }

    override fun isModified(): Boolean {
        val settings = SecureFlowSettingsState.getInstance()
        val selectedMode = scanModeCombo?.selectedItem as? ScanMode ?: settings.scanMode
        val configuredPath = cliPathField?.text?.trim()?.ifEmpty { "secureflow" } ?: settings.cliPath
        val ai = enableAiCheckBox?.isSelected ?: settings.enableAi
        return selectedMode != settings.scanMode ||
            configuredPath != settings.cliPath ||
            ai != settings.enableAi
    }

    override fun apply() {
        val settings = SecureFlowSettingsState.getInstance()
        settings.scanMode = (scanModeCombo?.selectedItem as? ScanMode) ?: ScanMode.ON_SAVE
        settings.cliPath = cliPathField?.text?.trim().orEmpty().ifEmpty { "secureflow" }
        settings.enableAi = enableAiCheckBox?.isSelected ?: false
    }

    override fun reset() {
        val settings = SecureFlowSettingsState.getInstance()
        scanModeCombo?.selectedItem = settings.scanMode
        cliPathField?.text = settings.cliPath
        enableAiCheckBox?.isSelected = settings.enableAi
    }

    override fun disposeUIResources() {
        panel = null
        scanModeCombo = null
        cliPathField = null
        enableAiCheckBox = null
    }
}
