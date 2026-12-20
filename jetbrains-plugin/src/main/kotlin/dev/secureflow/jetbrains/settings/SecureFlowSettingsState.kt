package dev.secureflow.jetbrains.settings

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.PersistentStateComponent
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage
import dev.secureflow.jetbrains.model.ScanMode

@Service(Service.Level.APP)
@State(
    name = "SecureFlowSettings",
    storages = [Storage("secureflow.xml")],
)
class SecureFlowSettingsState : PersistentStateComponent<SecureFlowSettingsState.State> {

    data class State(
        var scanMode: String = ScanMode.ON_SAVE.name,
        var cliPath: String = "secureflow",
        var enableAi: Boolean = false,
    )

    private var state = State()

    override fun getState(): State = state

    override fun loadState(state: State) {
        this.state = state
    }

    var scanMode: ScanMode
        get() = ScanMode.fromString(state.scanMode)
        set(value) {
            state.scanMode = value.name
        }

    var cliPath: String
        get() = state.cliPath.ifBlank { "secureflow" }
        set(value) {
            state.cliPath = value.trim().ifEmpty { "secureflow" }
        }

    var enableAi: Boolean
        get() = state.enableAi
        set(value) {
            state.enableAi = value
        }

    companion object {
        fun getInstance(): SecureFlowSettingsState =
            ApplicationManager.getApplication().getService(SecureFlowSettingsState::class.java)
    }
}
