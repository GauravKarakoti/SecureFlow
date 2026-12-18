import {
  DEFAULT_SERVER_URL,
  loadExtensionSettings,
  saveExtensionSettings,
  SETTINGS_STORAGE_KEY,
} from "./api-client";

declare const chrome: {
  storage: {
    local: {
      get: (k: string) => Promise<Record<string, unknown>>;
      set: (items: Record<string, unknown>) => Promise<void>;
      remove: (keys: string | string[]) => Promise<void>;
    };
  };
};

const form = document.getElementById("settings-form") as HTMLFormElement | null;
const serverInput = document.getElementById("server-url") as HTMLInputElement | null;
const tokenInput = document.getElementById("api-token") as HTMLInputElement | null;
const clearBtn = document.getElementById("clear-btn") as HTMLButtonElement | null;
const statusEl = document.getElementById("status");

function setStatus(message: string, ok: boolean): void {
  if (!statusEl) return;
  statusEl.textContent = message;
  statusEl.className = ok ? "ok" : "err";
}

async function init(): Promise<void> {
  const current = await loadExtensionSettings(chrome.storage.local);
  if (serverInput) serverInput.value = current.serverUrl || DEFAULT_SERVER_URL;
  if (tokenInput) tokenInput.value = current.apiToken;
}

form?.addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await saveExtensionSettings(chrome.storage.local, {
      serverUrl: serverInput?.value || DEFAULT_SERVER_URL,
      apiToken: tokenInput?.value || "",
    });
    setStatus("Settings saved locally (no code content stored).", true);
  } catch (err: unknown) {
    setStatus(err instanceof Error ? err.message : "Failed to save settings.", false);
  }
});

clearBtn?.addEventListener("click", async () => {
  await chrome.storage.local.remove(SETTINGS_STORAGE_KEY);
  if (serverInput) serverInput.value = DEFAULT_SERVER_URL;
  if (tokenInput) tokenInput.value = "";
  setStatus("Stored API token cleared.", true);
});

void init();
