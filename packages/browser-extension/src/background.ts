import { fetchPrScanSummary, loadExtensionSettings } from "./api-client";
import type { FetchSummaryOutcome } from "./types";

declare const chrome: {
  storage: { local: { get: (k: string) => Promise<Record<string, unknown>> } };
  runtime: {
    openOptionsPage: () => void;
    onMessage: {
      addListener: (
        cb: (
          message: { type?: string; repository?: string; prNumber?: number },
          sender: unknown,
          sendResponse: (resp: FetchSummaryOutcome) => void,
        ) => boolean | void,
      ) => void;
    };
  };
};

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "OPEN_OPTIONS") {
    chrome.runtime.openOptionsPage();
    return false;
  }

  if (message?.type === "FETCH_PR_SUMMARY" && message.repository && message.prNumber) {
    (async () => {
      const settings = await loadExtensionSettings(chrome.storage.local);
      const outcome = await fetchPrScanSummary({
        serverUrl: settings.serverUrl,
        apiToken: settings.apiToken,
        repositoryFullName: message.repository!,
        prNumber: Number(message.prNumber),
      });
      sendResponse(outcome);
    })().catch(() => {
      sendResponse({
        status: "error",
        message: "Unexpected error querying SecureFlow.",
      });
    });
    return true;
  }

  return false;
});
