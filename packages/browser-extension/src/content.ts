import { parseGitHubPullRequestUrl } from "./pr-detector";
import { removeExistingPanel, renderPrPanel } from "./panel";
import type { FetchSummaryOutcome } from "./types";

declare const chrome: {
  runtime: {
    sendMessage: (message: Record<string, unknown>) => Promise<FetchSummaryOutcome>;
  };
};

let lastCheckedUrl = "";

async function evaluateCurrentPage(): Promise<void> {
  const currentUrl = window.location.href;
  if (currentUrl === lastCheckedUrl) return;
  lastCheckedUrl = currentUrl;

  const parsed = parseGitHubPullRequestUrl(currentUrl);
  if (!parsed) {
    removeExistingPanel(document);
    return;
  }

  try {
    const outcome = await chrome.runtime.sendMessage({
      type: "FETCH_PR_SUMMARY",
      repository: parsed.fullName,
      prNumber: parsed.prNumber,
    });
    if (!outcome) return;

    renderPrPanel(outcome, {
      doc: document,
      onOpenOptions: () => {
        void chrome.runtime.sendMessage({ type: "OPEN_OPTIONS" });
      },
    });
  } catch {
    // Fail silently so GitHub page rendering is never disrupted
  }
}

void evaluateCurrentPage();
document.addEventListener("turbo:load", () => void evaluateCurrentPage());
window.addEventListener("popstate", () => void evaluateCurrentPage());
