import { parseGitHubPullRequestUrl } from "./pr-detector";
import { renderPopup } from "./popup-view";
import type { FetchSummaryOutcome } from "./types";

declare const chrome: {
  tabs: {
    query: (info: { active: boolean; currentWindow: boolean }) => Promise<Array<{ url?: string }>>;
  };
  runtime: {
    openOptionsPage: () => void;
    sendMessage: (message: Record<string, unknown>) => Promise<FetchSummaryOutcome>;
  };
};

async function init(container: HTMLElement): Promise<void> {
  renderPopup(container, { view: "loading" });

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const pr = parseGitHubPullRequestUrl(tab?.url ?? "");
  if (!pr) {
    renderPopup(container, { view: "no_pr" });
    return;
  }

  let outcome: FetchSummaryOutcome | undefined;
  try {
    outcome = await chrome.runtime.sendMessage({
      type: "FETCH_PR_SUMMARY",
      repository: pr.fullName,
      prNumber: pr.prNumber,
    });
  } catch {
    outcome = undefined;
  }

  renderPopup(container, {
    view: "result",
    pr,
    outcome: outcome ?? { status: "error", message: "Unexpected error querying SecureFlow." },
  });
}

document.getElementById("settings-btn")?.addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

const content = document.getElementById("popup-content");
if (content) void init(content);
