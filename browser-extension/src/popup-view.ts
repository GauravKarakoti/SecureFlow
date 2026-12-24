import type { ParsedGitHubPr } from "./pr-detector";
import type { FetchSummaryOutcome, PrSummaryResponse, Severity } from "./types";

export type PopupState =
  | { view: "loading" }
  | { view: "no_pr" }
  | { view: "result"; pr: ParsedGitHubPr; outcome: FetchSummaryOutcome };

const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

function element<K extends keyof HTMLElementTagNameMap>(
  doc: Document,
  tag: K,
  className: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = doc.createElement(tag);
  node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/** Only web links are clickable, whatever the server sends back. */
function isWebUrl(value: string): boolean {
  try {
    const { protocol } = new URL(value);
    return protocol === "https:" || protocol === "http:";
  } catch {
    return false;
  }
}

function renderSummary(doc: Document, container: HTMLElement, data: PrSummaryResponse): void {
  const verdict = String(data.verdict || "PENDING").toUpperCase();
  const known = verdict === "PASS" || verdict === "REVIEW" || verdict === "BLOCK";
  container.appendChild(
    element(doc, "span", `badge badge-${known ? verdict : "PENDING"}`, verdict),
  );

  const counts = element(doc, "ul", "counts");
  for (const severity of SEVERITIES) {
    const item = element(doc, "li", "count");
    item.appendChild(element(doc, "strong", "", String(data.severityCounts[severity] ?? 0)));
    item.appendChild(element(doc, "span", "", severity.toLowerCase()));
    counts.appendChild(item);
  }
  container.appendChild(counts);

  if (data.topFindings.length > 0) {
    const list = element(doc, "ul", "findings");
    for (const finding of data.topFindings.slice(0, 3)) {
      const item = element(doc, "li", "finding");
      item.appendChild(element(doc, "span", "", `[${finding.severity}] ${finding.type}`));
      const location = finding.lineStart
        ? `${finding.fileLocation}:${finding.lineStart}`
        : finding.fileLocation;
      item.appendChild(element(doc, "span", "location", location));
      list.appendChild(item);
    }
    container.appendChild(list);
  } else {
    container.appendChild(
      element(
        doc,
        "p",
        "note",
        data.scanned
          ? "No findings reported for the latest scan."
          : "No scan result recorded for this pull request yet.",
      ),
    );
  }

  if (isWebUrl(data.missionControlUrl)) {
    const link = element(doc, "a", "link", "Open in Mission Control");
    link.href = data.missionControlUrl;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    container.appendChild(link);
  }
}

/**
 * Draws the popup body for the given state. Uses textContent only, so nothing
 * from the server is ever parsed as HTML.
 */
export function renderPopup(container: HTMLElement, state: PopupState): void {
  const doc = container.ownerDocument;
  container.replaceChildren();
  container.setAttribute("data-view", state.view === "result" ? state.outcome.status : state.view);

  if (state.view === "loading") {
    container.appendChild(element(doc, "p", "note", "Checking this pull request…"));
    return;
  }

  if (state.view === "no_pr") {
    container.appendChild(
      element(doc, "p", "note", "Open a GitHub pull request to see its SecureFlow verdict."),
    );
    return;
  }

  const { pr, outcome } = state;
  container.appendChild(element(doc, "p", "pr", `${pr.fullName} #${pr.prNumber}`));

  if (outcome.status === "ok") {
    renderSummary(doc, container, outcome.data);
  } else if (outcome.status === "not_connected") {
    container.appendChild(
      element(doc, "p", "note", "This repository is not connected to SecureFlow."),
    );
  } else {
    container.appendChild(element(doc, "p", "error", outcome.message));
  }
}
