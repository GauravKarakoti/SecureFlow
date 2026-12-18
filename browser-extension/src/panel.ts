import type { FetchSummaryOutcome } from "./types";

export const PANEL_HOST_ID = "secureflow-pr-summary-host";

const PANEL_STYLES = `
:host {
  display: block;
  margin: 0 0 16px 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  box-sizing: border-box;
}
.sf-card {
  border: 1px solid #d0d7de;
  border-radius: 6px;
  background: #ffffff;
  color: #1f2328;
  padding: 12px 14px;
  font-size: 13px;
  line-height: 1.45;
  box-sizing: border-box;
}
@media (prefers-color-scheme: dark) {
  .sf-card {
    border-color: #30363d;
    background: #161b22;
    color: #e6edf3;
  }
}
.sf-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.sf-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
}
.sf-badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.03em;
}
.sf-badge-PASS { background: #dafbe1; color: #116329; }
.sf-badge-REVIEW { background: #fff8c5; color: #7d4e00; }
.sf-badge-BLOCK { background: #ffebe9; color: #82071e; }
.sf-badge-PENDING { background: #eaeef2; color: #57606a; }
.sf-link {
  color: #0969da;
  text-decoration: none;
  font-weight: 600;
  font-size: 12px;
}
.sf-link:hover {
  text-decoration: underline;
}
.sf-counts {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  margin-top: 8px;
  font-size: 12px;
}
.sf-count-pill {
  padding: 2px 6px;
  border-radius: 4px;
  background: rgba(127, 127, 127, 0.12);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}
.sf-findings {
  margin: 10px 0 0 0;
  padding: 0;
  list-style: none;
  border-top: 1px solid rgba(127, 127, 127, 0.2);
}
.sf-finding-item {
  padding: 6px 0;
  border-bottom: 1px solid rgba(127, 127, 127, 0.12);
  display: flex;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
}
.sf-finding-item:last-child {
  border-bottom: none;
}
.sf-finding-loc {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  opacity: 0.8;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 240px;
}
.sf-error {
  color: #cf222e;
  font-size: 12px;
  margin-top: 6px;
}
.sf-btn {
  background: none;
  border: 1px solid rgba(127, 127, 127, 0.4);
  border-radius: 4px;
  color: inherit;
  font-size: 12px;
  padding: 3px 8px;
  cursor: pointer;
}
`;

export function removeExistingPanel(doc: Document = document): void {
  const existing = doc.getElementById(PANEL_HOST_ID);
  if (existing) existing.remove();
}

export function findGitHubMountTarget(doc: Document = document): Element | null {
  return (
    doc.querySelector("#partial-discussion-header") ||
    doc.querySelector("#discussion_bucket") ||
    doc.querySelector(".repository-content") ||
    doc.querySelector("main")
  );
}

/**
 * Renders an isolated Shadow DOM panel containing SecureFlow verdict, severity counts,
 * top 3 findings, and a Mission Control link without altering GitHub's CSS or page layout.
 * Never renders any code content.
 */
export function renderPrPanel(
  outcome: FetchSummaryOutcome,
  options: { doc?: Document; onOpenOptions?: () => void } = {},
): HTMLElement | null {
  const doc = options.doc ?? document;
  removeExistingPanel(doc);

  if (outcome.status === "not_connected") {
    return null;
  }

  const target = findGitHubMountTarget(doc);
  if (!target || !target.parentElement) {
    return null;
  }

  const host = doc.createElement("div");
  host.id = PANEL_HOST_ID;
  host.setAttribute("data-secureflow-panel", outcome.status);
  const shadow = host.attachShadow({ mode: "open" });

  const styleEl = doc.createElement("style");
  styleEl.textContent = PANEL_STYLES;
  shadow.appendChild(styleEl);

  const card = doc.createElement("div");
  card.className = "sf-card";
  shadow.appendChild(card);

  const header = doc.createElement("div");
  header.className = "sf-header";
  card.appendChild(header);

  const titleRow = doc.createElement("div");
  titleRow.className = "sf-title-row";
  header.appendChild(titleRow);

  const brand = doc.createElement("span");
  brand.textContent = "SecureFlow";
  titleRow.appendChild(brand);

  if (
    outcome.status === "invalid_token" ||
    outcome.status === "missing_token" ||
    outcome.status === "error"
  ) {
    const errDiv = doc.createElement("div");
    errDiv.className = "sf-error";
    errDiv.textContent = outcome.message;
    card.appendChild(errDiv);

    if (options.onOpenOptions) {
      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = "sf-btn";
      btn.textContent = "Extension Options";
      btn.addEventListener("click", () => options.onOpenOptions?.());
      header.appendChild(btn);
    }

    target.parentElement.insertBefore(host, target.nextSibling);
    return host;
  }

  const { data } = outcome;
  const verdict = String(data.verdict || "PENDING").toUpperCase();
  const badge = doc.createElement("span");
  const normalizedVerdict =
    verdict === "PASS" || verdict === "REVIEW" || verdict === "BLOCK" ? verdict : "PENDING";
  badge.className = `sf-badge sf-badge-${normalizedVerdict}`;
  badge.textContent = verdict;
  titleRow.appendChild(badge);

  const link = doc.createElement("a");
  link.className = "sf-link";
  link.href = data.missionControlUrl;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.textContent = "Open in Mission Control";
  header.appendChild(link);

  const counts = doc.createElement("div");
  counts.className = "sf-counts";
  const severities: Array<keyof typeof data.severityCounts> = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  for (const sev of severities) {
    const pill = doc.createElement("span");
    pill.className = "sf-count-pill";
    pill.textContent = `${sev}: ${data.severityCounts[sev] ?? 0}`;
    counts.appendChild(pill);
  }
  card.appendChild(counts);

  if (data.topFindings.length > 0) {
    const list = doc.createElement("ul");
    list.className = "sf-findings";
    for (const f of data.topFindings.slice(0, 3)) {
      const li = doc.createElement("li");
      li.className = "sf-finding-item";

      const left = doc.createElement("span");
      left.textContent = `[${f.severity}] ${f.type}`;
      li.appendChild(left);

      const loc = doc.createElement("span");
      loc.className = "sf-finding-loc";
      loc.textContent = f.lineStart ? `${f.fileLocation}:${f.lineStart}` : f.fileLocation;
      li.appendChild(loc);

      list.appendChild(li);
    }
    card.appendChild(list);
  } else {
    const cleanMsg = doc.createElement("div");
    cleanMsg.style.marginTop = "8px";
    cleanMsg.style.fontSize = "12px";
    cleanMsg.textContent = data.scanned
      ? "No findings reported for the latest scan."
      : "No scan result recorded for this pull request yet.";
    card.appendChild(cleanMsg);
  }

  target.parentElement.insertBefore(host, target.nextSibling);
  return host;
}
