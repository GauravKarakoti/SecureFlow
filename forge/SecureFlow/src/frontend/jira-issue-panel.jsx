import React from "react";
import ForgeReconciler from "@forge/react";
import ContextGraphView, { PanelErrorBoundary } from "./components/ContextGraphView.jsx";

export function JiraIssuePanel() {
  return (
    <PanelErrorBoundary product="jira">
      <ContextGraphView product="jira" resolverMethod="getIssueContext" />
    </PanelErrorBoundary>
  );
}

if (typeof ForgeReconciler?.render === "function") {
  ForgeReconciler.render(
    <React.StrictMode>
      <JiraIssuePanel />
    </React.StrictMode>,
  );
}
