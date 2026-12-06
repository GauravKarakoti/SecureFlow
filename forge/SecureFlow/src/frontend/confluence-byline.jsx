import React from "react";
import ForgeReconciler from "@forge/react";
import ContextGraphView, { PanelErrorBoundary } from "./components/ContextGraphView.jsx";

export function ConfluenceByline() {
  return (
    <PanelErrorBoundary product="confluence">
      <ContextGraphView product="confluence" resolverMethod="getConfluenceContext" />
    </PanelErrorBoundary>
  );
}

if (typeof ForgeReconciler?.render === "function") {
  ForgeReconciler.render(
    <React.StrictMode>
      <ConfluenceByline />
    </React.StrictMode>,
  );
}
