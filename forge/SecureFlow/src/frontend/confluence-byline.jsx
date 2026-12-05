import React from "react";
import ForgeReconciler from "@forge/react";
import ContextGraphView from "./components/ContextGraphView.jsx";

ForgeReconciler.render(
  <React.StrictMode>
    <ContextGraphView product="confluence" resolverMethod="getConfluenceContext" />
  </React.StrictMode>,
);
