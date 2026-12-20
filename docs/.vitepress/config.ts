import { defineConfig } from "vitepress";

export default defineConfig({
  title: "SecureFlow Docs",
  description: "Automated PR security scanning, secret detection, and defense in depth.",
  base: "/",
  cleanUrls: true,
  lastUpdated: true,
  // Ignore links to source files outside the docs folder and local dev ports
  ignoreDeadLinks: [/^https?:\/\/localhost/, /^(\.\/)?\.\.\//, /^file:\/\//, /^mailto:/],
  markdown: {
    // Turn ```mermaid fences into <MermaidDiagram> (registered in ./theme) so they
    // render as diagrams instead of plain code blocks (#2178).
    config(md) {
      const fence = md.renderer.rules.fence!;
      md.renderer.rules.fence = (tokens, idx, options, env, self) => {
        const token = tokens[idx];
        if (token.info.trim() === "mermaid") {
          return `<MermaidDiagram code="${encodeURIComponent(token.content)}" />\n`;
        }
        return fence(tokens, idx, options, env, self);
      };
    },
  },
  themeConfig: {
    siteTitle: "SecureFlow",
    logo: "/logo.png",
    search: {
      provider: "local",
      options: {
        detailedView: true,
      },
    },
    editLink: {
      pattern: "https://github.com/GauravKarakoti/SecureFlow/edit/main/docs/:path",
      text: "Edit this page on GitHub",
    },
    nav: [
      { text: "Home", link: "/" },
      { text: "Getting Started", link: "/setup" },
      { text: "Architecture", link: "/architecture" },
      { text: "Security", link: "/security/rate-limiting" },
      { text: "Operations", link: "/runbook" },
      { text: "API", link: "/api" },
      {
        text: "v0.1.0",
        items: [
          { text: "Changelog", link: "https://github.com/GauravKarakoti/SecureFlow/releases" },
          { text: "GitHub Repository", link: "https://github.com/GauravKarakoti/SecureFlow" },
          {
            text: "API Client (npm)",
            link: "https://www.npmjs.com/package/@secureflow/api-client",
          },
          {
            text: "GitHub Action (Marketplace)",
            link: "https://github.com/marketplace/actions/secureflow-security-scan",
          },
        ],
      },
    ],
    sidebar: [
      {
        text: "Getting Started",
        collapsed: false,
        items: [
          { text: "Local Setup Guide", link: "/setup" },
          { text: "Troubleshooting Guide", link: "/troubleshooting" },
          { text: "Environment Variables", link: "/environment-variables" },
          { text: "Deployment & Egress Hardening", link: "/deployment" },
          { text: "Safe Upgrade Guide", link: "/upgrade" },
          { text: "Safe Database Migrations", link: "/safe-migrations" },
          { text: "Backup & Restore Scripts Guide", link: "/backup-restore" },
          { text: "Database Backup & Restore", link: "/database-backup-restore" },
          { text: "QNX SDP 8.0 Toolchain", link: "/qnx-toolchain" },
          { text: "QNX 8.0 End-to-End Codelab", link: "/qnx8-codelab" },
          { text: "CI Examples Gallery", link: "/ci-examples/" },
        ],
      },
      {
        text: "Architecture & Design",
        collapsed: false,
        items: [
          { text: "Architecture & Contributor Guide", link: "/architecture" },
          { text: "Architecture Decision Records (ADRs)", link: "/adr/" },
          { text: "ADR-0001: BullMQ & Redis Workers", link: "/adr/0001-bullmq-redis-queue-worker" },
          {
            text: "ADR-0002: Multi-Provider LLM via Genkit",
            link: "/adr/0002-multi-provider-genkit-llm-orchestration",
          },
          { text: "ADR-0003: PostgreSQL & Prisma ORM", link: "/adr/0003-postgresql-prisma-orm" },
          {
            text: "ADR-0004: Auth.js & GitHub OAuth RBAC",
            link: "/adr/0004-authjs-github-oauth-rbac",
          },
          { text: "System Blueprint", link: "/blueprint" },
          { text: "Threat Model & STRIDE Analysis", link: "/threat-model" },
          { text: "Data Handling & Privacy", link: "/data-handling" },
          { text: "CODEOWNERS & Ownership", link: "/codeowners-ownership" },
          { text: "Data Retention Policy", link: "/data-retention" },
          { text: "Status Badge", link: "/status-badge" },
        ],
      },
      {
        text: "Security & Hardening",
        collapsed: false,
        items: [
          { text: "API Rate Limiting", link: "/security/rate-limiting" },
          { text: "Dependency Vulnerability Triage", link: "/security/dependency-triage" },
          { text: "Finding Encryption at Rest", link: "/security/finding-encryption" },
          { text: "Prompt Injection Defense", link: "/security/prompt-injection" },
          { text: "Fork Pull Request Security", link: "/fork-pull-requests" },
          { text: "HTTP Response Headers", link: "/security/response-headers" },
          { text: "Outbound Webhook Dispatch", link: "/security/outbound-webhooks" },
          { text: "CLI NPM Provenance", link: "/cli-provenance" },
        ],
      },
      {
        text: "Policies & Gates",
        collapsed: false,
        items: [
          { text: "Severity Levels & PR Blocking", link: "/severity-levels" },
          { text: "Configurable PR Gate (.secureflow.json)", link: "/gate-configuration" },
          { text: "Framework-Aware Web Rules Reference", link: "/framework-rules-reference" },
          { text: "Repository YAML Configuration (.secureflow.yml)", link: "/yaml-configuration" },
          { text: "Blocking Merges on Critical Findings", link: "/block-merge-on-critical" },
          { text: "Policy Export and Import Format", link: "/policy-export-import" },
          { text: "Deterministic Security Rules Reference", link: "/rules" },
          { text: "Adding a Built-In Policy", link: "/adding-a-policy" },
          { text: "QNX Real-Time Paths", link: "/policies/bound-qnx-real-time-paths" },
          {
            text: "QNX Resource Manager Inputs",
            link: "/policies/validate-qnx-resource-manager-inputs",
          },
          {
            text: "QNX Driver Bounds Checks",
            link: "/policies/enforce-bounds-checks-in-qnx-drivers",
          },
        ],
      },
      {
        text: "Inference & Performance",
        collapsed: false,
        items: [
          { text: "Local Model & VRAM Configuration", link: "/local-inference" },
          { text: "Local Inference & Worker HPA", link: "/helm-local-inference-vram-hpa" },
          { text: "Finding Query Performance", link: "/finding-query-performance" },
          { text: "Webhook Load Testing & Benchmarks", link: "/load-testing" },
        ],
      },
      {
        text: "Operations & Observability",
        collapsed: false,
        items: [
          { text: "Operations Runbook", link: "/runbook" },
          { text: "Logging & Metrics Observability", link: "/observability" },
          { text: "Threat Intelligence MCP Server", link: "/mcp-server" },
          { text: "VS Code Extension & Publishing", link: "/vscode-extension" },
          { text: "JetBrains Plugin & Publishing", link: "/jetbrains-plugin" },
          { text: "Browser Extension & Publishing", link: "/browser-extension" },
          { text: "QNX 8.0 Build Provenance", link: "/qnx-build-provenance" },
        ],
      },
      {
        text: "API Reference",
        collapsed: false,
        items: [{ text: "REST API Overview", link: "/api" }],
      },
    ],
    socialLinks: [{ icon: "github", link: "https://github.com/GauravKarakoti/SecureFlow" }],
    footer: {
      message: "Released under the MIT License.",
      copyright: "Copyright © 2026 SecureFlow Team",
    },
  },
});
