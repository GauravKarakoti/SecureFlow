/**
 * @vitest-environment jsdom
 */
import { describe, it, expect, vi } from "vitest";
import { parseGitHubPullRequestUrl } from "./pr-detector";
import {
  fetchPrScanSummary,
  loadExtensionSettings,
  saveExtensionSettings,
  SETTINGS_STORAGE_KEY,
  type StorageLike,
} from "./api-client";
import { PANEL_HOST_ID, renderPrPanel } from "./panel";

describe("SecureFlow Browser Extension (#2843)", () => {
  describe("GitHub PR page detection", () => {
    it("detects valid GitHub pull request URLs including sub-tabs and ignores non-PR pages", () => {
      expect(parseGitHubPullRequestUrl("https://github.com/acme/webapp/pull/128")).toEqual({
        owner: "acme",
        repo: "webapp",
        fullName: "acme/webapp",
        prNumber: 128,
      });
      expect(parseGitHubPullRequestUrl("https://github.com/acme/webapp/pull/128/files")).toEqual({
        owner: "acme",
        repo: "webapp",
        fullName: "acme/webapp",
        prNumber: 128,
      });

      expect(parseGitHubPullRequestUrl("https://github.com/acme/webapp/issues/128")).toBeNull();
      expect(parseGitHubPullRequestUrl("https://github.com/acme/webapp")).toBeNull();
      expect(parseGitHubPullRequestUrl("https://gitlab.com/acme/webapp/pull/128")).toBeNull();
    });
  });

  describe("API client authentication, connected-repo gating, and zero-code storage", () => {
    it("stores only serverUrl and apiToken in extension storage without code content", async () => {
      const store: Record<string, unknown> = {};
      const mockStorage: StorageLike = {
        get: async (k) => ({ [k]: store[k] }),
        set: async (items) => Object.assign(store, items),
      };

      const saved = await saveExtensionSettings(mockStorage, {
        serverUrl: "https://app.secureflow.cv/extra/path",
        apiToken: "  sft_demo1234567890  ",
        // @ts-expect-error verifying extra code fields are stripped
        codeSnippet: "SHOULD_NEVER_BE_STORED",
      });

      expect(saved).toEqual({
        serverUrl: "https://app.secureflow.cv",
        apiToken: "sft_demo1234567890",
      });
      expect(JSON.stringify(store[SETTINGS_STORAGE_KEY])).not.toContain("SHOULD_NEVER_BE_STORED");

      const loaded = await loadExtensionSettings(mockStorage);
      expect(loaded).toEqual(saved);
    });

    it("returns clear messages for missing or invalid/expired API tokens", async () => {
      const missing = await fetchPrScanSummary({
        serverUrl: "https://app.secureflow.cv",
        apiToken: "",
        repositoryFullName: "acme/app",
        prNumber: 1,
      });
      expect(missing.status).toBe("missing_token");

      const mockFetch = vi.fn(
        async () =>
          new Response(JSON.stringify({ error: "Invalid or expired API token." }), {
            status: 401,
            headers: { "Content-Type": "application/json" },
          }),
      );
      const invalid = await fetchPrScanSummary({
        serverUrl: "https://app.secureflow.cv",
        apiToken: "sft_expired",
        repositoryFullName: "acme/app",
        prNumber: 1,
        fetchImpl: mockFetch as typeof fetch,
      });
      expect(invalid.status).toBe("invalid_token");
      if (invalid.status === "invalid_token") {
        expect(invalid.message).toContain("Invalid or expired API token");
      }
    });

    it("returns not_connected for repositories not linked to SecureFlow (404)", async () => {
      const mockFetch = vi.fn(
        async () =>
          new Response(JSON.stringify({ connected: false }), {
            status: 404,
            headers: { "Content-Type": "application/json" },
          }),
      );
      const res = await fetchPrScanSummary({
        serverUrl: "https://app.secureflow.cv",
        apiToken: "sft_valid",
        repositoryFullName: "other/repo",
        prNumber: 9,
        fetchImpl: mockFetch as typeof fetch,
      });
      expect(res.status).toBe("not_connected");
    });
  });

  describe("Shadow DOM PR panel rendering", () => {
    it("renders verdict, severity counts, top 3 findings, and Mission Control link without touching GitHub nodes", () => {
      document.body.innerHTML = `
        <main>
          <div id="partial-discussion-header">PR Header</div>
          <div id="discussion_bucket">Timeline</div>
        </main>
      `;

      const host = renderPrPanel(
        {
          status: "ok",
          data: {
            connected: true,
            scanned: true,
            repository: "acme/app",
            prNumber: 42,
            verdict: "BLOCK",
            status: "BLOCKED",
            riskScore: 85,
            severityCounts: { CRITICAL: 1, HIGH: 2, MEDIUM: 1, LOW: 0, INFO: 0 },
            totalFindings: 4,
            topFindings: [
              {
                id: "1",
                type: "Hardcoded Secret",
                severity: "CRITICAL",
                fileLocation: "env.ts",
                lineStart: 4,
                lineEnd: 4,
              },
              {
                id: "2",
                type: "SQL Injection",
                severity: "HIGH",
                fileLocation: "db.ts",
                lineStart: 19,
                lineEnd: 19,
              },
              {
                id: "3",
                type: "SSRF",
                severity: "HIGH",
                fileLocation: "fetch.ts",
                lineStart: 8,
                lineEnd: 8,
              },
            ],
            missionControlUrl: "https://app.secureflow.cv/dashboard?repository=acme%2Fapp&pr=42",
          },
        },
        { doc: document },
      );

      expect(host).not.toBeNull();
      expect(document.getElementById(PANEL_HOST_ID)).toBe(host);
      expect(host!.shadowRoot).not.toBeNull();
      const shadowText = host!.shadowRoot!.textContent || "";
      expect(shadowText).toContain("BLOCK");
      expect(shadowText).toContain("CRITICAL: 1");
      expect(shadowText).toContain("HIGH: 2");
      expect(shadowText).toContain("Hardcoded Secret");
      expect(shadowText).toContain("env.ts:4");
      expect(host!.shadowRoot!.querySelector("a")?.getAttribute("href")).toBe(
        "https://app.secureflow.cv/dashboard?repository=acme%2Fapp&pr=42",
      );
      // GitHub header remains intact
      expect(document.getElementById("partial-discussion-header")?.textContent).toBe("PR Header");
    });

    it("removes panel and renders nothing when repository is not connected", () => {
      document.body.innerHTML = `<main><div id="partial-discussion-header">PR Header</div></main>`;
      const host = renderPrPanel({ status: "not_connected" }, { doc: document });
      expect(host).toBeNull();
      expect(document.getElementById(PANEL_HOST_ID)).toBeNull();
    });
  });
});
