import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_IGNORE_CONFIG_PATH,
  checkDocsLinks,
  checkSingleExternalUrl,
  isIgnoredUrl,
  loadLinkCheckConfig,
} from "./check-docs-links.mjs";

describe("Documentation link checker (#2591)", () => {
  it("loads ignore hosts, ignore patterns, and retry settings from .github/link-check-ignore.json", () => {
    const config = loadLinkCheckConfig(DEFAULT_IGNORE_CONFIG_PATH);
    expect(config.ignoreHosts).toContain("localhost");
    expect(config.ignoreHosts).toContain("example.com");
    expect(config.external.retries).toBeGreaterThanOrEqual(1);
    expect(config.external.failOnExternal).toBe(false);

    expect(isIgnoredUrl("http://localhost:9002/api/health", config)).toBe(true);
    expect(isIgnoredUrl("https://api.example.com/v1", config)).toBe(true);
    expect(isIgnoredUrl("mailto:security@secureflow.dev", config)).toBe(true);
    expect(isIgnoredUrl("https://github.com/GauravKarakoti/SecureFlow", config)).toBe(false);
  });

  it("passes all internal links across the actual README.md and docs/ directory", async () => {
    const result = await checkDocsLinks({ checkExternal: false });
    expect(result.filesChecked).toBeGreaterThan(10);
    expect(result.internalErrors).toEqual([]);
  });

  it("reports broken internal file paths and missing heading anchors as internalErrors", async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-docs-links-"));
    try {
      fs.mkdirSync(path.join(tmpRoot, "docs"), { recursive: true });
      fs.writeFileSync(
        path.join(tmpRoot, "README.md"),
        [
          "# Main Title",
          "",
          "- [Valid doc](./docs/guide.md#getting-started)",
          "- [Missing file](./docs/missing-page.md)",
          "- [Missing anchor](./docs/guide.md#does-not-exist)",
        ].join("\n"),
        "utf8",
      );
      fs.writeFileSync(
        path.join(tmpRoot, "docs", "guide.md"),
        "# Guide\n\n## Getting Started\n\nHello.\n",
        "utf8",
      );

      const config = loadLinkCheckConfig(DEFAULT_IGNORE_CONFIG_PATH);
      const result = await checkDocsLinks({
        repoRoot: tmpRoot,
        config,
        checkExternal: false,
      });

      expect(result.internalErrors).toHaveLength(2);
      expect(result.internalErrors[0].target).toBe("./docs/missing-page.md");
      expect(result.internalErrors[1].target).toBe("./docs/guide.md#does-not-exist");
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("retries transient external failures and timeouts, succeeding when a retry passes", async () => {
    let calls = 0;
    const mockFetch = vi.fn(async () => {
      calls += 1;
      if (calls <= 2) {
        throw new Error("The operation timed out");
      }
      return { ok: true, status: 200 };
    });

    const res = await checkSingleExternalUrl("https://docs.github.com/en", {
      fetchImpl: mockFetch,
      retries: 2,
      retryDelayMs: 0,
      timeoutMs: 100,
    });

    expect(res.ok).toBe(true);
    expect(mockFetch).toHaveBeenCalledTimes(3);
  });

  it("reports exhausted external failures as non-blocking warnings in default mode", async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-ext-links-"));
    try {
      fs.mkdirSync(path.join(tmpRoot, "docs"), { recursive: true });
      fs.writeFileSync(
        path.join(tmpRoot, "README.md"),
        [
          "# Docs",
          "",
          "- [Ignored localhost](http://localhost:9002/dashboard)",
          "- [Flaky external](https://flaky-docs.invalid/guide)",
        ].join("\n"),
        "utf8",
      );

      const failingFetch = vi.fn(async () => ({ ok: false, status: 503 }));
      const baseConfig = loadLinkCheckConfig(DEFAULT_IGNORE_CONFIG_PATH);
      const result = await checkDocsLinks({
        repoRoot: tmpRoot,
        config: {
          ...baseConfig,
          external: { ...baseConfig.external, retries: 1, retryDelayMs: 0 },
        },
        checkExternal: true,
        fetchImpl: failingFetch,
      });

      expect(result.internalErrors).toEqual([]);
      expect(result.externalUrlsChecked).toBe(1);
      expect(result.externalWarnings).toHaveLength(1);
      expect(result.externalWarnings[0].url).toBe("https://flaky-docs.invalid/guide");
      expect(result.failOnExternal).toBe(false);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("runs CI workflow only on markdown file changes", () => {
    const repoRoot = path.resolve(__dirname, "..");
    const workflow = fs.readFileSync(
      path.join(repoRoot, ".github", "workflows", "docs-links.yml"),
      "utf8",
    );
    expect(workflow).toContain('"**/*.md"');
    expect(workflow).toContain("node scripts/check-docs-links.mjs");
  });
});
