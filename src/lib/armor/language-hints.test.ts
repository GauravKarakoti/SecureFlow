import { describe, it, expect, vi, beforeEach } from "vitest";
import { mockCreate } from "../../../__mocks__/groq-sdk";
import { estimateTextTokens } from "./diff-chunker";
import hintCatalog from "./language-security-hints.json";
import {
  DEFAULT_LANGUAGE_HINTS_MAX_TOKENS,
  LANGUAGE_HINTS_HEADER,
  buildLanguageSecurityHintsSection,
  extractNormalizedExtension,
  getLanguageSecurityHintCatalog,
  resolveLanguageHintsMaxTokens,
  selectLanguageSecurityHints,
} from "./language-hints";
import { scanner, type FileChange } from "./scanner";

describe("Extension-scoped language security hints (#2725)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.unstubAllEnvs();
    mockCreate.mockResolvedValue({
      choices: [{ message: { content: JSON.stringify({ findings: [] }) } }],
    });
  });

  it("loads all hint content from the single reviewed JSON catalog file", () => {
    const catalog = getLanguageSecurityHintCatalog();
    expect(Object.keys(catalog).length).toBeGreaterThanOrEqual(10);
    expect(catalog).toEqual(hintCatalog.groups);

    for (const [id, group] of Object.entries(catalog)) {
      expect(group.label.trim().length, `group ${id} missing label`).toBeGreaterThan(0);
      expect(group.extensions.length, `group ${id} missing extensions`).toBeGreaterThan(0);
      expect(group.hints.length, `group ${id} missing hints`).toBeGreaterThan(0);
      for (const ext of group.extensions) {
        expect(ext).toMatch(/^\.[a-z0-9_+]+$/);
      }
    }
  });

  it("normalizes file extensions cleanly across paths and rejects extensionless/dotfiles", () => {
    expect(extractNormalizedExtension("src/app.PY")).toBe(".py");
    expect(extractNormalizedExtension("win\\path\\handler.spec.ts")).toBe(".ts");
    expect(extractNormalizedExtension("Makefile")).toBeNull();
    expect(extractNormalizedExtension(".gitignore")).toBeNull();
    expect(extractNormalizedExtension("file.")).toBeNull();
    expect(extractNormalizedExtension("")).toBeNull();
  });

  it("produces no extra hints for unknown or extensionless files", () => {
    const result = selectLanguageSecurityHints([
      "README",
      "assets/logo.png",
      "data/archive.customext",
      "LICENSE",
    ]);

    expect(result).toEqual({
      section: "",
      matchedExtensions: [],
      matchedGroupIds: [],
      truncatedByBudget: false,
      estimatedTokens: 0,
    });
    expect(buildLanguageSecurityHintsSection(["unknown.zzz", "binary.bin"])).toBe("");
  });

  it("selects targeted hints per extension and deduplicates shared-language files in mixed diffs", () => {
    const result = selectLanguageSecurityHints([
      "backend/serializer.py",
      "notes/changelog.unknown",
      "frontend/merge.js",
      "frontend/Component.tsx",
      "infra/network.tf",
    ]);

    expect(result.matchedExtensions).toEqual([".py", ".js", ".tsx", ".tf"]);
    // .js and .tsx both map to the single "javascript" group (no duplicate hint blocks)
    expect(result.matchedGroupIds).toEqual(["python", "javascript", "terraform"]);
    expect(result.section).toContain(LANGUAGE_HINTS_HEADER);
    expect(result.section).toContain("Unsafe deserialization (pickle.loads");
    expect(result.section).toContain("Prototype pollution (__proto__");
    expect(result.section).toContain("Terraform/HCL");
    // Unrelated languages must not be injected
    expect(result.section).not.toContain("Go (.go)");
    expect(result.section).not.toContain("Solidity (.sol)");
    expect(result.estimatedTokens).toBeLessThanOrEqual(DEFAULT_LANGUAGE_HINTS_MAX_TOKENS);
  });

  it("enforces strict token budgets across many languages and tight custom limits", () => {
    const allLanguageFiles = [
      "a.py",
      "b.js",
      "c.go",
      "d.java",
      "e.rb",
      "f.php",
      "g.rs",
      "h.cs",
      "i.cpp",
      "j.sh",
      "k.tf",
      "l.sol",
      "m.sql",
      "n.yml",
    ];

    const defaultBudgeted = selectLanguageSecurityHints(allLanguageFiles);
    expect(defaultBudgeted.truncatedByBudget).toBe(true);
    expect(estimateTextTokens(defaultBudgeted.section)).toBeLessThanOrEqual(
      DEFAULT_LANGUAGE_HINTS_MAX_TOKENS,
    );
    expect(defaultBudgeted.matchedGroupIds.length).toBeGreaterThanOrEqual(2);
    expect(defaultBudgeted.matchedGroupIds.length).toBeLessThan(allLanguageFiles.length);

    const tightBudget = selectLanguageSecurityHints(["a.py", "b.js", "c.go"], { maxTokens: 55 });
    expect(tightBudget.truncatedByBudget).toBe(true);
    expect(estimateTextTokens(tightBudget.section)).toBeLessThanOrEqual(55);
    expect(tightBudget.matchedGroupIds).toEqual(["python"]);

    const impossibleBudget = selectLanguageSecurityHints(["a.py"], { maxTokens: 5 });
    expect(impossibleBudget.section).toBe("");
    expect(impossibleBudget.truncatedByBudget).toBe(true);
  });

  it("resolves token budget overrides from parameter or SCANNER_HINTS_MAX_TOKENS", () => {
    expect(resolveLanguageHintsMaxTokens(undefined)).toBe(DEFAULT_LANGUAGE_HINTS_MAX_TOKENS);
    expect(resolveLanguageHintsMaxTokens(150)).toBe(150);
    vi.stubEnv("SCANNER_HINTS_MAX_TOKENS", "180");
    expect(resolveLanguageHintsMaxTokens(undefined)).toBe(180);
    vi.stubEnv("SCANNER_HINTS_MAX_TOKENS", "invalid");
    expect(resolveLanguageHintsMaxTokens(undefined)).toBe(DEFAULT_LANGUAGE_HINTS_MAX_TOKENS);
  });

  it("injects only relevant extension hints into scanner.scanPullRequest LLM prompts", async () => {
    const mixedFiles: FileChange[] = [
      {
        filename: "app/load.py",
        patch: "@@ -0,0 +1,2 @@\n+import pickle\n+data = pickle.loads(raw_bytes)",
      },
      {
        filename: "src/merge.js",
        patch: "@@ -0,0 +1,2 @@\n+export function merge(a, b) { return Object.assign(a, b); }",
      },
    ];

    await scanner.scanPullRequest(mixedFiles);
    expect(mockCreate).toHaveBeenCalledTimes(1);
    const mixedPrompt = mockCreate.mock.calls[0][0].messages[1].content as string;
    expect(mixedPrompt).toContain(LANGUAGE_HINTS_HEADER);
    expect(mixedPrompt).toContain("Unsafe deserialization");
    expect(mixedPrompt).toContain("Prototype pollution");
    expect(mixedPrompt).not.toContain("Go (.go)");

    mockCreate.mockClear();
    const unknownOnlyFiles: FileChange[] = [
      {
        filename: "assets/schema.customext",
        patch: "@@ -0,0 +1,1 @@\n+field value_a",
      },
    ];

    await scanner.scanPullRequest(unknownOnlyFiles);
    expect(mockCreate).toHaveBeenCalledTimes(1);
    const unknownPrompt = mockCreate.mock.calls[0][0].messages[1].content as string;
    expect(unknownPrompt).not.toContain(LANGUAGE_HINTS_HEADER);
  });
});
