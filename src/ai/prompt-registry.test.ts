import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { EXPLANATION_PROMPT_VERSION as CACHE_EXPLANATION_VERSION } from "@/lib/explanation-cache";
import {
  EXPLANATION_PROMPT_VERSION,
  PROMPT_REGISTRY,
  UNKNOWN_PROMPT_VERSION,
  getActivePromptVersion,
  normalizePromptVersion,
} from "./prompt-registry";
import { computePromptDigests, findPromptLockViolations } from "./prompt-integrity";

describe("Prompt version registry & template integrity (#3202)", () => {
  it("registers every prompt template with unique IDs and complete metadata", () => {
    const ids = PROMPT_REGISTRY.map((entry) => entry.id);
    expect(new Set(ids).size).toBe(ids.length);

    for (const entry of PROMPT_REGISTRY) {
      expect(entry.name.trim().length).toBeGreaterThan(0);
      expect(entry.version.trim().length).toBeGreaterThan(0);
      expect(entry.versionConstant.trim().length).toBeGreaterThan(0);
      expect(entry.sourceFile.trim().length).toBeGreaterThan(0);
      expect(entry.description.trim().length).toBeGreaterThan(0);
    }

    expect(EXPLANATION_PROMPT_VERSION).toBe(CACHE_EXPLANATION_VERSION);
  });

  it("matches every live prompt template hash and version in prompt-versions.lock.json", () => {
    const lockPath = path.join(process.cwd(), "src/ai/prompt-versions.lock.json");
    const lockData = JSON.parse(fs.readFileSync(lockPath, "utf8")) as Record<
      string,
      { version: string; sha256: string }
    >;

    const digests = computePromptDigests();
    const violations = findPromptLockViolations(digests, lockData);
    expect(violations).toEqual([]);
  });

  it("fails validation when a prompt changes without bumping its version", () => {
    const digests = computePromptDigests();
    const mutatedDigests = digests.map((d) =>
      d.id === "scanner.pr" ? { ...d, sha256: "0".repeat(64) } : d,
    );

    const lockPath = path.join(process.cwd(), "src/ai/prompt-versions.lock.json");
    const lockData = JSON.parse(fs.readFileSync(lockPath, "utf8")) as Record<
      string,
      { version: string; sha256: string }
    >;

    const violations = findPromptLockViolations(mutatedDigests, lockData);
    expect(violations).toHaveLength(1);
    expect(violations[0]).toContain('Prompt "scanner.pr" changed without bumping');
  });

  it("normalizes missing or empty prompt versions to unknown", () => {
    expect(normalizePromptVersion(null)).toBe(UNKNOWN_PROMPT_VERSION);
    expect(normalizePromptVersion(undefined)).toBe("unknown");
    expect(normalizePromptVersion("")).toBe("unknown");
    expect(normalizePromptVersion("   ")).toBe("unknown");
    expect(normalizePromptVersion(" 2026-12-15.1 ")).toBe("2026-12-15.1");
    expect(getActivePromptVersion("scanner.pr")).toBe("2026-12-15.1");
  });
});
