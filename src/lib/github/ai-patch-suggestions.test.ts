import { describe, it, expect, vi } from "vitest";
import {
  AI_PATCH_MAX_CHANGED_LINES,
  attachAiPatchSuggestions,
  reviewSingleHunkPatch,
  resolveAiPatchSuggestionsConfig,
  type AiPatchGenerator,
} from "./ai-patch-suggestions";
import { buildInlineReviewComments } from "./suggested-changes";
import { MAX_CHANGED_LINES } from "../../../packages/cli/src/remediate";
import type { ScanFinding } from "@/lib/armor/scanner";

const FILE = "src/db.ts";

const GOOD_PATCH = [
  `--- a/${FILE}`,
  `+++ b/${FILE}`,
  "@@ -10,1 +10,1 @@",
  "-db.query(`SELECT * FROM users WHERE id = ${id}`);",
  "+db.query('SELECT * FROM users WHERE id = $1', [id]);",
].join("\n");

function finding(over: Partial<ScanFinding> = {}): ScanFinding {
  return {
    type: "SQL Injection",
    severity: "HIGH",
    description: "String-built SQL",
    fileLocation: FILE,
    lineStart: 10,
    codeSnippet: "db.query(`SELECT * FROM users WHERE id = ${id}`);",
    // Prose with a list: the formatter finds no replacement in it, so the AI patch is the only source.
    remediation: "### Fix\n\n- Use parameterized queries instead of string concatenation.",
    ...over,
  } as ScanFinding;
}

const lines = new Map([[FILE, new Set([8, 9, 10, 11, 12])]]);
const on = { enabled: true, maxCalls: 3 };

function opts(generate: AiPatchGenerator, extra: object = {}) {
  return {
    config: on,
    maxSuggestions: 5,
    commentableLinesByFile: lines,
    generate,
    ...extra,
  };
}

describe("AI patch suggestions config (#1709)", () => {
  it("is off by default", () => {
    expect(resolveAiPatchSuggestionsConfig({})).toEqual({ enabled: false, maxCalls: 3 });
    expect(resolveAiPatchSuggestionsConfig({ SECUREFLOW_AI_PATCH_SUGGESTIONS: "1" }).enabled).toBe(
      false,
    );
  });

  it("turns on only for the literal value true and clamps the call cap", () => {
    const env = { SECUREFLOW_AI_PATCH_SUGGESTIONS: "true", SECUREFLOW_AI_PATCH_MAX_CALLS: "500" };
    expect(resolveAiPatchSuggestionsConfig(env)).toEqual({ enabled: true, maxCalls: 10 });
    expect(
      resolveAiPatchSuggestionsConfig({ ...env, SECUREFLOW_AI_PATCH_MAX_CALLS: "abc" }).maxCalls,
    ).toBe(3);
    expect(
      resolveAiPatchSuggestionsConfig({ ...env, SECUREFLOW_AI_PATCH_MAX_CALLS: "0" }).maxCalls,
    ).toBe(0);
  });

  it("uses the same changed-line limit as the CLI", () => {
    expect(AI_PATCH_MAX_CHANGED_LINES).toBe(MAX_CHANGED_LINES);
  });
});

describe("reviewSingleHunkPatch", () => {
  it("accepts one file, one hunk, replacing the expected number of lines", () => {
    const r = reviewSingleHunkPatch(GOOD_PATCH, "x", FILE, 1);
    expect(r.ok).toBe(true);
    expect(r.hunk?.startsWith("@@")).toBe(true);
  });

  it("rejects a different line count, two hunks, another file and oversized patches", () => {
    expect(reviewSingleHunkPatch(GOOD_PATCH, "", FILE, 2).ok).toBe(false);
    const two = GOOD_PATCH + "\n@@ -30,1 +30,1 @@\n-a\n+b";
    expect(reviewSingleHunkPatch(two, "", FILE, 1).ok).toBe(false);
    expect(reviewSingleHunkPatch(GOOD_PATCH.replaceAll(FILE, "src/other.ts"), "", FILE, 1).ok).toBe(
      false,
    );
    const big = [
      `--- a/${FILE}`,
      `+++ b/${FILE}`,
      "@@ -1,31 +1,31 @@",
      ...Array.from({ length: 31 }, (_, i) => `-old${i}`),
      ...Array.from({ length: 31 }, (_, i) => `+new${i}`),
    ].join("\n");
    expect(reviewSingleHunkPatch(big, "", FILE, 31).ok).toBe(false);
    expect(reviewSingleHunkPatch("", "", FILE, 1).ok).toBe(false);
  });

  it("rejects patches that create or rename files", () => {
    const created = `new file mode 100644\n${GOOD_PATCH}`;
    expect(reviewSingleHunkPatch(created, "", FILE, 1).ok).toBe(false);
  });
});

describe("attachAiPatchSuggestions", () => {
  it("makes no provider call when the feature is off", async () => {
    const generate = vi.fn();
    const input = [finding()];
    const r = await attachAiPatchSuggestions(input, {
      ...opts(generate),
      config: { enabled: false, maxCalls: 3 },
    });
    expect(generate).not.toHaveBeenCalled();
    expect(r.findings).toBe(input);
  });

  it("attaches a validated patch without mutating the finding and renders a suggestion block", async () => {
    const generate = vi.fn().mockResolvedValue({ patchDiff: GOOD_PATCH, explanation: "ok" });
    const original = finding();
    const r = await attachAiPatchSuggestions([original], opts(generate));
    expect(r.callsMade).toBe(1);
    expect(r.patchesAttached).toBe(1);
    expect((original as any).suggestedFix).toBeUndefined();

    const built = buildInlineReviewComments(r.findings, lines, {
      suggestionsConfig: { enabled: true, maxSuggestions: 5, maxInlineComments: 10 },
    });
    expect(built.inlineComments).toHaveLength(1);
    const body = built.inlineComments[0]!.body;
    expect(body).toContain(
      "```suggestion\ndb.query('SELECT * FROM users WHERE id = $1', [id]);\n```",
    );
    expect(body).toContain("AI-generated suggestion");
    expect(built.inlineComments[0]!.hasSuggestion).toBe(true);
  });

  it("stops at the call cap even when more findings qualify, and counts failures", async () => {
    const generate = vi.fn().mockResolvedValue({ patchDiff: "", failureReason: "unavailable" });
    const many = Array.from({ length: 8 }, () => finding());
    const r = await attachAiPatchSuggestions(many, {
      ...opts(generate),
      config: { enabled: true, maxCalls: 2 },
    });
    expect(generate).toHaveBeenCalledTimes(2);
    expect(r.callsMade).toBe(2);
    expect(r.patchesAttached).toBe(0);
  });

  it("never calls more often than the repository suggestion limit", async () => {
    const generate = vi.fn().mockResolvedValue({ patchDiff: GOOD_PATCH });
    await attachAiPatchSuggestions(
      Array.from({ length: 6 }, () => finding()),
      { ...opts(generate), maxSuggestions: 1 },
    );
    expect(generate).toHaveBeenCalledTimes(1);
  });

  it("skips findings that need no provider call or must not get one", async () => {
    const generate = vi.fn().mockResolvedValue({ patchDiff: GOOD_PATCH });
    const skipped = [
      finding({ severity: "LOW" }),
      finding({ type: "Hardcoded Secret" }),
      finding({ codeSnippet: "" }),
      finding({ lineStart: 99 }),
      finding({ remediation: "```suggestion\ndb.query('x', [id]);\n```" }),
    ];
    const r = await attachAiPatchSuggestions(skipped, opts(generate));
    expect(generate).not.toHaveBeenCalled();
    expect(r.findings).toEqual(skipped);
  });

  it("falls back to the remediation text when the provider throws, times out or returns a bad patch", async () => {
    const bad = [
      vi.fn().mockRejectedValue(new Error("boom")),
      vi.fn().mockImplementation(() => new Promise(() => {})),
      vi
        .fn()
        .mockResolvedValue({ patchDiff: GOOD_PATCH.replace("+db.query", "+db.query(") + "\n+x" }),
      vi
        .fn()
        .mockResolvedValue({ patchDiff: `--- a/.env\n+++ b/.env\n@@ -1,1 +1,1 @@\n-A=1\n+A=2` }),
    ];
    for (const generate of bad) {
      const input = [finding()];
      const r = await attachAiPatchSuggestions(input, { ...opts(generate), timeoutMs: 20 });
      expect(r.patchesAttached).toBe(0);
      expect(r.findings[0]).toBe(input[0]);

      const built = buildInlineReviewComments(r.findings, lines, {
        suggestionsConfig: { enabled: true, maxSuggestions: 5, maxInlineComments: 10 },
      });
      expect(built.inlineComments[0]!.body).toContain("Use parameterized queries");
      expect(built.inlineComments[0]!.body).not.toContain("```suggestion");
    }
  });

  it("rejects a patch that adds secret-looking content", async () => {
    const secret = GOOD_PATCH.replace(
      /\+db\.query.*/,
      "+const k = 'AKIAIOSFODNN7EXAMPLE'; db.query(k);",
    );
    const generate = vi.fn().mockResolvedValue({ patchDiff: secret });
    const r = await attachAiPatchSuggestions([finding()], opts(generate));
    expect(r.patchesAttached).toBe(0);
  });

  it("lets a stale-scan error from beforeCall stop the run", async () => {
    const generate = vi.fn();
    await expect(
      attachAiPatchSuggestions([finding()], {
        ...opts(generate),
        beforeCall: () => {
          throw new Error("superseded");
        },
      }),
    ).rejects.toThrow("superseded");
    expect(generate).not.toHaveBeenCalled();
  });
});
