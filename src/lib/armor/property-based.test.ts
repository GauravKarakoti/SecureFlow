import { describe, expect, it } from "vitest";
import * as fc from "fast-check";
import { addedLines, commentableLineNumbers, parseUnifiedPatch, renderNumberedLines } from "./diff";
import {
  basenameOf,
  compileIgnorePatterns,
  ignoreReasonFor,
  isDefaultIgnored,
  isUnderIgnoredDirectory,
  normalizeScanPath,
  parseSecureFlowIgnore,
  pathSegments,
  shouldIgnorePath,
} from "./ignore-rules";
import {
  computeDynamicFingerprint,
  computeFingerprint,
  normalizeSnippetForFingerprint,
} from "./fingerprint";

const RUNS = 100;

/** Generate safe single-line source text without CR/LF characters. */
const arbitrarySingleLine = fc
  .string({ maxLength: 160 })
  .map((s) => s.replace(/[\r\n\u0000]/g, " "));

/** Generate non-empty safe identifier/path segments without slashes or wildcards. */
const arbitraryPathSegment = fc
  .stringMatching(/^[a-zA-Z0-9._-]{1,20}$/)
  .filter((s) => s !== "." && s !== "..");

describe("Property-based tests with fast-check (#2139)", () => {
  describe("Unified diff parser (diff.ts)", () => {
    it("property: never throws on arbitrary text, odd Unicode, huge lines, or malformed headers", () => {
      fc.assert(
        fc.property(
          fc.oneof(
            fc.string({ maxLength: 600 }),
            fc.string({ unit: "binary-ascii", maxLength: 600 }),
            fc
              .array(
                fc.oneof(
                  arbitrarySingleLine.map((l) => `@@ -1,2 +3,4 @@ ${l}`),
                  arbitrarySingleLine.map((l) => `+${l}`),
                  arbitrarySingleLine.map((l) => `-${l}`),
                  arbitrarySingleLine.map((l) => ` ${l}`),
                  arbitrarySingleLine.map((l) => `+++ ${l}`),
                  arbitrarySingleLine.map((l) => `--- ${l}`),
                  fc.constant("\\ No newline at end of file"),
                  arbitrarySingleLine,
                ),
                { maxLength: 40 },
              )
              .map((lines) => lines.join("\n")),
          ),
          (rawPatch) => {
            const parsed = parseUnifiedPatch(rawPatch);
            const added = addedLines(parsed);
            const numbered = renderNumberedLines(parsed);
            const commentable = commentableLineNumbers(parsed);

            expect(Array.isArray(parsed.lines)).toBe(true);
            expect(parsed.hunkCount).toBeGreaterThanOrEqual(0);
            expect(added.length).toBeLessThanOrEqual(parsed.lines.length);
            expect(typeof numbered).toBe("string");
            expect(commentable.size).toBeLessThanOrEqual(parsed.lines.length);
          },
        ),
        { numRuns: RUNS },
      );
    });

    it("property: round-trips added, context, and deleted lines with exact new-side line numbers", () => {
      const opArb = fc.record({
        kind: fc.constantFrom("added" as const, "context" as const, "deleted" as const),
        // Avoid leading backspace marker note on context lines
        content: arbitrarySingleLine.map((s) => (s.startsWith("\\") ? `x${s}` : s)),
      });

      fc.assert(
        fc.property(
          fc.integer({ min: 1, max: 5000 }),
          fc.array(opArb, { minLength: 1, maxLength: 40 }),
          (startLine, ops) => {
            let newCount = 0;
            let oldCount = 0;
            const expectedNewLines: Array<{
              number: number;
              content: string;
              kind: "added" | "context";
            }> = [];
            const bodyLines: string[] = [];

            for (const op of ops) {
              if (op.kind === "added") {
                bodyLines.push(`+${op.content}`);
                expectedNewLines.push({
                  number: startLine + newCount,
                  content: op.content,
                  kind: "added",
                });
                newCount += 1;
              } else if (op.kind === "context") {
                bodyLines.push(` ${op.content}`);
                expectedNewLines.push({
                  number: startLine + newCount,
                  content: op.content,
                  kind: "context",
                });
                newCount += 1;
                oldCount += 1;
              } else {
                bodyLines.push(`-${op.content}`);
                oldCount += 1;
              }
            }

            const patch = `@@ -1,${oldCount} +${startLine},${newCount} @@\n${bodyLines.join("\n")}`;
            const parsed = parseUnifiedPatch(patch);

            expect(parsed.hunkCount).toBe(1);
            expect(parsed.lines).toEqual(expectedNewLines);
            expect(addedLines(parsed)).toEqual(
              expectedNewLines.filter((line) => line.kind === "added"),
            );
            expect(commentableLineNumbers(parsed)).toEqual(
              new Set(expectedNewLines.map((line) => line.number)),
            );
          },
        ),
        { numRuns: RUNS },
      );
    });

    it("property: CRLF and LF diffs produce identical parsed lines and numbers", () => {
      const lineArb = fc.record({
        kind: fc.constantFrom("added" as const, "context" as const, "deleted" as const),
        content: arbitrarySingleLine,
      });

      fc.assert(
        fc.property(
          fc.integer({ min: 1, max: 200 }),
          fc.array(lineArb, { minLength: 1, maxLength: 20 }),
          (startLine, ops) => {
            const newCount = ops.filter((o) => o.kind !== "deleted").length;
            const oldCount = ops.filter((o) => o.kind !== "added").length;
            const diffBody = ops
              .map((o) =>
                o.kind === "added"
                  ? `+${o.content}`
                  : o.kind === "deleted"
                    ? `-${o.content}`
                    : ` ${o.content}`,
              )
              .join("\n");
            const lfPatch = `@@ -1,${oldCount} +${startLine},${newCount} @@\n${diffBody}\n`;
            const crlfPatch = lfPatch.replace(/\n/g, "\r\n");

            expect(parseUnifiedPatch(crlfPatch)).toEqual(parseUnifiedPatch(lfPatch));
          },
        ),
        { numRuns: RUNS },
      );
    });
  });

  describe("Ignore pattern matcher (ignore-rules.ts)", () => {
    it("property: ignore evaluation never throws and is deterministic across repeated calls", () => {
      fc.assert(
        fc.property(
          fc.string({ maxLength: 150 }),
          fc.array(fc.string({ maxLength: 60 }), { maxLength: 8 }),
          fc.boolean(),
          (rawPath, rawPatterns, includeDefaults) => {
            const compiled1 = compileIgnorePatterns(rawPatterns);
            const compiled2 = compileIgnorePatterns(rawPatterns);

            const r1 = ignoreReasonFor(rawPath, compiled1, { includeDefaults });
            const r2 = ignoreReasonFor(rawPath, compiled2, { includeDefaults });
            const s1 = shouldIgnorePath(rawPath, compiled1, { includeDefaults });
            const s2 = shouldIgnorePath(rawPath, compiled2, { includeDefaults });

            expect(r1).toBe(r2);
            expect(s1).toBe(s2);
            expect(s1).toBe(r1 !== null);
            expect(isDefaultIgnored(rawPath)).toBe(isDefaultIgnored(rawPath));
          },
        ),
        { numRuns: RUNS },
      );
    });

    it("property: directory ignore rules only match contiguous directory segments, never substrings or files", () => {
      fc.assert(
        fc.property(
          fc.array(arbitraryPathSegment, { minLength: 1, maxLength: 5 }),
          fc.array(arbitraryPathSegment, { minLength: 1, maxLength: 2 }),
          (fileParts, dirRuleParts) => {
            const filePath = fileParts.join("/");
            const dirRule = `${dirRuleParts.join("/")}/`;
            const normFile = normalizeScanPath(filePath);
            const segments = pathSegments(normFile);
            const dirSegments = segments.slice(0, -1); // exclude file basename
            const ruleSegs = pathSegments(normalizeScanPath(dirRule));

            let expected = false;
            for (let i = 0; i + ruleSegs.length <= dirSegments.length; i++) {
              if (ruleSegs.every((seg, offset) => dirSegments[i + offset] === seg)) {
                expected = true;
                break;
              }
            }

            expect(isUnderIgnoredDirectory(normFile, dirRule)).toBe(expected);
          },
        ),
        { numRuns: RUNS },
      );
    });

    it("property: glob compilation is stateless and never matches unrelated paths outside patterns", () => {
      fc.assert(
        fc.property(
          arbitraryPathSegment,
          arbitraryPathSegment,
          arbitraryPathSegment,
          (dirA, dirB, fileName) => {
            fc.pre(dirA.toLowerCase() !== dirB.toLowerCase());
            const compiled = compileIgnorePatterns([`${dirA}/**`]);

            const insidePath = `${dirA}/${dirB}/${fileName}.ts`;
            const outsideLookalike = `prefix-${dirA}/${fileName}.ts`;
            const siblingPath = `${dirB}/${fileName}.ts`;

            // Stateless across repeated evaluations (no RegExp lastIndex drift)
            expect(ignoreReasonFor(insidePath, compiled, { includeDefaults: false })).toBe(
              "custom",
            );
            expect(ignoreReasonFor(insidePath, compiled, { includeDefaults: false })).toBe(
              "custom",
            );

            // Never matches outside the configured glob
            expect(
              ignoreReasonFor(outsideLookalike, compiled, { includeDefaults: false }),
            ).toBeNull();
            expect(ignoreReasonFor(siblingPath, compiled, { includeDefaults: false })).toBeNull();
            expect(basenameOf(normalizeScanPath(siblingPath))).toBe(fileName.toLowerCase() + ".ts");
          },
        ),
        { numRuns: RUNS },
      );
    });

    it("property: .secureflowignore parser handles arbitrary text without crashing", () => {
      const origWarn = console.warn;
      console.warn = () => {};
      try {
        fc.assert(
          fc.property(fc.string({ maxLength: 500 }), (rawIgnoreContent) => {
            const parsed = parseSecureFlowIgnore(rawIgnoreContent);
            expect(Array.isArray(parsed.ignoredPaths)).toBe(true);
            expect(Array.isArray(parsed.placeholders)).toBe(true);
          }),
          { numRuns: RUNS },
        );
      } finally {
        console.warn = origWarn;
      }
    });
  });

  describe("Regression tests for discovered counterexamples & boundary cases", () => {
    it("regression: CRLF added blank line and blank context lines match LF output", () => {
      // Shrunk fast-check counterexample: [1, [{ kind: "added", content: "" }]]
      const lf = "@@ -1,0 +1,1 @@\n+\n";
      const crlf = "@@ -1,0 +1,1 @@\r\n+\r\n";
      expect(parseUnifiedPatch(crlf)).toEqual(parseUnifiedPatch(lf));
      expect(parseUnifiedPatch(crlf).lines).toEqual([{ number: 1, content: "", kind: "added" }]);

      // Mixed blank context + added lines under CRLF
      const crlfContext = "@@ -1,3 +1,3 @@\r\n const a = 1;\r\n\r\n+const b = 2;\r\n";
      const lfContext = "@@ -1,3 +1,3 @@\n const a = 1;\n\n+const b = 2;\n";
      expect(parseUnifiedPatch(crlfContext)).toEqual(parseUnifiedPatch(lfContext));
      expect(parseUnifiedPatch(crlfContext).lines.map((l) => l.number)).toEqual([1, 2, 3]);
    });

    it("regression: huge single-line patches and odd Unicode filenames/snippets stay fast and stable", () => {
      const hugeLine = "x".repeat(50_000);
      const hugePatch = `@@ -1,1 +1,1 @@\n+${hugeLine}\n`;
      const parsed = parseUnifiedPatch(hugePatch);
      expect(parsed.lines[0]?.content.length).toBe(50_000);
      expect(addedLines(parsed)).toEqual([{ number: 1, content: hugeLine, kind: "added" }]);

      const unicodePath = "src/日本語/café-e\u0301/🔐auth.ts";
      const unicodeSnippet = "const token = 'café_🔐_𝌆';";
      const fp1 = computeFingerprint("repo-1", unicodePath, "Secret", unicodeSnippet);
      const fp2 = computeFingerprint("repo-1", unicodePath, "Secret", `  ${unicodeSnippet}  \r\n`);
      expect(fp1).toBe(fp2);
      expect(shouldIgnorePath(unicodePath, compileIgnorePatterns(["dist/**"]))).toBe(false);
    });
  });

  describe("Finding fingerprinting (fingerprint.ts)", () => {
    const cleanField = fc.string({ maxLength: 60 }).map((s) => s.replace(/\u0000/g, ""));

    it("property: fingerprints are stable SHA-256 hashes invariant to whitespace & CRLF drift", () => {
      fc.assert(
        fc.property(
          cleanField,
          cleanField,
          cleanField,
          arbitrarySingleLine,
          (repoId, filePath, findingType, line) => {
            const baseSnippet = `  ${line}   foo  \n\n\n  ${line}\t\tbar  `;
            const reformatted = `${line} foo\r\n\r\n${line} bar\r\n`;

            const fp1 = computeFingerprint(repoId, filePath, findingType, baseSnippet);
            const fp2 = computeFingerprint(repoId, filePath, findingType, reformatted);

            expect(fp1).toMatch(/^[0-9a-f]{64}$/);
            expect(fp1).toBe(fp2);
            expect(normalizeSnippetForFingerprint(baseSnippet)).toBe(
              normalizeSnippetForFingerprint(reformatted),
            );
          },
        ),
        { numRuns: RUNS },
      );
    });

    it("property: fingerprint changes when file path or normalized snippet changes", () => {
      fc.assert(
        fc.property(
          cleanField,
          fc.tuple(cleanField, cleanField).filter(([a, b]) => a !== b),
          cleanField,
          arbitrarySingleLine,
          (repoId, [pathA, pathB], findingType, snippet) => {
            const fpA = computeFingerprint(repoId, pathA, findingType, snippet);
            const fpB = computeFingerprint(repoId, pathB, findingType, snippet);
            expect(fpA).not.toBe(fpB);
          },
        ),
        { numRuns: RUNS },
      );

      fc.assert(
        fc.property(
          cleanField,
          cleanField,
          cleanField,
          fc
            .tuple(arbitrarySingleLine, arbitrarySingleLine)
            .filter(
              ([a, b]) => normalizeSnippetForFingerprint(a) !== normalizeSnippetForFingerprint(b),
            ),
          (repoId, filePath, findingType, [snippetA, snippetB]) => {
            const fpA = computeFingerprint(repoId, filePath, findingType, snippetA);
            const fpB = computeFingerprint(repoId, filePath, findingType, snippetB);
            expect(fpA).not.toBe(fpB);
          },
        ),
        { numRuns: RUNS },
      );
    });

    it("property: dynamic payload fingerprinting is deterministic and bounded across arbitrary Unicode inputs", () => {
      fc.assert(
        fc.property(
          cleanField,
          cleanField,
          cleanField,
          fc.string({ maxLength: 400 }),
          (repoId, filePath, type, payload) => {
            const r1 = computeDynamicFingerprint(repoId, filePath, type, payload);
            const r2 = computeDynamicFingerprint(repoId, filePath, type, payload);

            expect(r1.fingerprint).toMatch(/^[0-9a-f]{64}$/);
            expect(r1.fingerprint).toBe(r2.fingerprint);
            expect(r1.riskScore).toBeGreaterThanOrEqual(0);
            expect(r1.riskScore).toBeLessThanOrEqual(100);
            expect(r1.matchedSignatures.map((s) => s.id)).toEqual(
              r2.matchedSignatures.map((s) => s.id),
            );
          },
        ),
        { numRuns: RUNS },
      );
    });
  });
});
