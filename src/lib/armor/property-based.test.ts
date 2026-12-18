import { describe, expect, it } from "vitest";
import * as fc from "fast-check";
import {
  addedLines,
  buildPatchFromHunks,
  commentableLineNumbers,
  extractDiffFileMetadata,
  parseUnifiedPatch,
  renderNumberedLines,
  splitPatchIntoHunks,
} from "./diff";
import {
  REDACTION_PLACEHOLDER,
  auditSecretMasking,
  isWordBasedIdentifier,
  looksLikeCredential,
  maskFindingText,
  maskHighEntropyTokens,
  maskIngressFileContent,
  maskKnownSecretFormats,
  maskSecrets,
  shannonEntropy,
} from "./secret-masking";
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
const ENV_SEED = process.env.FAST_CHECK_SEED ? Number(process.env.FAST_CHECK_SEED) : undefined;

/**
 * Runs a fast-check property with deterministic CI bounds and explicit seed
 * passthrough (`FAST_CHECK_SEED=<seed>`) so failures remain reproducible.
 */
function assertProperty<Ts extends unknown[]>(property: fc.IProperty<Ts>, numRuns = RUNS): void {
  try {
    fc.assert(property, {
      numRuns,
      ...(ENV_SEED !== undefined && Number.isFinite(ENV_SEED) ? { seed: ENV_SEED } : {}),
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const seedMatch = message.match(/seed:\s*(-?\d+)/);
    if (seedMatch) {
      console.error(
        `[fast-check] Failure seed: ${seedMatch[1]} (reproduce with FAST_CHECK_SEED=${seedMatch[1]})`,
      );
    }
    throw error;
  }
}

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

    it("property: multi-hunk diffs maintain strictly increasing line numbers and survive hunk splitting/rebuilding", () => {
      const opArb = fc.record({
        kind: fc.constantFrom("added" as const, "context" as const, "deleted" as const),
        content: arbitrarySingleLine.map((s) => (s.startsWith("\\") ? `x${s}` : s)),
      });

      assertProperty(
        fc.property(
          arbitraryPathSegment,
          fc.array(
            fc.tuple(
              fc.integer({ min: 1, max: 50 }),
              fc.array(opArb, { minLength: 1, maxLength: 12 }),
            ),
            { minLength: 1, maxLength: 5 },
          ),
          (fileName, hunkSpecs) => {
            let cursor = 1;
            const hunkChunks: string[] = [];
            const expectedAdded: number[] = [];

            for (const [gap, ops] of hunkSpecs) {
              const startLine = cursor + gap;
              const body: string[] = [];
              let newCount = 0;
              let oldCount = 0;

              for (const op of ops) {
                if (op.kind === "added") {
                  body.push(`+${op.content}`);
                  expectedAdded.push(startLine + newCount);
                  newCount += 1;
                } else if (op.kind === "context") {
                  body.push(` ${op.content}`);
                  newCount += 1;
                  oldCount += 1;
                } else {
                  body.push(`-${op.content}`);
                  oldCount += 1;
                }
              }

              // Git omits ",count" when count === 1; mix both forms across hunks
              const newRange =
                newCount === 1 && startLine % 2 === 0 ? `${startLine}` : `${startLine},${newCount}`;
              const oldRange =
                oldCount === 1 && startLine % 2 === 0 ? `${startLine}` : `${startLine},${oldCount}`;
              hunkChunks.push(`@@ -${oldRange} +${newRange} @@\n${body.join("\n")}`);
              cursor = startLine + newCount + 1;
            }

            const fullPatch = [
              `diff --git a/src/${fileName}.ts b/src/${fileName}.ts`,
              `--- a/src/${fileName}.ts`,
              `+++ b/src/${fileName}.ts`,
              ...hunkChunks,
            ].join("\n");

            const parsed = parseUnifiedPatch(fullPatch);
            const split = splitPatchIntoHunks(fullPatch);
            const rebuilt = buildPatchFromHunks(fullPatch, split);

            expect(parsed.hunkCount).toBe(hunkSpecs.length);
            expect(split).toHaveLength(hunkSpecs.length);
            expect(addedLines(parsed).map((l) => l.number)).toEqual(expectedAdded);

            for (let i = 1; i < parsed.lines.length; i++) {
              expect(parsed.lines[i]!.number).toBeGreaterThan(parsed.lines[i - 1]!.number);
            }

            expect(split.flatMap((h) => h.parsed.lines)).toEqual(parsed.lines);
            expect(parseUnifiedPatch(rebuilt)).toEqual(parsed);
          },
        ),
      );
    });

    it("property: splitPatchIntoHunks and extractDiffFileMetadata never throw on arbitrary text", () => {
      assertProperty(
        fc.property(fc.string({ maxLength: 600 }), (rawPatch) => {
          const hunks = splitPatchIntoHunks(rawPatch);
          const rebuilt = buildPatchFromHunks(rawPatch, hunks);
          const meta = extractDiffFileMetadata(rawPatch);

          expect(Array.isArray(hunks)).toBe(true);
          expect(typeof rebuilt).toBe("string");
          expect(Array.isArray(meta.renamedFiles)).toBe(true);
          expect(Array.isArray(meta.deletedFiles)).toBe(true);
        }),
      );
    });

    it("property: lines inside a hunk beginning with ++, --, or diff headers keep exact content and line numbers", () => {
      assertProperty(
        fc.property(
          fc.integer({ min: 1, max: 500 }),
          fc.array(fc.constantFrom("++counter;", "--- note", "+++ literal", "diff --git a/x b/y"), {
            minLength: 1,
            maxLength: 8,
          }),
          (startLine, trickyLines) => {
            const body = trickyLines.map((l) => `+${l}`).join("\n");
            const patch = `@@ -1,0 +${startLine},${trickyLines.length} @@\n${body}\n`;
            const parsed = parseUnifiedPatch(patch);

            expect(parsed.hunkCount).toBe(1);
            expect(parsed.lines).toEqual(
              trickyLines.map((content, idx) => ({
                number: startLine + idx,
                content,
                kind: "added",
              })),
            );
          },
        ),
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

    it("regression: internal-domain-url redaction preserves path instead of capture offset", () => {
      // Discovered via fast-check seed -196647454, shrunk counterexample: ["-", "internal", "0"]
      expect(maskSecrets('endpoint = "https://-.internal/v1/0"')).toBe(
        'endpoint = "https://[REDACTED_BY_THE_PROFESSOR:INTERNAL_URL]/v1/0"',
      );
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

  describe("Secret masking functions (secret-masking.ts)", () => {
    const alnumChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const upperAlnumChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const hexChars = "0123456789abcdef";

    const randomFrom = (alphabet: string, length: number) =>
      fc
        .array(fc.integer({ min: 0, max: alphabet.length - 1 }), {
          minLength: length,
          maxLength: length,
        })
        .map((indices) => indices.map((i) => alphabet[i]!).join(""));

    // Arbitrary synthetic credentials across provider patterns, auth headers, URIs, keys, and high-entropy blobs
    const arbitrarySecretEntry = fc.oneof(
      randomFrom(alnumChars, 24).map((s) => ({
        kind: "anthropic",
        secret: `sk-ant-api03-${s}`,
        embed: (sec: string) => `const k = "${sec}";`,
      })),
      randomFrom(alnumChars, 36).map((s) => ({
        kind: "github-token",
        secret: `ghp_${s}`,
        embed: (sec: string) => `GITHUB_TOKEN="${sec}"`,
      })),
      randomFrom(alnumChars, 28).map((s) => ({
        kind: "github-fine-grained",
        secret: `github_pat_${s}`,
        embed: (sec: string) => `token: '${sec}'`,
      })),
      randomFrom(upperAlnumChars, 16).map((s) => ({
        kind: "aws-access-key",
        secret: `AKIA${s}`,
        embed: (sec: string) => `aws_access_key_id=${sec}`,
      })),
      randomFrom(alnumChars, 26).map((s) => ({
        kind: "stripe-live",
        secret: `sk_live_${s}`,
        embed: (sec: string) => `STRIPE_KEY="${sec}"`,
      })),
      randomFrom(alnumChars, 35).map((s) => ({
        kind: "google-api",
        secret: `AIza${s}`,
        embed: (sec: string) => `apiKey: "${sec}"`,
      })),
      randomFrom(alnumChars, 36).map((s) => ({
        kind: "npm-token",
        secret: `npm_${s}`,
        embed: (sec: string) => `//authToken=${sec}`,
      })),
      fc.tuple(randomFrom(alnumChars, 18), randomFrom(alnumChars, 18)).map(([a, b]) => ({
        kind: "sendgrid",
        secret: `SG.${a}.${b}`,
        embed: (sec: string) => `SENDGRID_KEY="${sec}"`,
      })),
      fc
        .tuple(randomFrom(alnumChars, 12), randomFrom(alnumChars, 12), randomFrom(alnumChars, 14))
        .map(([h, p, sig]) => ({
          kind: "jwt",
          secret: `eyJ${h}.eyJ${p}.${sig}`,
          embed: (sec: string) => `Authorization: Bearer ${sec}`,
        })),
      randomFrom(alnumChars, 24).map((s) => ({
        kind: "auth-bearer",
        secret: `tokBearer_${s}`,
        embed: (sec: string) => `Authorization: Bearer ${sec}`,
      })),
      randomFrom(alnumChars, 20).map((s) => ({
        kind: "auth-basic",
        secret: `${s}==`,
        embed: (sec: string) => `Authorization: Basic ${sec}`,
      })),
      randomFrom(alnumChars, 16).map((s) => ({
        kind: "db-uri-password",
        secret: `p4ss_${s}`,
        embed: (sec: string) =>
          `DATABASE_URL="postgres://svc_user:${sec}@db.example.com:5432/prod"`,
      })),
      randomFrom(alnumChars, 20).map((s) => ({
        kind: "pem-private-key",
        secret: `MIIEowIBAAKCAQEA${s}`,
        embed: (sec: string) =>
          `-----BEGIN RSA PRIVATE KEY-----\n${sec}\n-----END RSA PRIVATE KEY-----`,
      })),
      randomFrom(hexChars, 32).map((s) => ({
        kind: "high-entropy-hex",
        secret: s,
        embed: (sec: string) => `const key = "${sec}";`,
      })),
    );

    it("property: all masking functions never throw on arbitrary strings or unknown inputs", () => {
      assertProperty(
        fc.property(fc.string({ maxLength: 500 }), (input) => {
          const masked = maskSecrets(input);
          const known = maskKnownSecretFormats(input);
          const highEntropy = maskHighEntropyTokens(input);
          const ingress = maskIngressFileContent(input);
          const audit = auditSecretMasking(input);
          const entropy = shannonEntropy(input);
          const isCred = looksLikeCredential(input);
          const isWord = isWordBasedIdentifier(input);

          expect(typeof masked).toBe("string");
          expect(typeof known).toBe("string");
          expect(typeof highEntropy).toBe("string");
          expect(typeof ingress).toBe("string");
          expect(audit.maskedText).toBe(masked);
          expect(Number.isFinite(entropy)).toBe(true);
          expect(entropy).toBeGreaterThanOrEqual(0);
          if (input.length > 0) {
            expect(entropy).toBeLessThanOrEqual(Math.log2(input.length) + 1e-9);
          } else {
            expect(entropy).toBe(0);
          }
          expect(typeof isCred).toBe("boolean");
          expect(typeof isWord).toBe("boolean");
        }),
      );

      assertProperty(
        fc.property(
          fc.oneof(
            fc.string({ maxLength: 200 }),
            fc.constant(null),
            fc.constant(undefined),
            fc.integer(),
            fc.boolean(),
            fc.dictionary(fc.string({ maxLength: 10 }), fc.string({ maxLength: 10 })),
          ),
          (unknownInput) => {
            const out = maskFindingText(unknownInput);
            expect(typeof out).toBe("string");
            if (typeof unknownInput !== "string") {
              expect(out).toBe("");
            }
          },
        ),
      );
    });

    it("property: masked outputs never leak embedded synthetic secrets across all masking entrypoints", () => {
      assertProperty(
        fc.property(
          arbitrarySingleLine,
          arbitrarySingleLine,
          arbitrarySecretEntry,
          (prefix, suffix, { secret, embed }) => {
            const payload = `${prefix}\n+${embed(secret)}\n${suffix}`;

            const masked = maskSecrets(payload);
            const findingMasked = maskFindingText(payload);
            const ingressMasked = maskIngressFileContent(payload);
            const audit = auditSecretMasking(payload);

            expect(masked).not.toContain(secret);
            expect(findingMasked).not.toContain(secret);
            expect(ingressMasked).not.toContain(secret);
            expect(audit.maskedText).not.toContain(secret);
            expect(audit.containsMaskedSecrets).toBe(true);
            expect(masked).toContain(REDACTION_PLACEHOLDER);
          },
        ),
      );
    });

    it("property: internal domain URL redaction removes internal hostnames and preserves path", () => {
      const arbitraryHostLabel = fc.stringMatching(/^[a-zA-Z0-9][a-zA-Z0-9-]{0,14}$/);
      assertProperty(
        fc.property(
          arbitraryHostLabel,
          fc.constantFrom("internal", "local", "corp", "private", "lan", "cluster.local"),
          arbitraryPathSegment,
          (sub, tld, route) => {
            const host = `${sub}.${tld}`;
            const url = `https://${host}/v1/${route}`;
            const masked = maskSecrets(`endpoint = "${url}"`);

            expect(masked).not.toContain(host);
            expect(masked).toBe(
              `endpoint = "https://[REDACTED_BY_THE_PROFESSOR:INTERNAL_URL]/v1/${route}"`,
            );
          },
        ),
      );
    });

    it("property: secret masking is idempotent and leaves safe UUIDs/env lookups untouched", () => {
      assertProperty(
        fc.property(fc.string({ maxLength: 400 }), (text) => {
          const once = maskSecrets(text);
          const twice = maskSecrets(once);
          expect(twice).toBe(once);

          const knownOnce = maskKnownSecretFormats(text);
          expect(maskKnownSecretFormats(knownOnce)).toBe(knownOnce);

          const entropyOnce = maskHighEntropyTokens(text);
          expect(maskHighEntropyTokens(entropyOnce)).toBe(entropyOnce);

          const ingressOnce = maskIngressFileContent(text);
          expect(maskIngressFileContent(ingressOnce)).toBe(ingressOnce);
        }),
      );

      assertProperty(
        fc.property(fc.uuid(), arbitraryPathSegment, (uuid, envName) => {
          const safeText = `const id = "${uuid}"; const v = process.env.${envName};`;
          expect(maskSecrets(safeText)).toBe(safeText);
        }),
      );
    });

    it("property: failure messages always report a reproducible seed", () => {
      const origError = console.error;
      const loggedErrors: string[] = [];
      console.error = (...args: unknown[]) => {
        loggedErrors.push(args.map(String).join(" "));
      };
      let caughtMessage = "";
      try {
        assertProperty(
          fc.property(fc.integer(), () => {
            return false;
          }),
          5,
        );
      } catch (err) {
        caughtMessage = err instanceof Error ? err.message : String(err);
      } finally {
        console.error = origError;
      }
      expect(caughtMessage).toMatch(/seed:\s*-?\d+/);
      expect(loggedErrors.join("\n")).toContain("FAST_CHECK_SEED=");
    });
  });
});
