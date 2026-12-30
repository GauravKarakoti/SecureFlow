import { describe, expect, it } from "vitest";
import { buildSafeCorpusFileChanges } from "./safe-corpus";
import {
  SOURCEMAP_RULE_IDS,
  inspectSourceMaps,
  isSourceMapFile,
  runSourceMapSecurityRules,
} from "./sourcemap-rules";

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Source Map (sourcesContent) Inspection Rules (#2996)", () => {
  it("detects *.map paths cleanly", () => {
    expect(isSourceMapFile("dist/bundle.js.map")).toBe(true);
    expect(isSourceMapFile("build/static/main.chunk.js.map")).toBe(true);
    expect(isSourceMapFile("src/index.ts")).toBe(false);
  });

  it("scans sourcesContent in committed build .map files and reports the original file name with masked secrets", () => {
    const syntheticStripe = ["sk", "live", "SourceMapSecretToken987654321"].join("_");
    const syntheticGh = ["ghp", "SourceMapGitHubPat1234567890abcdef"].join("_");

    const sourceMapJson = JSON.stringify({
      version: 3,
      file: "app.js",
      sources: ["webpack:///src/utils/math.ts", "webpack:///src/config/payments.ts"],
      sourcesContent: [
        "export const add = (a: number, b: number) => a + b;",
        `const STRIPE_KEY = "${syntheticStripe}";\nconst GH_TOKEN = "${syntheticGh}";\n`,
      ],
      mappings: "AAAA",
    });

    const result = inspectSourceMaps([
      { filename: "dist/app.js.map", patch: toAddedPatch(sourceMapJson) },
    ]);

    expect(result.skippedMaps).toEqual([]);
    expect(result.findings).toHaveLength(2);

    for (const f of result.findings) {
      expect(f.fileLocation).toBe("dist/app.js.map");
      expect(f.matchedSignatures).toContain(SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET);
      expect(f.description).toContain("src/config/payments.ts");
      expect(f.codeSnippet).toContain("src/config/payments.ts");
      expect(f.remediation).toContain("sourcesContent");
    }

    const serialized = JSON.stringify(result.findings);
    expect(serialized).not.toContain(syntheticStripe);
    expect(serialized).not.toContain(syntheticGh);
  });

  it("supports indexed source maps (sections[].map) and reports the original source file", () => {
    const syntheticJwt = [
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
      "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
      "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ].join(".");

    const indexedMap = JSON.stringify({
      version: 3,
      sections: [
        {
          offset: { line: 0, column: 0 },
          map: {
            version: 3,
            sources: ["src/auth/token.ts"],
            sourcesContent: [`export const FALLBACK_JWT = "${syntheticJwt}";`],
          },
        },
      ],
    });

    const result = inspectSourceMaps([
      { filename: "build/vendor.js.map", patch: "", content: indexedMap },
    ]);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.description).toContain("src/auth/token.ts");
    expect(JSON.stringify(result.findings)).not.toContain(syntheticJwt);
  });

  it("produces zero secret findings for clean sourcesContent and at most a LOW notice when sourcesContent is omitted", () => {
    const cleanWithContent = JSON.stringify({
      version: 3,
      file: "main.js",
      sources: ["src/index.ts"],
      sourcesContent: ["export function hello() { return 'world'; }"],
      mappings: "AAAA",
    });

    const withoutContent = JSON.stringify({
      version: 3,
      file: "main.js",
      sources: ["src/index.ts"],
      mappings: "AAAA",
    });

    const withNullContent = JSON.stringify({
      version: 3,
      file: "main.js",
      sources: ["src/index.ts"],
      sourcesContent: [null],
      mappings: "AAAA",
    });

    const cleanRes = inspectSourceMaps([
      { filename: "dist/clean.js.map", patch: "", content: cleanWithContent },
    ]);
    expect(
      cleanRes.findings.filter((f) =>
        f.matchedSignatures?.includes(SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET),
      ),
    ).toEqual([]);
    expect(cleanRes.findings.every((f) => f.severity === "LOW")).toBe(true);

    for (const raw of [withoutContent, withNullContent]) {
      const noContentRes = inspectSourceMaps([
        { filename: "dist/no-src.js.map", patch: "", content: raw },
      ]);
      expect(noContentRes.findings.length).toBeLessThanOrEqual(1);
      expect(noContentRes.findings.every((f) => f.severity === "LOW")).toBe(true);
      expect(noContentRes.findings[0]?.matchedSignatures).toContain(
        SOURCEMAP_RULE_IDS.NO_SOURCES_CONTENT,
      );
    }
  });

  it("caps oversized map files and emits a clear skipped message", () => {
    const oversizedMap = JSON.stringify({
      version: 3,
      sources: ["src/big.ts"],
      sourcesContent: [`export const data = "${"a".repeat(4000)}";`],
      mappings: "AAAA",
    });

    const result = inspectSourceMaps(
      [{ filename: "dist/huge.js.map", patch: "", content: oversizedMap }],
      {
        maxMapBytes: 1024,
      },
    );

    expect(result.findings).toEqual([]);
    expect(result.skippedMaps).toHaveLength(1);
    expect(result.skippedMaps[0]!.reason).toBe("oversized-sourcemap");
    expect(result.skippedMaps[0]!.notice).toContain("dist/huge.js.map");
    expect(result.skippedMaps[0]!.notice).toContain("exceeds 1024 byte cap");
  });

  it("skips malformed map files safely without crashing", () => {
    const result = inspectSourceMaps([
      { filename: "dist/broken.js.map", patch: "", content: "{ invalid json" },
      { filename: "dist/array.js.map", patch: "", content: "[]" },
      {
        filename: "dist/not-a-map.js.map",
        patch: "",
        content: JSON.stringify({ foo: "bar" }),
      },
    ]);

    expect(result.findings).toEqual([]);
    expect(result.skippedMaps).toHaveLength(3);
    expect(result.skippedMaps.every((s) => s.reason === "malformed-sourcemap")).toBe(true);
  });

  it("supports disable rules and produces zero false positives on safe corpus", () => {
    const token = ["ghp", "DisableTestToken1234567890abcdef"].join("_");
    const mapJson = JSON.stringify({
      version: 3,
      sources: ["src/app.ts"],
      sourcesContent: [`const T = "${token}";`],
    });

    expect(
      runSourceMapSecurityRules([{ filename: "dist/app.js.map", patch: "", content: mapJson }], {
        enabled: false,
      }),
    ).toEqual([]);
    const withoutSecretRule = runSourceMapSecurityRules(
      [{ filename: "dist/app.js.map", patch: "", content: mapJson }],
      {
        disabledRules: [SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET],
      },
    );
    expect(
      withoutSecretRule.filter((f) =>
        f.matchedSignatures?.includes(SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET),
      ),
    ).toEqual([]);
    expect(
      runSourceMapSecurityRules([{ filename: "dist/app.js.map", patch: "", content: mapJson }], {
        disabledRules: [
          SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET,
          SOURCEMAP_RULE_IDS.SOURCES_CONTENT_DISCLOSURE,
        ],
      }),
    ).toEqual([]);
    expect(runSourceMapSecurityRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
