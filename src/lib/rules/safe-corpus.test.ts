import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { FRAMEWORK_PRESET_IDS } from "@/lib/policies/presets";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import {
  INTENTIONAL_RULE_EXCEPTIONS,
  REGISTERED_RULE_RUNNERS,
  runAllRegisteredRules,
} from "./registry";
import {
  INTENTIONAL_CORPUS_EXCEPTIONS,
  SAFE_CORPUS_SNIPPETS,
  buildSafeCorpusFileChanges,
  toAddedFileChange,
  type SafeCorpusCategory,
} from "./safe-corpus";

describe("Safe code corpus across all registered rules (#2918)", () => {
  it("contains at least 30 unique safe snippets spanning Express, Flask, Django, FastAPI, and TypeScript", () => {
    expect(SAFE_CORPUS_SNIPPETS.length).toBeGreaterThanOrEqual(30);

    const requiredCategories: SafeCorpusCategory[] = [
      "express",
      "flask",
      "django",
      "fastapi",
      "typescript",
    ];
    for (const category of requiredCategories) {
      const count = SAFE_CORPUS_SNIPPETS.filter((s) => s.category === category).length;
      expect(count, `expected at least 5 snippets for category ${category}`).toBeGreaterThanOrEqual(
        5,
      );
    }

    const ids = SAFE_CORPUS_SNIPPETS.map((s) => s.id);
    const filenames = SAFE_CORPUS_SNIPPETS.map((s) => s.filename);
    expect(new Set(ids).size).toBe(ids.length);
    expect(new Set(filenames).size).toBe(filenames.length);
  });

  it("accounts for every *-rules.ts file under src/lib/rules/ and documents any intentional exception", async () => {
    const rulesDir = path.resolve(process.cwd(), "src/lib/rules");
    const ruleModuleFiles = fs
      .readdirSync(rulesDir)
      .filter((name) => name.endsWith("-rules.ts"))
      .sort();

    expect(ruleModuleFiles.length).toBeGreaterThan(0);

    const registeredModules = new Set(REGISTERED_RULE_RUNNERS.map((r) => r.moduleFile));
    const exceptionModules = new Set(INTENTIONAL_RULE_EXCEPTIONS.map((e) => e.moduleFile));

    for (const exc of INTENTIONAL_RULE_EXCEPTIONS) {
      expect(exc.reason.trim().length).toBeGreaterThanOrEqual(10);
      expect(registeredModules.has(exc.moduleFile)).toBe(false);
    }

    for (const file of ruleModuleFiles) {
      const covered = registeredModules.has(file) || exceptionModules.has(file);
      expect(
        covered,
        `Rule module src/lib/rules/${file} must be added to REGISTERED_RULE_RUNNERS or INTENTIONAL_RULE_EXCEPTIONS with a reason.`,
      ).toBe(true);
    }

    // Automatically discover and execute every synchronous `run*` export in src/lib/rules/*-rules.ts
    // so newly added rule runners are checked even before explicit registry wiring.
    const corpusFiles = buildSafeCorpusFileChanges();
    const autoDiscoveredFindings: Array<{
      moduleFile: string;
      exportName: string;
      finding: ScanFinding;
    }> = [];

    for (const file of ruleModuleFiles) {
      if (exceptionModules.has(file)) continue;
      const mod = (await import(pathToFileURL(path.join(rulesDir, file)).href)) as Record<
        string,
        unknown
      >;
      const runnerExports = Object.entries(mod).filter(
        ([name, value]) => name.startsWith("run") && typeof value === "function",
      ) as Array<
        [string, (files: readonly FileChange[], opts?: { repositoryId?: string }) => unknown]
      >;

      for (const [exportName, fn] of runnerExports) {
        const result = fn(corpusFiles, { repositoryId: "safe-corpus" });
        if (Array.isArray(result)) {
          for (const finding of result as ScanFinding[]) {
            autoDiscoveredFindings.push({ moduleFile: file, exportName, finding });
          }
        }
      }
    }

    expect(autoDiscoveredFindings).toEqual([]);
  });

  it("runs all registered rule runners (including all framework presets) over the corpus with zero findings", () => {
    expect(FRAMEWORK_PRESET_IDS.length).toBeGreaterThanOrEqual(4);
    expect(REGISTERED_RULE_RUNNERS.length).toBeGreaterThanOrEqual(20);

    for (const exc of INTENTIONAL_CORPUS_EXCEPTIONS) {
      expect(exc.reason.trim().length).toBeGreaterThanOrEqual(10);
    }

    const corpusFiles = buildSafeCorpusFileChanges();
    const allFindings = runAllRegisteredRules(corpusFiles, {
      repositoryId: "safe-corpus",
      activePresetIds: FRAMEWORK_PRESET_IDS,
    });

    const snippetByFile = new Map(SAFE_CORPUS_SNIPPETS.map((s) => [s.filename, s]));
    const unexpected = allFindings.filter(({ runnerId, finding }) => {
      const snippet = snippetByFile.get(finding.fileLocation);
      return !INTENTIONAL_CORPUS_EXCEPTIONS.some(
        (exc) =>
          exc.snippetId === snippet?.id &&
          (exc.ruleId === runnerId || finding.matchedSignatures?.includes(exc.ruleId)),
      );
    });

    if (unexpected.length > 0) {
      const formatted = unexpected
        .map(
          ({ runnerId, finding }) =>
            `[${runnerId}] ${finding.fileLocation}:${finding.lineStart ?? 0} (${finding.type}): ${finding.description}`,
        )
        .join("\n");
      expect(unexpected, `Expected 0 false positives on safe corpus, got:\n${formatted}`).toEqual(
        [],
      );
    }

    expect(unexpected).toEqual([]);
  });

  it("detects a real unsafe pattern when run through the registry", () => {
    const unsafeProbe = [
      toAddedFileChange(
        "apps/api/src/routes/unsafe.ts",
        `app.use(cors({ origin: "*", credentials: true }));`,
      ),
    ];
    const findings = runAllRegisteredRules(unsafeProbe, {
      repositoryId: "safe-corpus-probe",
      activePresetIds: FRAMEWORK_PRESET_IDS,
    });
    expect(findings.length).toBeGreaterThan(0);
  });
});
