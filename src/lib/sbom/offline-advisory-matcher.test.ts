import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_LOCKFILE_MATCH_BUDGET_MS,
  loadOfflineAdvisoryMirror,
  matchDependenciesOffline,
  runOfflineDependencyAdvisoryScan,
  verifyOfflineAdvisoryDataset,
} from "./offline-advisory-matcher";
import { DEPENDENCY_RULE_IDS, runDependencySecurityRules } from "@/lib/rules/dependency-rules";
import { runOsvMirrorSync } from "../../../scripts/sync-osv-mirror";

describe("Offline OSV advisory matching & source import detection (#3266)", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((dir) => fs.promises.rm(dir, { recursive: true, force: true })),
    );
  });

  it("loads and verifies checksum integrity of the bundled offline OSV mirror", () => {
    const dataset = loadOfflineAdvisoryMirror();
    expect(dataset.datasetVersion).toBeTruthy();
    expect(dataset.advisories.length).toBeGreaterThanOrEqual(15);
    expect(verifyOfflineAdvisoryDataset(dataset).valid).toBe(true);

    const tampered = {
      ...dataset,
      advisories: dataset.advisories.slice(1),
    };
    expect(verifyOfflineAdvisoryDataset(tampered).valid).toBe(false);
  });

  it("reports advisory ID, affected range, fixed version, and changed/existing/absent import status", () => {
    const files = [
      {
        filename: "package-lock.json",
        patch: "",
        content: JSON.stringify({
          name: "app",
          lockfileVersion: 3,
          packages: {
            "": {
              dependencies: {
                lodash: "4.17.20",
                axios: "1.6.0",
              },
            },
            "node_modules/lodash": { version: "4.17.20" },
            "node_modules/axios": { version: "1.6.0" },
            "node_modules/minimist": { version: "1.2.5" },
          },
        }),
      },
      {
        filename: "requirements.txt",
        patch: "+PyYAML==5.3.1\n",
      },
      {
        filename: "src/utils/deep-merge.ts",
        patch: '@@ -0,0 +1,2 @@\n+import merge from "lodash/merge";\n+export const fn = merge;',
      },
      {
        filename: "scripts/parse_yaml.py",
        patch: "@@ -0,0 +1,2 @@\n+import yaml\n+data = yaml.safe_load('{}')",
      },
    ];

    const existingSourceFiles = [
      {
        filename: "src/services/http.ts",
        patch: "",
        content: 'import axios from "axios";\nexport const client = axios.create();',
      },
    ];

    const scan = runOfflineDependencyAdvisoryScan(files, {
      repositoryId: "repo-1",
      existingSourceFiles,
    });

    const lodashHit = scan.findings.find(
      (f) => f.packageName === "lodash" && f.advisoryId === "CVE-2021-23337",
    );
    expect(lodashHit).toMatchObject({
      advisoryId: "CVE-2021-23337",
      affectedRange: ">=0 <4.17.21",
      fixedVersion: "4.17.21",
      isImported: true,
      importLocationKind: "changed",
      importedInFiles: ["src/utils/deep-merge.ts"],
    });

    const axiosHit = scan.findings.find((f) => f.packageName === "axios");
    expect(axiosHit).toMatchObject({
      advisoryId: "CVE-2024-39338",
      affectedRange: ">=1.3.2 <1.7.4",
      fixedVersion: "1.7.4",
      isImported: true,
      importLocationKind: "existing",
      importedInFiles: ["src/services/http.ts"],
    });

    const minimistHit = scan.findings.find((f) => f.packageName === "minimist");
    expect(minimistHit).toMatchObject({
      advisoryId: "CVE-2021-44906",
      affectedRange: ">=1.0.0 <1.2.6",
      fixedVersion: "1.2.6",
      isImported: false,
      importLocationKind: "none",
      importedInFiles: [],
    });

    const pyYamlHit = scan.findings.find((f) => f.packageName === "pyyaml");
    expect(pyYamlHit).toMatchObject({
      advisoryId: "CVE-2020-14343",
      affectedRange: ">=0 <5.4",
      fixedVersion: "5.4",
      isImported: true,
      importLocationKind: "changed",
      importedInFiles: ["scripts/parse_yaml.py"],
    });

    // Verify wired rule emits structured fields in ScanFinding text and respects disabledRules
    const ruleFindings = runDependencySecurityRules(files);
    const vulnFindings = ruleFindings.filter((f) =>
      f.matchedSignatures?.includes(DEPENDENCY_RULE_IDS.KNOWN_VULNERABILITY),
    );
    expect(vulnFindings.length).toBeGreaterThanOrEqual(4);
    expect(
      vulnFindings.some((f) => f.description.includes("imported: yes in src/utils/deep-merge.ts")),
    ).toBe(true);

    const disabledRuleFindings = runDependencySecurityRules(files, {
      disabledRules: [DEPENDENCY_RULE_IDS.KNOWN_VULNERABILITY],
    });
    expect(
      disabledRuleFindings.some((f) =>
        f.matchedSignatures?.includes(DEPENDENCY_RULE_IDS.KNOWN_VULNERABILITY),
      ),
    ).toBe(false);
  });

  it("supports Go subpath imports and checks updated advisory dataset via advisories:sync", async () => {
    const goScan = matchDependenciesOffline({
      dependencies: [
        {
          name: "golang.org/x/crypto",
          version: "v0.30.0",
          manifestFile: "go.sum",
          ecosystem: "go",
        },
      ],
      changedFiles: [
        {
          filename: "internal/ssh/server.go",
          patch: '@@ -0,0 +1,2 @@\n+import "golang.org/x/crypto/ssh"',
        },
      ],
    });
    expect(goScan.findings).toHaveLength(1);
    expect(goScan.findings[0]).toMatchObject({
      advisoryId: "CVE-2024-45337",
      fixedVersion: "0.31.0",
      isImported: true,
      importedInFiles: ["internal/ssh/server.go"],
    });

    // Verify sync script updates a copy cleanly when mocked
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "secureflow-osv-sync-"));
    tempDirs.push(tmpDir);
    const customMirror = path.join(tmpDir, "osv-mirror.json");

    const mockFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          vulns: [
            {
              id: "GHSA-test-sync-1",
              aliases: ["CVE-2025-00001"],
              summary: "Test synced vulnerability",
              affected: [
                {
                  package: { ecosystem: "npm", name: "lodash" },
                  ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.22" }] }],
                },
              ],
            },
          ],
        }),
        { status: 200 },
      ),
    );

    const exitSync = await runOsvMirrorSync(
      [
        "--ecosystem=npm",
        "--packages=lodash",
        `--out=${customMirror}`,
        "--dataset-version=2026.12.30",
      ],
      mockFetch as unknown as typeof fetch,
    );
    expect(exitSync).toBe(0);

    const exitVerify = await runOsvMirrorSync(["--verify", `--out=${customMirror}`]);
    expect(exitVerify).toBe(0);
    const loaded = loadOfflineAdvisoryMirror(customMirror);
    expect(loaded.advisories[0].id).toBe("GHSA-test-sync-1");
  });

  it("processes a 5,000-package lockfile within the documented time budget", () => {
    const packages: Record<string, { version: string }> = {};
    const rootDeps: Record<string, string> = {};
    for (let i = 0; i < 4998; i += 1) {
      const name = `synthetic-benign-pkg-${i}`;
      packages[`node_modules/${name}`] = { version: `1.${i % 20}.${i % 10}` };
      if (i < 50) rootDeps[name] = `1.${i % 20}.${i % 10}`;
    }
    packages["node_modules/lodash"] = { version: "4.17.20" };
    packages["node_modules/minimist"] = { version: "1.2.5" };
    packages[""] = { version: "1.0.0" };

    const lockfileJson = JSON.stringify({
      name: "large-monorepo",
      lockfileVersion: 3,
      packages: {
        "": { name: "large-monorepo", dependencies: { ...rootDeps, lodash: "4.17.20" } },
        ...packages,
      },
    });

    const scan = runOfflineDependencyAdvisoryScan([
      { filename: "package-lock.json", patch: "", content: lockfileJson },
      { filename: "src/index.ts", patch: '+import _ from "lodash";' },
    ]);

    expect(scan.totalDependencies).toBe(5000);
    expect(scan.findings.length).toBeGreaterThanOrEqual(2);
    expect(scan.budgetMs).toBe(DEFAULT_LOCKFILE_MATCH_BUDGET_MS);
    expect(scan.withinBudget).toBe(true);
    expect(scan.elapsedMs).toBeLessThan(DEFAULT_LOCKFILE_MATCH_BUDGET_MS);
  });
});
