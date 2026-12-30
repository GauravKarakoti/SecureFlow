import { describe, expect, it, vi } from "vitest";
import { postScanCheckRun, SCAN_CHECK_NAME } from "./check-run";
import {
  aggregatePackageDecisions,
  evaluateMonorepoPackageGates,
  loadMonorepoPackagesFromBase,
  resolveMonorepoPackagesFromConfigs,
} from "./monorepo-config";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

vi.mock("@/lib/prisma", () => ({
  default: { scanResult: { aggregate: vi.fn() } },
}));

describe("Monorepo nearest .secureflow.json & per-package Check Runs (#3262)", () => {
  it("resolves nearest config, inherits unoverridden defaults, and resolves conflicts deterministically", () => {
    const configs = new Map<string, string>([
      [
        "",
        JSON.stringify({
          gate: { blockOn: "CRITICAL", reviewOn: "MEDIUM" },
          rules: { disabled: ["SEC_ROOT_NOISE"] },
        }),
      ],
      [
        "packages",
        JSON.stringify({
          gate: { blockOn: "LOW", reviewOn: "LOW" },
        }),
      ],
      [
        "packages/payments",
        JSON.stringify({
          packageName: "payments-service",
          gate: { blockOn: "HIGH" }, // overrides packages' LOW & root's CRITICAL; inherits reviewOn: "LOW" from packages
        }),
      ],
      [
        "packages/docs",
        JSON.stringify({
          gate: { blockOn: "NONE", reviewOn: "NONE" },
        }),
      ],
    ]);

    const files: FileChange[] = [
      { filename: "packages/payments/src/checkout/card.ts", patch: "+const a = 1;" },
      { filename: "packages/ui/src/button.tsx", patch: "+export const Btn = () => null;" },
      { filename: "README.md", patch: "+docs" },
    ];

    const resolution = resolveMonorepoPackagesFromConfigs(files, configs);

    expect(resolution.isMonorepo).toBe(true);
    // Unchanged `packages/docs` must NOT appear in groups
    expect(resolution.groups.map((g) => g.packageDir)).toEqual([
      "packages",
      "packages/payments",
      "",
    ]);

    const payments = resolution.groups.find((g) => g.packageDir === "packages/payments")!;
    expect(payments.packageLabel).toBe("payments-service");
    expect(payments.checkRunName).toBe("SecureFlow Scan (payments-service)");
    expect(payments.gateConfig.blockOn).toBe("HIGH");
    expect(payments.gateConfig.reviewOn).toBe("LOW");
    expect(payments.gateConfig.disabledRules).toEqual(["SEC_ROOT_NOISE"]);
    expect(payments.inheritanceChain).toEqual([
      ".secureflow.json",
      "packages/.secureflow.json",
      "packages/payments/.secureflow.json",
    ]);

    // `packages/ui` has no nested config so it resolves to nearest ancestor `packages/.secureflow.json`
    const packagesGroup = resolution.groups.find((g) => g.packageDir === "packages")!;
    expect(packagesGroup.checkRunName).toBe("SecureFlow Scan (packages)");
    expect(packagesGroup.gateConfig.blockOn).toBe("LOW");

    const rootGroup = resolution.groups.find((g) => g.packageDir === "")!;
    expect(rootGroup.checkRunName).toBe("SecureFlow Scan (root)");
    expect(rootGroup.gateConfig.blockOn).toBe("CRITICAL");
  });

  it("handles missing .secureflow.json files cleanly and preserves single Check Run when non-monorepo", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const mockClient = {
      rest: {
        repos: {
          getContent: vi.fn().mockImplementation(async ({ path }: { path: string }) => {
            if (path === ".secureflow.json") {
              return {
                data: {
                  content: Buffer.from(
                    JSON.stringify({ gate: { blockOn: "HIGH", reviewOn: "MEDIUM" } }),
                    "utf8",
                  ).toString("base64"),
                },
              };
            }
            if (path === "services/broken/.secureflow.json") {
              return {
                data: {
                  content: Buffer.from("{ invalid json", "utf8").toString("base64"),
                },
              };
            }
            throw Object.assign(new Error("Not Found"), { status: 404 });
          }),
        },
      },
    };

    // Only root config exists cleanly -> non-monorepo name
    const singleRepoRes = await loadMonorepoPackagesFromBase(mockClient as never, {
      owner: "acme",
      repo: "mono",
      baseRef: "main",
      files: [{ filename: "src/index.ts", patch: "+x" }],
    });
    expect(singleRepoRes.isMonorepo).toBe(false);
    expect(singleRepoRes.groups).toHaveLength(1);
    expect(singleRepoRes.groups[0]!.checkRunName).toBe(SCAN_CHECK_NAME);

    // Invalid JSON in child falls back safely to root settings without throwing
    const fallbackRes = await loadMonorepoPackagesFromBase(mockClient as never, {
      owner: "acme",
      repo: "mono",
      baseRef: "main",
      files: [{ filename: "services/broken/app.ts", patch: "+x" }],
    });
    expect(fallbackRes.groups[0]!.gateConfig.blockOn).toBe("HIGH");
    warnSpy.mockRestore();
  });

  it("evaluates each changed package independently and posts separate GitHub Check Runs only for changed packages", async () => {
    const configs = new Map<string, string>([
      ["", JSON.stringify({ gate: { blockOn: "CRITICAL", reviewOn: "MEDIUM" } })],
      ["packages/strict", JSON.stringify({ gate: { blockOn: "HIGH", reviewOn: "MEDIUM" } })],
      ["packages/relaxed", JSON.stringify({ gate: { blockOn: "CRITICAL", reviewOn: "NONE" } })],
      ["packages/untouched", JSON.stringify({ gate: { blockOn: "LOW" } })],
    ]);

    const files: FileChange[] = [
      { filename: "packages/strict/src/auth.ts", patch: "+bad()" },
      { filename: "packages/relaxed/src/util.ts", patch: "+warn()" },
    ];

    const resolution = resolveMonorepoPackagesFromConfigs(files, configs);
    const findings: ScanFinding[] = [
      {
        type: "XSS",
        severity: "HIGH",
        description: "Strict package HIGH flaw",
        fileLocation: "packages/strict/src/auth.ts",
        codeSnippet: "innerHTML = x",
        lineStart: 1,
      },
      {
        type: "Cookie Flag",
        severity: "MEDIUM",
        description: "Relaxed package MEDIUM flaw",
        fileLocation: "packages/relaxed/src/util.ts",
        codeSnippet: "cookie()",
        lineStart: 1,
      },
    ];

    const evals = evaluateMonorepoPackageGates(resolution, findings);
    expect(evals).toHaveLength(2);
    expect(aggregatePackageDecisions(evals)).toBe("BLOCKED");

    const checksCreate = vi.fn().mockResolvedValue({ data: { id: 1 } });
    const fakeOctokit = {
      rest: { checks: { create: checksCreate } },
    };

    for (const pkgEval of evals) {
      await postScanCheckRun(fakeOctokit as never, {
        owner: "acme",
        repo: "mono",
        headSha: "abc123",
        checkName: pkgEval.checkRunName,
        decision: pkgEval.decision,
        conclusion: pkgEval.conclusion,
        findings: pkgEval.findings,
        findingsCount: pkgEval.findings.length,
        fileCount: pkgEval.files.length,
      });
    }

    expect(checksCreate).toHaveBeenCalledTimes(2);
    const createdRuns = checksCreate.mock.calls.map((c) => c[0]);
    expect(createdRuns).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          name: "SecureFlow Scan (packages/strict)",
          conclusion: "failure",
        }),
        expect.objectContaining({
          name: "SecureFlow Scan (packages/relaxed)",
          conclusion: "success",
        }),
      ]),
    );
    // Untouched package never triggered a Check Run
    expect(createdRuns.some((r) => String(r.name).includes("untouched"))).toBe(false);
  });
});
