import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

interface GuardResult {
  allowed: boolean;
  signed: boolean;
  mode: string;
  errors: string[];
  warnings: string[];
}

interface PublishGuardModule {
  normalizeRepoSlug: (rawUrl: unknown) => string;
  inspectCliPackageManifest: (manifest: unknown) => { valid: boolean; errors: string[] };
  evaluatePublishEnvironment: (
    env?: Record<string, string | undefined>,
    manifest?: unknown,
  ) => GuardResult;
}

const cliDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(cliDir, "..", "..");
const guardScriptPath = path.join(cliDir, "scripts", "check-publish-provenance.mjs");

async function loadGuard(): Promise<PublishGuardModule> {
  const moduleUrl = pathToFileURL(guardScriptPath).href;
  return (await import(moduleUrl)) as PublishGuardModule;
}

describe("CLI npm provenance & publish safeguards (#2912)", () => {
  it("configures publishConfig.provenance, repository metadata, and prepublishOnly guard", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(cliDir, "package.json"), "utf8")) as {
      publishConfig?: { access?: string; provenance?: boolean };
      repository?: { type?: string; url?: string; directory?: string };
      scripts?: Record<string, string>;
    };

    expect(pkg.publishConfig).toEqual({
      access: "public",
      provenance: true,
    });
    expect(pkg.repository).toEqual({
      type: "git",
      url: "https://github.com/GauravKarakoti/SecureFlow.git",
      directory: "packages/cli",
    });
    expect(pkg.scripts?.prepublishOnly).toContain("check-publish-provenance.mjs");
    expect(pkg.scripts?.publish).toContain("--provenance");
  });

  it("validates CLI manifest provenance requirements cleanly", async () => {
    const { inspectCliPackageManifest, normalizeRepoSlug } = await loadGuard();
    const validManifest = JSON.parse(fs.readFileSync(path.join(cliDir, "package.json"), "utf8"));

    expect(normalizeRepoSlug("git+https://github.com/GauravKarakoti/SecureFlow.git")).toBe(
      "GauravKarakoti/SecureFlow",
    );
    expect(inspectCliPackageManifest(validManifest)).toEqual({ valid: true, errors: [] });

    const broken = inspectCliPackageManifest({
      publishConfig: { access: "restricted", provenance: false },
      repository: { url: "https://github.com/someone-else/fork.git" },
    });
    expect(broken.valid).toBe(false);
    expect(broken.errors.length).toBeGreaterThanOrEqual(3);
  });

  it("allows CI publishes only when OIDC id-token and provenance are active", async () => {
    const { evaluatePublishEnvironment } = await loadGuard();
    const validManifest = JSON.parse(fs.readFileSync(path.join(cliDir, "package.json"), "utf8"));

    const ok = evaluatePublishEnvironment(
      {
        GITHUB_ACTIONS: "true",
        ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.actions.githubusercontent.com/test",
      },
      validManifest,
    );
    expect(ok).toMatchObject({ allowed: true, signed: true, mode: "ci-provenance", errors: [] });

    const missingOidc = evaluatePublishEnvironment({ GITHUB_ACTIONS: "true" }, validManifest);
    expect(missingOidc.allowed).toBe(false);
    expect(missingOidc.signed).toBe(false);
    expect(missingOidc.mode).toBe("ci-missing-oidc");

    const disabledInCi = evaluatePublishEnvironment(
      {
        GITHUB_ACTIONS: "true",
        ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.actions.githubusercontent.com/test",
        npm_config_provenance: "false",
      },
      validManifest,
    );
    expect(disabledInCi.allowed).toBe(false);
    expect(disabledInCi.mode).toBe("ci-blocked");
  });

  it("blocks default local publishes and marks explicit overrides as unsigned", async () => {
    const { evaluatePublishEnvironment } = await loadGuard();
    const validManifest = JSON.parse(fs.readFileSync(path.join(cliDir, "package.json"), "utf8"));

    const blockedLocal = evaluatePublishEnvironment({}, validManifest);
    expect(blockedLocal.allowed).toBe(false);
    expect(blockedLocal.signed).toBe(false);
    expect(blockedLocal.mode).toBe("local-blocked");

    const missingProvenanceFlag = evaluatePublishEnvironment(
      { SECUREFLOW_ALLOW_UNSIGNED_PUBLISH: "1" },
      validManifest,
    );
    expect(missingProvenanceFlag.allowed).toBe(false);
    expect(missingProvenanceFlag.mode).toBe("local-missing-provenance-false");

    const explicitUnsigned = evaluatePublishEnvironment(
      {
        SECUREFLOW_ALLOW_UNSIGNED_PUBLISH: "1",
        npm_config_provenance: "false",
      },
      validManifest,
    );
    expect(explicitUnsigned.allowed).toBe(true);
    expect(explicitUnsigned.signed).toBe(false);
    expect(explicitUnsigned.mode).toBe("local-unsigned-override");
    expect(explicitUnsigned.warnings.join("\n")).toContain("UNSIGNED LOCAL PUBLISH");

    const dryRun = evaluatePublishEnvironment({ npm_config_dry_run: "true" }, validManifest);
    expect(dryRun.allowed).toBe(true);
    expect(dryRun.signed).toBe(false);
    expect(dryRun.mode).toBe("local-dry-run");
    expect(dryRun.warnings.join("\n")).toContain("UNSIGNED LOCAL DRY RUN");
  });

  it("enforces local publish blocking when executed directly as a script", () => {
    const res = spawnSync(process.execPath, [guardScriptPath], {
      cwd: cliDir,
      env: {
        ...process.env,
        NODE_ENV: "test",
        PATH: process.env.PATH,
      },
      encoding: "utf8",
    });

    expect(res.status).toBe(1);
    expect(res.stderr).toContain("Blocked unsigned local publish of secureflow-cli");
  });

  it("configures publish-cli workflow with least-privilege permissions, trusted environment, and provenance", () => {
    const workflow = fs.readFileSync(
      path.join(repoRoot, ".github", "workflows", "publish-cli.yml"),
      "utf8",
    );

    expect(workflow).toContain("permissions: {}");
    expect(workflow).toContain("name: npm-publish");
    expect(workflow).toContain("id-token: write");
    expect(workflow).toContain("needs: verify");
    expect(workflow).toContain("--provenance");
    expect(workflow).toContain("NPM_CONFIG_PROVENANCE");
  });

  it("documents npm provenance verification steps for consumers", () => {
    const cliProvenanceDoc = fs.readFileSync(
      path.join(repoRoot, "docs", "cli-provenance.md"),
      "utf8",
    );
    const cliReadme = fs.readFileSync(path.join(cliDir, "README.md"), "utf8");

    expect(cliProvenanceDoc).toContain("npm audit signatures");
    expect(cliProvenanceDoc).toContain("https://registry.npmjs.org/-/npm/v1/attestations/");
    expect(cliProvenanceDoc).toContain("npm-publish");
    expect(cliReadme).toContain("npm audit signatures");
    expect(cliReadme).toContain("cli-provenance.md");
  });
});
