import { describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  SUPPORTED_TARGETS,
  checksumBuffer,
  formatSha256Sums,
  getArchiveFileName,
  getTargetSpec,
  renderSeaConfig,
} from "./build-cli-binaries.mjs";
import {
  parseSha256Sums,
  renderHomebrewFormula,
  resolveHomebrewChecksums,
} from "./generate-homebrew-formula.mjs";

describe("CLI standalone binary & Homebrew packaging helpers", () => {
  it("defines targets for Linux, macOS, and Windows", () => {
    const platforms = new Set(SUPPORTED_TARGETS.map((target) => target.platform));
    expect(platforms).toEqual(new Set(["linux", "darwin", "win32"]));
    expect(getTargetSpec("linux-x64").archiveExt).toBe(".tar.gz");
    expect(getTargetSpec("darwin-arm64").archiveExt).toBe(".tar.gz");
    expect(getTargetSpec("win32-x64").binaryName).toBe("secureflow.exe");
    expect(getTargetSpec("win32-x64").archiveExt).toBe(".zip");
    expect(() => getTargetSpec("freebsd-x64")).toThrow(/Unsupported target/);
  });

  it("formats deterministic archive names, SEA config, and SHA256SUMS.txt", () => {
    expect(getArchiveFileName("v3.27.0", "linux-x64")).toBe("secureflow-3.27.0-linux-x64.tar.gz");
    expect(getArchiveFileName("3.27.0", "win32-x64")).toBe("secureflow-3.27.0-win32-x64.zip");

    const sea = JSON.parse(renderSeaConfig("cli.cjs", "sea-prep.blob")) as {
      main: string;
      output: string;
      disableExperimentalSEAWarning: boolean;
    };
    expect(sea.main).toBe("cli.cjs");
    expect(sea.output).toBe("sea-prep.blob");
    expect(sea.disableExperimentalSEAWarning).toBe(true);

    const hashA = checksumBuffer(Buffer.from("alpha"));
    const hashB = checksumBuffer(Buffer.from("beta"));
    const formatted = formatSha256Sums([
      { fileName: "secureflow-3.27.0-win32-x64.zip", sha256: hashB },
      { fileName: "secureflow-3.27.0-linux-x64.tar.gz", sha256: hashA },
    ]);
    expect(formatted).toBe(
      `${hashA}  secureflow-3.27.0-linux-x64.tar.gz\n${hashB}  secureflow-3.27.0-win32-x64.zip\n`,
    );
  });

  it("parses SHA256SUMS.txt and renders a multi-arch Homebrew formula", () => {
    const version = "3.27.0";
    const sumsText = [
      `${"a".repeat(64)}  secureflow-3.27.0-darwin-arm64.tar.gz`,
      `${"b".repeat(64)}  ./dist/secureflow-3.27.0-darwin-x64.tar.gz`,
      `${"c".repeat(64)}  secureflow-3.27.0-linux-arm64.tar.gz`,
      `${"d".repeat(64)}  secureflow-3.27.0-linux-x64.tar.gz`,
      `${"e".repeat(64)}  secureflow-3.27.0-win32-x64.zip`,
    ].join("\n");

    const parsed = parseSha256Sums(sumsText);
    const checksums = resolveHomebrewChecksums(parsed, version);
    const formula = renderHomebrewFormula({
      version,
      repo: "GauravKarakoti/SecureFlow",
      checksums,
    });

    expect(formula).toContain("class Secureflow < Formula");
    expect(formula).toContain(`version "${version}"`);
    expect(formula).toContain("on_macos do");
    expect(formula).toContain("on_linux do");
    expect(formula).toContain('bin.install "secureflow"');
    expect(formula).toContain(`sha256 "${"a".repeat(64)}"`);
    expect(formula).toContain(`sha256 "${"d".repeat(64)}"`);
    expect(formula).toContain(`shell_output("#{bin}/secureflow --version")`);
  });

  it("bundles packages/cli to CJS cleanly and runs --version via Node SEA bundle", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-cjs-smoke-"));
    try {
      const repoRoot = path.resolve(import.meta.dirname, "..");
      const outCjs = path.join(tmpDir, "cli.cjs");
      const esbuildBin = path.join(repoRoot, "node_modules", ".bin", "esbuild");
      execFileSync(
        esbuildBin,
        [
          path.join(repoRoot, "packages", "cli", "src", "index.ts"),
          "--bundle",
          "--platform=node",
          "--format=cjs",
          "--target=node22",
          `--outfile=${outCjs}`,
          '--define:__SECUREFLOW_CLI_VERSION__="3.27.0-sea-test"',
          "--log-level=warning",
        ],
        { cwd: repoRoot, stdio: "pipe" },
      );

      const output = execFileSync(process.execPath, [outCjs, "--version"], {
        encoding: "utf8",
      });
      expect(output.trim()).toBe("3.27.0-sea-test");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
