#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

export function parseSha256Sums(content) {
  const result = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const match = /^([a-fA-F0-9]{64})\s+\*?(.+)$/.exec(line);
    if (!match) {
      continue;
    }
    const sha256 = match[1].toLowerCase();
    const fileName = path.basename(match[2].trim());
    result[fileName] = sha256;
  }
  return result;
}

export function resolveHomebrewChecksums(sumsByFile, version, { allowMissing = false } = {}) {
  const cleanVersion = version.replace(/^v/, "");
  const lookup = (target) => {
    const fileName = `secureflow-${cleanVersion}-${target}.tar.gz`;
    const digest = sumsByFile[fileName];
    if (!digest) {
      if (allowMissing) {
        return null;
      }
      throw new Error(`Missing SHA-256 entry for ${fileName}`);
    }
    return digest;
  };

  return {
    darwinArm64: lookup("darwin-arm64"),
    darwinX64: lookup("darwin-x64"),
    linuxArm64: lookup("linux-arm64"),
    linuxX64: lookup("linux-x64"),
  };
}

export function renderHomebrewFormula(options, { allowMissing = false } = {}) {
  const cleanVersion = options.version.replace(/^v/, "");
  const repo = options.repo ?? "GauravKarakoti/SecureFlow";
  const tag = options.tag ?? `cli-v${cleanVersion}`;
  const baseUrl = `https://github.com/${repo}/releases/download/${tag}`;
  const checksums = options.checksums ?? {};

  const resolveSha = (digest, fileName) => {
    if (digest) {
      return digest;
    }
    if (allowMissing) {
      return "0".repeat(64);
    }
    throw new Error(`Missing SHA-256 entry for ${fileName}`);
  };

  const darwinArmSha = checksums.darwinArm64
    ? checksums.darwinArm64
    : allowMissing
      ? resolveSha(null, `secureflow-${cleanVersion}-darwin-arm64.tar.gz`)
      : null;
  const darwinX64Sha = checksums.darwinX64
    ? checksums.darwinX64
    : allowMissing
      ? resolveSha(null, `secureflow-${cleanVersion}-darwin-x64.tar.gz`)
      : null;

  const linuxArmSha = checksums.linuxArm64
    ? checksums.linuxArm64
    : allowMissing
      ? resolveSha(null, `secureflow-${cleanVersion}-linux-arm64.tar.gz`)
      : null;
  const linuxX64Sha = checksums.linuxX64
    ? checksums.linuxX64
    : allowMissing
      ? resolveSha(null, `secureflow-${cleanVersion}-linux-x64.tar.gz`)
      : null;

  const renderOsBlock = (osHook, armSha, x64Sha, armTarget, x64Target) => {
    if (!armSha && !x64Sha) {
      return "";
    }

    let branchBody;
    if (armSha && x64Sha) {
      branchBody = `    if Hardware::CPU.arm?
      url "${baseUrl}/secureflow-${cleanVersion}-${armTarget}.tar.gz"
      sha256 "${armSha}"
    else
      url "${baseUrl}/secureflow-${cleanVersion}-${x64Target}.tar.gz"
      sha256 "${x64Sha}"
    end`;
    } else if (armSha) {
      branchBody = `    if Hardware::CPU.arm?
      url "${baseUrl}/secureflow-${cleanVersion}-${armTarget}.tar.gz"
      sha256 "${armSha}"
    end`;
    } else {
      branchBody = `    unless Hardware::CPU.arm?
      url "${baseUrl}/secureflow-${cleanVersion}-${x64Target}.tar.gz"
      sha256 "${x64Sha}"
    end`;
    }

    return `\n  ${osHook} do\n${branchBody}\n  end\n`;
  };

  const macosBlock = renderOsBlock(
    "on_macos",
    darwinArmSha,
    darwinX64Sha,
    "darwin-arm64",
    "darwin-x64",
  );
  const linuxBlock = renderOsBlock(
    "on_linux",
    linuxArmSha,
    linuxX64Sha,
    "linux-arm64",
    "linux-x64",
  );

  return `class Secureflow < Formula
  desc "AI-powered DevSecOps security CLI for scanning codebases, secrets, and diffs"
  homepage "https://github.com/${repo}"
  version "${cleanVersion}"
  license "MIT"
${macosBlock}${linuxBlock}
  def install
    bin.install "secureflow"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/secureflow --version").strip
  end
end
`;
}

function parseArgs(argv) {
  const pkgPath = path.join(REPO_ROOT, "packages", "cli", "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  let version = pkg.version;
  let repo = process.env.GITHUB_REPOSITORY || "GauravKarakoti/SecureFlow";
  let tag = process.env.GITHUB_REF_NAME || "";
  let sumsPath = path.join(REPO_ROOT, "dist", "cli-binaries", "SHA256SUMS.txt");
  let outPath = path.join(REPO_ROOT, "Formula", "secureflow.rb");
  let allowMissing = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--version" && argv[i + 1]) {
      version = argv[i + 1].replace(/^v/, "");
      i += 1;
    } else if (arg === "--repo" && argv[i + 1]) {
      repo = argv[i + 1];
      i += 1;
    } else if (arg === "--tag" && argv[i + 1]) {
      tag = argv[i + 1];
      i += 1;
    } else if (arg === "--sums" && argv[i + 1]) {
      sumsPath = path.resolve(argv[i + 1]);
      i += 1;
    } else if (arg === "--out" && argv[i + 1]) {
      outPath = path.resolve(argv[i + 1]);
      i += 1;
    } else if (arg === "--allow-missing") {
      allowMissing = true;
    }
  }

  return {
    version,
    repo,
    tag: tag || `cli-v${version.replace(/^v/, "")}`,
    sumsPath,
    outPath,
    allowMissing,
  };
}

const isDirectExecution =
  typeof process.argv[1] === "string" && path.resolve(process.argv[1]) === __filename;

if (isDirectExecution) {
  const args = parseArgs(process.argv.slice(2));
  const rawSums = fs.readFileSync(args.sumsPath, "utf8");
  const parsed = parseSha256Sums(rawSums);
  const checksums = resolveHomebrewChecksums(parsed, args.version, {
    allowMissing: args.allowMissing,
  });
  const formula = renderHomebrewFormula(
    {
      version: args.version,
      repo: args.repo,
      tag: args.tag,
      checksums,
    },
    { allowMissing: args.allowMissing },
  );
  fs.mkdirSync(path.dirname(args.outPath), { recursive: true });
  fs.writeFileSync(args.outPath, formula, "utf8");
  console.log(`Wrote Homebrew formula to ${args.outPath}`);
}
