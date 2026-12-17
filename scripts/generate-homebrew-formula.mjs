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

export function resolveHomebrewChecksums(sumsByFile, version) {
  const cleanVersion = version.replace(/^v/, "");
  const lookup = (target) => {
    const fileName = `secureflow-${cleanVersion}-${target}.tar.gz`;
    const digest = sumsByFile[fileName];
    if (!digest) {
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

export function renderHomebrewFormula(options) {
  const cleanVersion = options.version.replace(/^v/, "");
  const repo = options.repo ?? "GauravKarakoti/SecureFlow";
  const tag = options.tag ?? `cli-v${cleanVersion}`;
  const baseUrl = `https://github.com/${repo}/releases/download/${tag}`;

  return `class Secureflow < Formula
  desc "AI-powered DevSecOps security CLI for scanning codebases, secrets, and diffs"
  homepage "https://github.com/${repo}"
  version "${cleanVersion}"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "${baseUrl}/secureflow-${cleanVersion}-darwin-arm64.tar.gz"
      sha256 "${options.checksums.darwinArm64}"
    else
      url "${baseUrl}/secureflow-${cleanVersion}-darwin-x64.tar.gz"
      sha256 "${options.checksums.darwinX64}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "${baseUrl}/secureflow-${cleanVersion}-linux-arm64.tar.gz"
      sha256 "${options.checksums.linuxArm64}"
    else
      url "${baseUrl}/secureflow-${cleanVersion}-linux-x64.tar.gz"
      sha256 "${options.checksums.linuxX64}"
    end
  end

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
    }
  }

  return {
    version,
    repo,
    tag: tag || `cli-v${version.replace(/^v/, "")}`,
    sumsPath,
    outPath,
  };
}

const isDirectExecution =
  typeof process.argv[1] === "string" && path.resolve(process.argv[1]) === __filename;

if (isDirectExecution) {
  const args = parseArgs(process.argv.slice(2));
  const rawSums = fs.readFileSync(args.sumsPath, "utf8");
  const parsed = parseSha256Sums(rawSums);
  const checksums = resolveHomebrewChecksums(parsed, args.version);
  const formula = renderHomebrewFormula({
    version: args.version,
    repo: args.repo,
    tag: args.tag,
    checksums,
  });
  fs.mkdirSync(path.dirname(args.outPath), { recursive: true });
  fs.writeFileSync(args.outPath, formula, "utf8");
  console.log(`Wrote Homebrew formula to ${args.outPath}`);
}
