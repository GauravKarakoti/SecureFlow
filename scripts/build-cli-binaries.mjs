#!/usr/bin/env node
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

export const NODE_SEA_FUSE = "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2";
export const POSTJECT_PACKAGE = "postject@1.0.0-alpha.6";

export const SUPPORTED_TARGETS = [
  {
    id: "linux-x64",
    platform: "linux",
    arch: "x64",
    binaryName: "secureflow",
    archiveExt: ".tar.gz",
  },
  {
    id: "linux-arm64",
    platform: "linux",
    arch: "arm64",
    binaryName: "secureflow",
    archiveExt: ".tar.gz",
  },
  {
    id: "darwin-arm64",
    platform: "darwin",
    arch: "arm64",
    binaryName: "secureflow",
    archiveExt: ".tar.gz",
  },
  {
    id: "darwin-x64",
    platform: "darwin",
    arch: "x64",
    binaryName: "secureflow",
    archiveExt: ".tar.gz",
  },
  {
    id: "win32-x64",
    platform: "win32",
    arch: "x64",
    binaryName: "secureflow.exe",
    archiveExt: ".zip",
  },
];

export function getTargetSpec(targetId) {
  const found = SUPPORTED_TARGETS.find((item) => item.id === targetId);
  if (!found) {
    throw new Error(
      `Unsupported target "${targetId}". Expected one of: ${SUPPORTED_TARGETS.map((t) => t.id).join(", ")}`,
    );
  }
  return found;
}

export function getCurrentTargetId() {
  return `${process.platform}-${process.arch}`;
}

export function getArchiveFileName(version, targetId) {
  const spec = getTargetSpec(targetId);
  const cleanVersion = version.replace(/^v/, "");
  return `secureflow-${cleanVersion}-${spec.id}${spec.archiveExt}`;
}

export function checksumBuffer(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

export function checksumFile(filePath) {
  return checksumBuffer(fs.readFileSync(filePath));
}

export function formatSha256Sums(entries) {
  return (
    entries
      .slice()
      .sort((a, b) => a.fileName.localeCompare(b.fileName))
      .map((entry) => `${entry.sha256}  ${entry.fileName}`)
      .join("\n") + "\n"
  );
}

export function renderSeaConfig(bundlePath, blobPath) {
  return JSON.stringify(
    {
      main: bundlePath,
      output: blobPath,
      disableExperimentalSEAWarning: true,
      useSnapshot: false,
      useCodeCache: false,
    },
    null,
    2,
  );
}

export function readCliVersion(repoRoot = REPO_ROOT) {
  const pkgPath = path.join(repoRoot, "packages", "cli", "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  if (!pkg.version) {
    throw new Error(`Missing version in ${pkgPath}`);
  }
  return pkg.version;
}

function parseArgs(argv) {
  let target = getCurrentTargetId();
  let outDir = path.join(REPO_ROOT, "dist", "cli-binaries");
  let version = readCliVersion();
  let skipPostject = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--target" && argv[i + 1]) {
      target = argv[i + 1];
      i += 1;
    } else if (arg === "--out-dir" && argv[i + 1]) {
      outDir = path.resolve(argv[i + 1]);
      i += 1;
    } else if (arg === "--version" && argv[i + 1]) {
      version = argv[i + 1].replace(/^v/, "");
      i += 1;
    } else if (arg === "--skip-postject") {
      skipPostject = true;
    }
  }

  return { target, outDir, version, skipPostject };
}

function resolveEsbuildBinary(repoRoot = REPO_ROOT) {
  const winArchSuffix = process.arch === "arm64" ? "win32-arm64" : "win32-x64";
  const candidates =
    process.platform === "win32"
      ? [
          path.join(repoRoot, "node_modules", "@esbuild", winArchSuffix, "esbuild.exe"),
          path.join(repoRoot, "node_modules", ".bin", "esbuild.cmd"),
          "esbuild.exe",
        ]
      : [
          path.join(repoRoot, "node_modules", ".bin", "esbuild"),
          "esbuild",
        ];

  for (const candidate of candidates) {
    if (!candidate.includes(path.sep) && !candidate.includes("/")) {
      return candidate;
    }
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error("Could not locate esbuild binary.");
}

function bundleCliToCjs(repoRoot, version, outCjsPath) {
  const entry = path.join(repoRoot, "packages", "cli", "src", "index.ts");
  const esbuild = resolveEsbuildBinary(repoRoot);
  execFileSync(
    esbuild,
    [
      entry,
      "--bundle",
      "--platform=node",
      "--format=cjs",
      "--target=node22",
      `--outfile=${outCjsPath}`,
      `--define:__SECUREFLOW_CLI_VERSION__=${JSON.stringify(version)}`,
      "--log-level=warning",
    ],
    {
      cwd: repoRoot,
      stdio: "inherit",
      shell: process.platform === "win32" && esbuild.toLowerCase().endsWith(".cmd"),
    },
  );
}

function injectSeaBlob(binaryPath, blobPath, target) {
  if (target.platform === "darwin") {
    execFileSync("codesign", ["--remove-signature", binaryPath], { stdio: "inherit" });
  }

  const postjectArgs = [
    "--yes",
    POSTJECT_PACKAGE,
    binaryPath,
    "NODE_SEA_BLOB",
    blobPath,
    "--sentinel-fuse",
    NODE_SEA_FUSE,
  ];
  if (target.platform === "darwin") {
    postjectArgs.push("--macho-segment-name", "NODE_SEA");
  }

  const npxCmd = process.platform === "win32" ? "npx" : "npx";
  execFileSync(npxCmd, postjectArgs, {
    stdio: "inherit",
    shell: process.platform === "win32",
  });

  if (target.platform === "darwin") {
    execFileSync("codesign", ["--sign", "-", binaryPath], { stdio: "inherit" });
  }
}

function packageArchive(stageDir, binaryName, archivePath, spec) {
  fs.mkdirSync(path.dirname(archivePath), { recursive: true });
  if (spec.archiveExt === ".tar.gz") {
    execFileSync("tar", ["-czf", archivePath, "-C", stageDir, binaryName], { stdio: "inherit" });
    return;
  }

  const sourcePath = path.join(stageDir, binaryName);
  if (process.platform === "win32") {
    execFileSync(
      "powershell",
      [
        "-NoProfile",
        "-Command",
        `Compress-Archive -Path '${sourcePath.replace(/'/g, "''")}' -DestinationPath '${archivePath.replace(/'/g, "''")}' -Force`,
      ],
      { stdio: "inherit" },
    );
    return;
  }

  execFileSync("zip", ["-j", archivePath, sourcePath], { stdio: "inherit" });
}

export function buildStandaloneBinary(options) {
  const repoRoot = options.repoRoot ?? REPO_ROOT;
  const spec = getTargetSpec(options.targetId);

  if (spec.platform !== process.platform || spec.arch !== process.arch) {
    throw new Error(
      `Cross-target SEA injection (${spec.id} on ${getCurrentTargetId()}) requires native runner; run this script on ${spec.platform}-${spec.arch}.`,
    );
  }

  const workDir = fs.mkdtempSync(path.join(repoRoot, ".tmp-cli-sea-"));
  try {
    const bundlePath = path.join(workDir, "cli.cjs");
    const blobPath = path.join(workDir, "sea-prep.blob");
    const seaConfigPath = path.join(workDir, "sea-config.json");
    const stageDir = path.join(workDir, "stage");
    fs.mkdirSync(stageDir, { recursive: true });

    bundleCliToCjs(repoRoot, options.version, bundlePath);
    fs.writeFileSync(seaConfigPath, renderSeaConfig(bundlePath, blobPath), "utf8");
    execFileSync(process.execPath, ["--experimental-sea-config", seaConfigPath], {
      cwd: repoRoot,
      stdio: "inherit",
    });

    const stagedBinaryPath = path.join(stageDir, spec.binaryName);
    fs.copyFileSync(process.execPath, stagedBinaryPath);
    fs.chmodSync(stagedBinaryPath, 0o755);

    if (!options.skipPostject) {
      injectSeaBlob(stagedBinaryPath, blobPath, spec);
      fs.chmodSync(stagedBinaryPath, 0o755);

      const smoke = spawnSync(stagedBinaryPath, ["--version"], { encoding: "utf8" });
      if (smoke.status !== 0 || smoke.stdout.trim() !== options.version) {
        throw new Error(
          `Built binary failed --version smoke test (status=${smoke.status}, stdout=${JSON.stringify(smoke.stdout)}, stderr=${JSON.stringify(smoke.stderr)})`,
        );
      }
    }

    const archiveFileName = getArchiveFileName(options.version, spec.id);
    const archivePath = path.join(options.outDir, archiveFileName);
    packageArchive(stageDir, spec.binaryName, archivePath, spec);

    const sha256 = checksumFile(archivePath);
    const checksumFilePath = `${archivePath}.sha256`;
    fs.writeFileSync(checksumFilePath, `${sha256}  ${archiveFileName}\n`, "utf8");

    return {
      archivePath,
      archiveFileName,
      sha256,
      checksumFilePath,
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

const isDirectExecution =
  typeof process.argv[1] === "string" && path.resolve(process.argv[1]) === __filename;

if (isDirectExecution) {
  const args = parseArgs(process.argv.slice(2));
  const result = buildStandaloneBinary({
    targetId: args.target,
    outDir: args.outDir,
    version: args.version,
    skipPostject: args.skipPostject,
  });
  console.log(`Built ${result.archiveFileName} (${result.sha256})`);
}
