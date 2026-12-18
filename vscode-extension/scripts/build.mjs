import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const esbuild = require("esbuild");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, "..");
const outDir = path.join(pkgRoot, "dist");

async function build() {
  fs.mkdirSync(outDir, { recursive: true });
  await esbuild.build({
    entryPoints: [path.join(pkgRoot, "src/extension.ts")],
    outfile: path.join(outDir, "extension.js"),
    bundle: true,
    format: "cjs",
    platform: "node",
    target: "node20",
    external: ["vscode"],
    sourcemap: false,
    minify: false,
  });
  console.log(`Built VS Code extension -> ${path.join(outDir, "extension.js")}`);
}

build().catch((err) => {
  console.error("Failed to build VS Code extension:", err);
  process.exit(1);
});
