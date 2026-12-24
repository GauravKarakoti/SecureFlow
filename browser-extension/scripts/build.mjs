import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const esbuild = require("esbuild");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, "..");
const distRoot = path.join(pkgRoot, "dist");
const chromeDir = path.join(distRoot, "chrome");
const firefoxDir = path.join(distRoot, "firefox");

async function buildExtension() {
  for (const dir of [chromeDir, firefoxDir]) {
    fs.mkdirSync(dir, { recursive: true });
  }

  for (const targetDir of [chromeDir, firefoxDir]) {
    await esbuild.build({
      entryPoints: {
        background: path.join(pkgRoot, "src/background.ts"),
        options: path.join(pkgRoot, "src/options.ts"),
        popup: path.join(pkgRoot, "src/popup.ts"),
      },
      outdir: targetDir,
      bundle: true,
      format: "esm",
      platform: "browser",
      target: ["chrome114", "firefox115"],
      minify: false,
      sourcemap: false,
    });

    await esbuild.build({
      entryPoints: {
        content: path.join(pkgRoot, "src/content.ts"),
      },
      outdir: targetDir,
      bundle: true,
      format: "iife",
      platform: "browser",
      target: ["chrome114", "firefox115"],
      minify: false,
      sourcemap: false,
    });

    for (const page of ["options.html", "popup.html"]) {
      fs.copyFileSync(path.join(pkgRoot, "public", page), path.join(targetDir, page));
    }
    fs.cpSync(path.join(pkgRoot, "public/icons"), path.join(targetDir, "icons"), {
      recursive: true,
    });
  }

  fs.copyFileSync(path.join(pkgRoot, "manifest.json"), path.join(chromeDir, "manifest.json"));
  fs.copyFileSync(
    path.join(pkgRoot, "manifest.firefox.json"),
    path.join(firefoxDir, "manifest.json"),
  );

  console.log(`Built Chrome extension -> ${chromeDir}`);
  console.log(`Built Firefox extension -> ${firefoxDir}`);
}

buildExtension().catch((err) => {
  console.error("Failed to build browser extension:", err);
  process.exit(1);
});
