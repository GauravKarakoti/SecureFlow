import { build } from "esbuild";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

/** Basenames of scripts/<name>.ts to bundle. */
export const ENTRIES = ["retention"];

/** Left as runtime requires (the runner image already has @prisma/client). */
export const EXTERNALS = ["@prisma/client", "pg-native"];

export const DEFAULT_OUT_DIR = path.join(ROOT, "build", "scripts");

export async function bundleRuntimeScripts({ outDir = DEFAULT_OUT_DIR } = {}) {
  await mkdir(outDir, { recursive: true });
  const outputs = [];

  for (const name of ENTRIES) {
    // Keep the name `<name>.js`: retention.ts only runs main() when
    // process.argv[1] matches /retention(\.ts|\.js)?$/, so a .cjs/.mjs name
    // would exit 0 and do nothing.
    const outfile = path.join(outDir, `${name}.js`);
    await build({
      entryPoints: [path.join(ROOT, "scripts", `${name}.ts`)],
      outfile,
      bundle: true,
      platform: "node",
      target: "node22",
      format: "cjs",
      tsconfig: path.join(ROOT, "tsconfig.json"),
      external: EXTERNALS,
      sourcemap: false,
      legalComments: "none",
      logLevel: "warning",
    });
    outputs.push(outfile);
  }

  // Repo root is "type": "module"; this makes the bundled .js load as CommonJS.
  await writeFile(path.join(outDir, "package.json"), '{ "type": "commonjs" }\n');
  return outputs;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  bundleRuntimeScripts()
    .then((files) => files.forEach((f) => console.log(`bundled ${path.relative(ROOT, f)}`)))
    .catch((error) => {
      console.error(error);
      process.exitCode = 1;
    });
}
