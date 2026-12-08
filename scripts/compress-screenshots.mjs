#!/usr/bin/env node
/**
 * Compresses Playwright visual regression PNG baselines under `e2e/__screenshots__/`
 * so committed baseline screenshots stay small without bloating git history (#2606).
 *
 * Uses sharp's maximum PNG compression (`compressionLevel: 9`, `adaptiveFiltering: true`,
 * `palette: true` with 256 colors and `effort: 10`), only overwriting a file when the
 * compressed output is strictly smaller than the input.
 */

import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import sharp from "sharp";

const DEFAULT_SCREENSHOTS_DIR = path.resolve(process.cwd(), "e2e/__screenshots__");

export async function collectPngFiles(dir) {
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch (err) {
    if (err && typeof err === "object" && "code" in err && err.code === "ENOENT") {
      return [];
    }
    throw err;
  }

  const files = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectPngFiles(fullPath)));
    } else if (entry.isFile() && entry.name.toLowerCase().endsWith(".png")) {
      files.push(fullPath);
    }
  }
  return files.sort();
}

export async function compressPngBuffer(inputBuffer) {
  return sharp(inputBuffer)
    .png({
      compressionLevel: 9,
      adaptiveFiltering: true,
      palette: true,
      quality: 90,
      effort: 10,
    })
    .toBuffer();
}

export async function compressScreenshots(targetDir = DEFAULT_SCREENSHOTS_DIR) {
  const files = await collectPngFiles(targetDir);
  if (files.length === 0) {
    return { files: [], totalBefore: 0, totalAfter: 0, savedBytes: 0 };
  }

  let totalBefore = 0;
  let totalAfter = 0;
  const results = [];

  for (const filePath of files) {
    const original = await fs.readFile(filePath);
    const compressed = await compressPngBuffer(original);
    const beforeBytes = original.length;
    totalBefore += beforeBytes;

    if (compressed.length < beforeBytes) {
      await fs.writeFile(filePath, compressed);
      totalAfter += compressed.length;
      results.push({
        file: path.relative(process.cwd(), filePath),
        beforeBytes,
        afterBytes: compressed.length,
        updated: true,
      });
    } else {
      totalAfter += beforeBytes;
      results.push({
        file: path.relative(process.cwd(), filePath),
        beforeBytes,
        afterBytes: beforeBytes,
        updated: false,
      });
    }
  }

  return {
    files: results,
    totalBefore,
    totalAfter,
    savedBytes: Math.max(0, totalBefore - totalAfter),
  };
}

const isDirectRun =
  typeof process !== "undefined" &&
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

async function main() {
  const customDir = process.argv[2]
    ? path.resolve(process.cwd(), process.argv[2])
    : DEFAULT_SCREENSHOTS_DIR;
  const summary = await compressScreenshots(customDir);
  if (summary.files.length === 0) {
    console.log(`[compress-screenshots] No PNG files found in ${customDir}`);
    return;
  }
  for (const item of summary.files) {
    const pct =
      item.beforeBytes > 0
        ? (((item.beforeBytes - item.afterBytes) / item.beforeBytes) * 100).toFixed(1)
        : "0.0";
    console.log(
      `[compress-screenshots] ${item.file}: ${item.beforeBytes}B -> ${item.afterBytes}B (${pct}% saved${item.updated ? "" : ", kept original"})`,
    );
  }
  const totalPct =
    summary.totalBefore > 0 ? ((summary.savedBytes / summary.totalBefore) * 100).toFixed(1) : "0.0";
  console.log(
    `[compress-screenshots] Total: ${summary.totalBefore}B -> ${summary.totalAfter}B (saved ${summary.savedBytes}B / ${totalPct}%)`,
  );
}

if (isDirectRun) {
  main().catch((err) => {
    console.error("[compress-screenshots] Failed:", err);
    process.exit(1);
  });
}
