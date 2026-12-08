import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import sharp from "sharp";
import { afterEach, describe, expect, it } from "vitest";
import {
  collectPngFiles,
  compressPngBuffer,
  compressScreenshots,
} from "./compress-screenshots.mjs";

const tempDirs: string[] = [];

async function makeTempDir() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "secureflow-compress-"));
  tempDirs.push(dir);
  return dir;
}

describe("compress-screenshots (#2606)", () => {
  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it("compresses uncompressed PNG buffers cleanly", async () => {
    const rawUncompressed = await sharp({
      create: {
        width: 320,
        height: 200,
        channels: 4,
        background: { r: 20, g: 24, b: 38, alpha: 1 },
      },
    })
      .png({ compressionLevel: 0 })
      .toBuffer();

    const compressed = await compressPngBuffer(rawUncompressed);
    expect(compressed.length).toBeLessThan(rawUncompressed.length);

    const metadata = await sharp(compressed).metadata();
    expect(metadata.format).toBe("png");
    expect(metadata.width).toBe(320);
    expect(metadata.height).toBe(200);
  });

  it("shrinks PNG files in target directory and ignores non-PNG files", async () => {
    const dir = await makeTempDir();
    const pngPath = path.join(dir, "mission-control-dark.png");
    const txtPath = path.join(dir, "notes.txt");

    const rawPng = await sharp({
      create: {
        width: 400,
        height: 240,
        channels: 3,
        background: { r: 15, g: 23, b: 42 },
      },
    })
      .png({ compressionLevel: 0 })
      .toBuffer();

    await fs.writeFile(pngPath, rawPng);
    await fs.writeFile(txtPath, "keep-me");

    const found = await collectPngFiles(dir);
    expect(found).toEqual([pngPath]);

    const summary = await compressScreenshots(dir);
    expect(summary.files).toHaveLength(1);
    expect(summary.totalBefore).toBe(rawPng.length);
    expect(summary.totalAfter).toBeLessThan(rawPng.length);
    expect(summary.savedBytes).toBeGreaterThan(0);
    expect(await fs.readFile(txtPath, "utf8")).toBe("keep-me");
  });
});
