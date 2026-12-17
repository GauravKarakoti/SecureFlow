import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { decodeTextBuffer } from "./encoding.js";
import { scanFile } from "./scanner.js";
import { WorkerPool, scanFilesInPool } from "./worker-pool.js";

const FAKE_GH = "ghp_" + "9876543210abcdef9876543210abcdef9876";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("CLI UTF-16 & BOM decoding (#2850)", () => {
  it("decodes UTF-16LE/BE and UTF-8 BOM files on disk, preserves line numbers, and skips binary files", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-encoding-"));
    tempDirs.push(tmpDir);

    const sourceBody = ["const appName = 'demo';", `const token = "${FAKE_GH}";`].join("\n");

    const utf16LePath = path.join(tmpDir, "le-bom.ts");
    fs.writeFileSync(
      utf16LePath,
      Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(sourceBody, "utf16le")]),
    );

    const utf16BeNoBom = Buffer.from(sourceBody, "utf16le");
    utf16BeNoBom.swap16();
    const utf16BePath = path.join(tmpDir, "be-nobom.ts");
    fs.writeFileSync(utf16BePath, utf16BeNoBom);

    const utf8BomPath = path.join(tmpDir, "utf8-bom.ts");
    fs.writeFileSync(
      utf8BomPath,
      Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(sourceBody, "utf8")]),
    );

    const binaryPath = path.join(tmpDir, "blob.dat");
    fs.writeFileSync(binaryPath, Buffer.from([0x00, 0x01, 0x02, 0xff, 0x00, 0x00, 0x7f, 0x45]));

    expect(decodeTextBuffer(fs.readFileSync(utf16BePath)).encoding).toBe("utf-16be");
    expect(decodeTextBuffer(fs.readFileSync(binaryPath)).isBinary).toBe(true);

    // Worker pool directory scan reads buffers from disk, decodes UTF-16/BOM, and skips binaries
    const pool = new WorkerPool({ inProcess: true, concurrency: 2 });
    const poolResult = await (async () => {
      try {
        return await scanFilesInPool(["le-bom.ts", "be-nobom.ts", "utf8-bom.ts", "blob.dat"], {
          pool,
          isDirMode: true,
          isSinceMode: false,
          repoRoot: tmpDir,
          maxFileSizeBytes: 512 * 1024,
          customIgnores: [],
          noCache: true,
          optionsOrCustomRules: {},
        });
      } finally {
        await pool.terminate();
      }
    })();

    const byPath = new Map(poolResult.fileResults.map((r) => [r.path, r]));

    expect(byPath.get("le-bom.ts")?.violations.some((v) => v.line === 2)).toBe(true);
    expect(byPath.get("be-nobom.ts")?.violations.some((v) => v.line === 2)).toBe(true);
    expect(byPath.get("utf8-bom.ts")?.violations.some((v) => v.line === 2)).toBe(true);
    expect(byPath.get("blob.dat")?.skipped).toBe("binary content");
    expect(byPath.get("blob.dat")?.violations).toEqual([]);

    // Direct scanFile strips leading UTF-8 BOM on line 1 without shifting line 1
    const bomLine1 = scanFile("bom-line1.ts", `\uFEFFconst api_key = "${FAKE_GH}";`);
    expect(bomLine1.violations.some((v) => v.line === 1)).toBe(true);
  });
});
