import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawn } from "node:child_process";
import {
  acquireCacheLock,
  releaseCacheLock,
  computeContentHash,
  computeEntryChecksum,
  getCacheEntry,
  setCacheEntry,
  scanFileWithCache,
  reapOrphanedTempFiles,
  clearCache,
  type CacheEntry,
} from "./cache.js";
import { scanFilesInPool } from "./worker-pool.js";
import { validateCustomRule } from "./custom-rules.js";
import { compileIgnorePatterns, DEFAULT_IGNORE_PATTERNS } from "./ignore.js";
import type { FileScanResult } from "./scanner.js";

function makeScanResult(filePath: string, lineCount = 1): FileScanResult {
  return {
    path: filePath,
    violations: Array.from({ length: lineCount }, (_, idx) => ({
      ruleId: "SF-TEST-001",
      severity: "MEDIUM",
      line: idx + 1,
      text: "const x = 1;",
      reason: "Test finding",
    })),
  };
}

describe("CLI Scan Cache Atomic Write, Locking & Checksum Integrity (#2070)", () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-cache-concurrency-"));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it("writes checksummed cache entries atomically and leaves no leftover temp or lock files", () => {
    const content = "export const secret = 'hello';";
    const hash = computeContentHash(content);
    const result = makeScanResult("src/a.ts");

    setCacheEntry({
      filePath: "src/a.ts",
      content,
      result,
      cacheDir: tempDir,
    });

    const files = fs.readdirSync(tempDir);
    expect(files).toEqual([`${hash}.json`]);

    const raw = JSON.parse(
      fs.readFileSync(path.join(tempDir, `${hash}.json`), "utf-8"),
    ) as CacheEntry;
    expect(raw.checksum).toBeDefined();
    expect(raw.checksum).toBe(computeEntryChecksum(raw));

    const fetched = getCacheEntry({ content, cacheDir: tempDir });
    expect(fetched).not.toBeNull();
    expect(fetched?.contentHash).toBe(hash);
    expect(fetched?.checksum).toBe(raw.checksum);
  });

  it("detects and discards cache entries with corrupted or tampered payload checksums", () => {
    const content = "export const api = 'test';";
    const hash = computeContentHash(content);
    const result = makeScanResult("src/corrupt.ts");

    setCacheEntry({
      filePath: "src/corrupt.ts",
      content,
      result,
      cacheDir: tempDir,
    });

    const cacheFile = path.join(tempDir, `${hash}.json`);
    const parsed = JSON.parse(fs.readFileSync(cacheFile, "utf-8")) as CacheEntry;
    // Tamper with payload without updating checksum (simulating bitrot or partial write)
    parsed.result.violations.push({
      line: 99,
      text: "console.log(secret)",
      reason: "tampered",
      severity: "HIGH",
    });
    fs.writeFileSync(cacheFile, JSON.stringify(parsed, null, 2), "utf-8");

    const fetched = getCacheEntry({ content, cacheDir: tempDir });
    expect(fetched).toBeNull();
    // Corrupted cache entry should be automatically cleaned up
    expect(fs.existsSync(cacheFile)).toBe(false);
  });

  it("acquires and releases cooperative lockfiles exclusively", () => {
    const hash = "abc123def456";
    const acquired1 = acquireCacheLock(tempDir, hash, { timeoutMs: 200 });
    expect(acquired1).toBe(true);
    expect(fs.existsSync(path.join(tempDir, `.lock_${hash}`))).toBe(true);

    // Second acquisition while lock is active should time out
    const acquired2 = acquireCacheLock(tempDir, hash, { timeoutMs: 120, staleLockMs: 10000 });
    expect(acquired2).toBe(false);

    releaseCacheLock(tempDir, hash);
    expect(fs.existsSync(path.join(tempDir, `.lock_${hash}`))).toBe(false);

    // Subsequent acquisition succeeds after release
    const acquired3 = acquireCacheLock(tempDir, hash, { timeoutMs: 200 });
    expect(acquired3).toBe(true);
    releaseCacheLock(tempDir, hash);
  });

  it("automatically reclaims stale lockfiles exceeding staleLockMs", () => {
    const hash = "stalehash999";
    const lockPath = path.join(tempDir, `.lock_${hash}`);
    const oldTimestamp = Date.now() - 15000;
    fs.writeFileSync(lockPath, JSON.stringify({ pid: 999999, acquiredAt: oldTimestamp }), "utf-8");
    const oldSec = new Date(oldTimestamp);
    fs.utimesSync(lockPath, oldSec, oldSec);

    const acquired = acquireCacheLock(tempDir, hash, {
      timeoutMs: 300,
      staleLockMs: 5000,
    });
    expect(acquired).toBe(true);

    const lockMeta = JSON.parse(fs.readFileSync(lockPath, "utf-8")) as { pid: number };
    expect(lockMeta.pid).toBe(process.pid);
    releaseCacheLock(tempDir, hash);
  });

  it("reaps orphaned .tmp_* and stale .lock_* files during maintenance", () => {
    const oldTmp = path.join(tempDir, "hash1.json.tmp_123_1000_abcd");
    const freshTmp = path.join(tempDir, "hash2.json.tmp_124_2000_efgh");
    const oldLock = path.join(tempDir, ".lock_deadproc");

    fs.writeFileSync(oldTmp, "partial", "utf-8");
    fs.writeFileSync(freshTmp, "active", "utf-8");
    fs.writeFileSync(oldLock, "{}", "utf-8");

    const staleDate = new Date(Date.now() - 120_000);
    fs.utimesSync(oldTmp, staleDate, staleDate);
    fs.utimesSync(oldLock, staleDate, staleDate);

    const reaped = reapOrphanedTempFiles(tempDir, 60_000);
    expect(reaped).toBe(2);
    expect(fs.existsSync(oldTmp)).toBe(false);
    expect(fs.existsSync(oldLock)).toBe(false);
    expect(fs.existsSync(freshTmp)).toBe(true);

    const cleared = clearCache(tempDir);
    expect(cleared.cleared).toBe(true);
    expect(fs.existsSync(freshTmp)).toBe(false);
  });

  it("survives concurrent multi-process writes to the same cache key without corruption", async () => {
    const content = "export function concurrentTarget() { return 42; }";
    const hash = computeContentHash(content);
    const cacheTsPath = path.resolve(import.meta.dirname, "cache.ts");

    // Spawn 5 parallel worker processes writing the exact same cache key concurrently
    const workerScript = `
      import { setCacheEntry } from ${JSON.stringify(new URL("./cache.ts", import.meta.url).href)};
      const workerId = process.argv[2];
      const cacheDir = process.argv[3];
      const content = ${JSON.stringify(content)};
      for (let i = 0; i < 5; i++) {
        setCacheEntry({
          filePath: "src/concurrent.ts",
          content,
          cacheDir,
          result: {
            path: "src/concurrent.ts",
            violations: [
              {
                line: Number(workerId) * 10 + i + 1,
                text: "const v = 1;",
                reason: "concurrent test",
                severity: "LOW",
              },
            ],
          },
        });
      }
    `;
    expect(fs.existsSync(cacheTsPath)).toBe(true);

    const workerScriptFile = path.join(os.tmpdir(), `sf-cache-worker-${Date.now()}.mts`);
    fs.writeFileSync(workerScriptFile, workerScript, "utf-8");
    const tsxCli = path.resolve(import.meta.dirname, "../../../node_modules/tsx/dist/cli.mjs");
    const workerCount = 5;

    try {
      await Promise.all(
        Array.from({ length: workerCount }, (_, idx) => {
          return new Promise<void>((resolve, reject) => {
            const child = spawn(
              process.execPath,
              [tsxCli, workerScriptFile, String(idx), tempDir],
              { stdio: "pipe" },
            );
            let stderr = "";
            child.stderr?.on("data", (chunk) => {
              stderr += chunk.toString();
            });
            child.on("error", reject);
            child.on("close", (code) => {
              if (code !== 0) {
                reject(new Error(`Worker ${idx} exited with code ${code}: ${stderr}`));
              } else {
                resolve();
              }
            });
          });
        }),
      );
    } finally {
      fs.rmSync(workerScriptFile, { force: true });
    }

    const cacheFile = path.join(tempDir, `${hash}.json`);
    expect(fs.existsSync(cacheFile)).toBe(true);

    // Final file must be valid JSON with intact SHA-256 checksum
    const entry = getCacheEntry({ content, cacheDir: tempDir });
    expect(entry).not.toBeNull();
    expect(entry?.contentHash).toBe(hash);
    expect(entry?.checksum).toBe(computeEntryChecksum(entry!));

    // No orphaned lockfiles or temp files remain
    const remaining = fs.readdirSync(tempDir);
    expect(remaining).toEqual([`${hash}.json`]);
  }, 30_000);

  describe("Concurrency, suppression expiration, and config isolation (#2452)", () => {
    it("prevents an overrun worker from releasing a lock reclaimed by another owner", () => {
      const hash = "lock_ownership_test";
      const lockPath = path.join(tempDir, `.lock_${hash}`);

      expect(acquireCacheLock(tempDir, hash)).toBe(true);
      // Simulate stale reclamation + new owner writing a different lock token
      fs.writeFileSync(
        lockPath,
        JSON.stringify({
          pid: 999999,
          acquiredAt: Date.now(),
          token: "new-owner-token",
        }),
        "utf-8",
      );

      releaseCacheLock(tempDir, hash);
      expect(fs.existsSync(lockPath)).toBe(true);

      const lockData = JSON.parse(fs.readFileSync(lockPath, "utf-8")) as { token?: string };
      expect(lockData.token).toBe("new-owner-token");
    });

    it("retries transient EBUSY reads without deleting a valid cache file", () => {
      const content = "export const ok = 1;\n";
      const hash = computeContentHash(content);
      setCacheEntry({
        filePath: "src/ok.ts",
        content,
        cacheDir: tempDir,
        result: makeScanResult("src/ok.ts", 1),
      });
      const cacheFile = path.join(tempDir, `${hash}.json`);

      const realReadFileSync = fs.readFileSync;
      let transientAttempts = 0;
      const readSpy = vi.spyOn(fs, "readFileSync").mockImplementation(((
        filePath: Parameters<typeof fs.readFileSync>[0],
        options?: Parameters<typeof fs.readFileSync>[1],
      ) => {
        if (String(filePath) === cacheFile && transientAttempts < 2) {
          transientAttempts++;
          const err = new Error("busy") as NodeJS.ErrnoException;
          err.code = "EBUSY";
          throw err;
        }
        return realReadFileSync(filePath as fs.PathOrFileDescriptor, options as never);
      }) as typeof fs.readFileSync);

      try {
        const hit = getCacheEntry({ content, cacheDir: tempDir });
        expect(hit).not.toBeNull();
        expect(transientAttempts).toBe(2);
        expect(fs.existsSync(cacheFile)).toBe(true);

        // If EBUSY persists past all retries, return null without deleting valid file
        transientAttempts = 0;
        readSpy.mockImplementation(((
          filePath: Parameters<typeof fs.readFileSync>[0],
          options?: Parameters<typeof fs.readFileSync>[1],
        ) => {
          if (String(filePath) === cacheFile) {
            const err = new Error("busy") as NodeJS.ErrnoException;
            err.code = "EBUSY";
            throw err;
          }
          return realReadFileSync(filePath as fs.PathOrFileDescriptor, options as never);
        }) as typeof fs.readFileSync);

        expect(getCacheEntry({ content, cacheDir: tempDir })).toBeNull();
        expect(fs.existsSync(cacheFile)).toBe(true);
      } finally {
        readSpy.mockRestore();
      }
    });

    it("invalidates cached scan results once an inline suppression expires", () => {
      const code = [
        "// secureflow-ignore[expires=2026-06-10]: temporary migration window",
        "console.log(process.env.AWS_SECRET_ACCESS_KEY);",
      ].join("\n");

      const first = scanFileWithCache("src/secret.ts", code, {
        cacheDir: tempDir,
        now: new Date("2026-06-05T12:00:00Z"),
      });
      expect(first.cached).toBe(false);
      expect(first.result.violations).toHaveLength(0);
      expect(first.result.suppressedViolations).toHaveLength(1);

      const second = scanFileWithCache("src/secret.ts", code, {
        cacheDir: tempDir,
        now: new Date("2026-06-09T12:00:00Z"),
      });
      expect(second.cached).toBe(true);
      expect(second.result.violations).toHaveLength(0);

      // Once expired, cache must miss and surface the active finding again
      const expired = scanFileWithCache("src/secret.ts", code, {
        cacheDir: tempDir,
        now: new Date("2026-06-15T12:00:00Z"),
      });
      expect(expired.cached).toBe(false);
      expect(expired.result.violations).toHaveLength(1);
    });

    it("prevents --ignore-suppressions and custom rule changes from returning stale cache", async () => {
      const suppressedCode = [
        "// secureflow-ignore: intentional test secret",
        "console.log(process.env.AWS_SECRET_ACCESS_KEY);",
      ].join("\n");
      const filePath = "src/suppressed.ts";

      const cachedNormal = scanFileWithCache(filePath, suppressedCode, { cacheDir: tempDir });
      expect(cachedNormal.cached).toBe(false);
      expect(cachedNormal.result.violations).toHaveLength(0);

      // Audit scan with ignoreSuppressions must NOT hit the clean normal cache
      const ignored = scanFileWithCache(filePath, suppressedCode, {
        cacheDir: tempDir,
        ignoreSuppressions: true,
      });
      expect(ignored.cached).toBe(false);
      expect(ignored.result.violations).toHaveLength(1);

      // Normal scan afterward must still respect the inline suppression (no leaked un-suppressed entry)
      const normalAfter = scanFileWithCache(filePath, suppressedCode, { cacheDir: tempDir });
      expect(normalAfter.cached).toBe(true);
      expect(normalAfter.result.violations).toHaveLength(0);

      // Parallel worker pool must also isolate custom rules and ignoreSuppressions
      const customCode = 'export const customMarker = "CUSTOM_LEAK_TOKEN_99";\n';
      const customFile = path.join(tempDir, "custom.ts");
      fs.writeFileSync(customFile, customCode, "utf-8");

      const baselinePool = await scanFilesInPool(["custom.ts"], {
        repoRoot: tempDir,
        isDirMode: true,
        customCacheDir: path.join(tempDir, "pool-cache"),
        concurrency: 2,
      });
      expect(baselinePool.violationCount).toBe(0);

      const compiledRuleValidation = validateCustomRule({
        id: "CUSTOM-MARKER-01",
        pattern: "CUSTOM_LEAK_TOKEN_\\d+",
        severity: "HIGH",
        message: "Custom marker leaked",
      });
      expect(compiledRuleValidation.valid).toBe(true);
      const compiledRules = [compiledRuleValidation.rule!];
      const defaultIgnores = compileIgnorePatterns([...DEFAULT_IGNORE_PATTERNS]);
      const customPool = await scanFilesInPool(["custom.ts"], {
        repoRoot: tempDir,
        isDirMode: true,
        customCacheDir: path.join(tempDir, "pool-cache"),
        customIgnores: defaultIgnores,
        optionsOrCustomRules: { customRules: compiledRules },
        concurrency: 2,
      });
      expect(customPool.cachedCount).toBe(0);
      expect(customPool.violationCount).toBe(1);
    });

    it("prevents concurrent normal and --ignore-suppressions worker pools from cross-contaminating cache", async () => {
      const poolCacheDir = path.join(tempDir, "concurrent-pool-cache");
      const targetFile = path.join(tempDir, "suppressed-concurrent.ts");
      const suppressedContent = [
        "// secureflow-ignore: acceptable test fixture",
        "console.log(process.env.AWS_SECRET_ACCESS_KEY);",
      ].join("\n");
      fs.writeFileSync(targetFile, suppressedContent, "utf-8");

      // Run normal pool and ignoreSuppressions pool concurrently on the same file and cache dir
      const [normalPool, ignoredPool] = await Promise.all([
        scanFilesInPool(["suppressed-concurrent.ts"], {
          repoRoot: tempDir,
          isDirMode: true,
          customCacheDir: poolCacheDir,
          concurrency: 2,
        }),
        scanFilesInPool(["suppressed-concurrent.ts"], {
          repoRoot: tempDir,
          isDirMode: true,
          customCacheDir: poolCacheDir,
          optionsOrCustomRules: { ignoreSuppressions: true },
          concurrency: 2,
        }),
      ]);

      expect(normalPool.violationCount).toBe(0);
      expect(ignoredPool.violationCount).toBe(1);

      // Persist newlyAnalyzed from normal run (as CLI does) and verify --ignore-suppressions never pollutes
      for (const item of normalPool.newlyAnalyzed) {
        setCacheEntry({
          filePath: item.filePath,
          content: item.content,
          result: item.result,
          cacheDir: poolCacheDir,
        });
      }
      // Explicitly verify attempting to write an ignoreSuppressions result is a no-op
      for (const item of ignoredPool.newlyAnalyzed) {
        setCacheEntry({
          filePath: item.filePath,
          content: item.content,
          result: item.result,
          cacheDir: poolCacheDir,
          ignoreSuppressions: true,
        });
      }

      const repeatNormal = await scanFilesInPool(["suppressed-concurrent.ts"], {
        repoRoot: tempDir,
        isDirMode: true,
        customCacheDir: poolCacheDir,
        concurrency: 2,
      });
      expect(repeatNormal.cachedCount).toBe(1);
      expect(repeatNormal.violationCount).toBe(0);

      const repeatIgnored = await scanFilesInPool(["suppressed-concurrent.ts"], {
        repoRoot: tempDir,
        isDirMode: true,
        customCacheDir: poolCacheDir,
        optionsOrCustomRules: { ignoreSuppressions: true },
        concurrency: 2,
      });
      expect(repeatIgnored.cachedCount).toBe(0);
      expect(repeatIgnored.violationCount).toBe(1);
    });
  });
});
