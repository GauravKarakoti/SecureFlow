import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  normalizeDiff,
  normalizeHunk,
  computeScanCacheHash,
  computeHunkCacheHash,
  scanCacheKey,
  hunkCacheKey,
  getScanCacheTtlSeconds,
  getCachedScan,
  setCachedScan,
  getCachedHunk,
  setCachedHunk,
  invalidateScanCache,
  partitionFileChangesByHunkCache,
  assignFindingsToHunks,
  DEFAULT_SCAN_CACHE_TTL_SECONDS,
  scanDetectionConfig,
} from "./scan-cache";
import { splitPatchIntoHunks } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

describe("scan-cache", () => {
  const sampleFiles: FileChange[] = [
    {
      filename: "src/auth.ts",
      patch: "@@ -1,3 +1,4 @@\n const a = 1;\n+const token = 'xyz';\n const b = 2;",
    },
  ];

  const samplePolicies = [
    {
      id: "policy-1",
      name: "No hardcoded secrets",
      description: "Detect hardcoded secrets",
      severity: "CRITICAL",
    },
  ];

  const sampleFindings: ScanFinding[] = [
    {
      type: "Secret",
      severity: "CRITICAL",
      description: "Hardcoded token found",
      fileLocation: "src/auth.ts",
      codeSnippet: "const token = 'xyz';",
      lineStart: 2,
      lineEnd: 2,
    },
  ];

  describe("normalizeDiff & computeScanCacheHash", () => {
    it("invalidates findings when detection configuration or revision changes", () => {
      const base = { files: sampleFiles, activePolicies: samplePolicies };
      const hash = computeScanCacheHash({ ...base, detectionConfig: { model: "a" } });
      expect(computeScanCacheHash({ ...base, detectionConfig: { model: "b" } })).not.toBe(hash);
      expect(
        computeScanCacheHash({
          ...base,
          detectionConfig: { model: "a" },
          detectorRevision: "next",
        }),
      ).not.toBe(hash);
    });

    it("canonicalizes nested configuration keys without changing rule precedence", () => {
      const base = { files: sampleFiles, activePolicies: samplePolicies };
      expect(computeScanCacheHash({ ...base, detectionConfig: { a: 1, b: { x: 2, y: 3 } } })).toBe(
        computeScanCacheHash({ ...base, detectionConfig: { b: { y: 3, x: 2 }, a: 1 } }),
      );
      expect(computeScanCacheHash({ ...base, detectionConfig: { rules: [1, 2] } })).not.toBe(
        computeScanCacheHash({ ...base, detectionConfig: { rules: [2, 1] } }),
      );
    });

    it("includes model and environment-resolved limits but excludes publication settings", () => {
      const before = scanDetectionConfig();
      vi.stubEnv("AI_MODEL", "changed-model");
      expect(scanDetectionConfig()).not.toEqual(before);
      vi.unstubAllEnvs();
      expect(scanDetectionConfig({ minCommentConfidence: "HIGH" })).toEqual(scanDetectionConfig());
      expect(scanDetectionConfig({ contextLines: 0 })).not.toEqual(scanDetectionConfig());
    });
    it("produces identical hashes for identical diffs regardless of file order", () => {
      const filesA: FileChange[] = [
        { filename: "a.ts", patch: "@@ -1,1 +1,2 @@\n+const a = 1;" },
        { filename: "b.ts", patch: "@@ -1,1 +1,2 @@\n+const b = 2;" },
      ];
      const filesB: FileChange[] = [
        { filename: "b.ts", patch: "@@ -1,1 +1,2 @@\n+const b = 2;" },
        { filename: "a.ts", patch: "@@ -1,1 +1,2 @@\n+const a = 1;" },
      ];

      const hashA = computeScanCacheHash({ files: filesA, activePolicies: samplePolicies });
      const hashB = computeScanCacheHash({ files: filesB, activePolicies: samplePolicies });
      expect(hashA).toBe(hashB);
    });

    it("produces a different hash when diff changes", () => {
      const filesA: FileChange[] = [{ filename: "a.ts", patch: "@@ -1,1 +1,2 @@\n+const a = 1;" }];
      const filesB: FileChange[] = [{ filename: "a.ts", patch: "@@ -1,1 +1,2 @@\n+const a = 2;" }];

      const hashA = computeScanCacheHash({ files: filesA, activePolicies: samplePolicies });
      const hashB = computeScanCacheHash({ files: filesB, activePolicies: samplePolicies });
      expect(hashA).not.toBe(hashB);
    });

    it("produces a different hash when active policies change", () => {
      const hash1 = computeScanCacheHash({
        files: sampleFiles,
        activePolicies: samplePolicies,
      });

      const hash2 = computeScanCacheHash({
        files: sampleFiles,
        activePolicies: [
          ...samplePolicies,
          { id: "policy-2", description: "Flag dangerous eval", severity: "HIGH" },
        ],
      });

      expect(hash1).not.toBe(hash2);
    });

    it("produces a different hash when policy version changes", () => {
      const hash1 = computeScanCacheHash({
        files: sampleFiles,
        activePolicies: samplePolicies,
        policyVersion: "1",
      });

      const hash2 = computeScanCacheHash({
        files: sampleFiles,
        activePolicies: samplePolicies,
        policyVersion: "2",
      });

      expect(hash1).not.toBe(hash2);
    });

    it("ignores disabled policy edits while invalidating when a policy is enabled/disabled (#2731)", () => {
      const enabledOnly = computeScanCacheHash({
        files: sampleFiles,
        activePolicies: [{ id: "p1", description: "Flag secrets", isActive: true }],
      });
      const withDisabled = computeScanCacheHash({
        files: sampleFiles,
        activePolicies: [
          { id: "p1", description: "Flag secrets", isActive: true },
          { id: "p2", description: "Disabled draft policy", isActive: false },
        ],
      });
      const withEditedDisabled = computeScanCacheHash({
        files: sampleFiles,
        activePolicies: [
          { id: "p1", description: "Flag secrets", isActive: true },
          { id: "p2", description: "Edited disabled draft policy", isActive: false },
        ],
      });
      const withEnabledSecond = computeScanCacheHash({
        files: sampleFiles,
        activePolicies: [
          { id: "p1", description: "Flag secrets", isActive: true },
          { id: "p2", description: "Disabled draft policy", isActive: true },
        ],
      });

      expect(enabledOnly).toBe(withDisabled);
      expect(withDisabled).toBe(withEditedDisabled);
      expect(withEnabledSecond).not.toBe(enabledOnly);
    });
  });

  describe("getScanCacheTtlSeconds", () => {
    it("returns default TTL when env var is unset", () => {
      expect(getScanCacheTtlSeconds({})).toBe(DEFAULT_SCAN_CACHE_TTL_SECONDS);
    });

    it("reads custom TTL from SCAN_CACHE_TTL_SECONDS", () => {
      expect(getScanCacheTtlSeconds({ SCAN_CACHE_TTL_SECONDS: "3600" })).toBe(3600);
    });

    it("falls back to default on invalid non-numeric TTL", () => {
      expect(getScanCacheTtlSeconds({ SCAN_CACHE_TTL_SECONDS: "invalid" })).toBe(
        DEFAULT_SCAN_CACHE_TTL_SECONDS,
      );
      expect(getScanCacheTtlSeconds({ SCAN_CACHE_TTL_SECONDS: "-10" })).toBe(
        DEFAULT_SCAN_CACHE_TTL_SECONDS,
      );
    });
  });

  describe("cache get, set, hit, miss and invalidation", () => {
    let mockRedis: any;
    let mockDb: any;
    let redisStorage: Map<string, string>;
    let dbStorage: Map<string, any>;

    beforeEach(() => {
      redisStorage = new Map();
      dbStorage = new Map();

      mockRedis = {
        get: vi.fn(async (key: string) => redisStorage.get(key) || null),
        set: vi.fn(async (key: string, val: string) => {
          redisStorage.set(key, val);
          return "OK";
        }),
        del: vi.fn(async (...keys: string[]) => {
          keys.forEach((k) => redisStorage.delete(k));
          return keys.length;
        }),
        keys: vi.fn(async (pattern: string) => Array.from(redisStorage.keys())),
      };

      mockDb = {
        scanCache: {
          findUnique: vi.fn(async ({ where }: any) => dbStorage.get(where.cacheKey) || null),
          upsert: vi.fn(async ({ where, create, update }: any) => {
            const existing = dbStorage.get(where.cacheKey);
            const val = existing ? { ...existing, ...update } : { ...create, id: "cache-1" };
            dbStorage.set(where.cacheKey, val);
            return val;
          }),
          delete: vi.fn(async ({ where }: any) => {
            dbStorage.delete(where.cacheKey);
            return true;
          }),
          deleteMany: vi.fn(async ({ where }: any = {}) => {
            if (where?.cacheKey) {
              dbStorage.delete(where.cacheKey);
            } else {
              dbStorage.clear();
            }
            return { count: 1 };
          }),
          update: vi.fn(async () => ({})),
        },
      };
    });

    it.each([
      [null],
      [42],
      [{ ...sampleFindings[0], severity: "UNKNOWN" }],
      [{ ...sampleFindings[0], lineStart: -1 }],
      [{ ...sampleFindings[0], codeSnippet: null }],
      [{ ...sampleFindings[0], confidence: "certain" }],
    ])("rejects malformed cache entries and falls back consistently %j", async (...entries) => {
      const key = "malformed";
      redisStorage.set(key, JSON.stringify({ findings: entries }));
      dbStorage.set(key, {
        findingsJson: JSON.stringify(sampleFindings),
        expiresAt: new Date(Date.now() + 60000),
      });
      expect(await getCachedScan(key, { redisClient: mockRedis, db: mockDb })).toEqual(
        sampleFindings,
      );
      mockDb.scanCache.update.mockClear();
      dbStorage.set(key, {
        findingsJson: JSON.stringify(entries),
        expiresAt: new Date(Date.now() + 60000),
      });
      expect(await getCachedScan(key, { redisClient: mockRedis, db: mockDb })).toBeNull();
      expect(mockDb.scanCache.update).not.toHaveBeenCalled();
    });

    it("preserves legacy Redis arrays and valid empty cache hits", async () => {
      redisStorage.set("legacy", JSON.stringify(sampleFindings));
      expect(await getCachedScan("legacy", { redisClient: mockRedis, db: mockDb })).toEqual(
        sampleFindings,
      );
      redisStorage.set("empty", "[]");
      expect(await getCachedScan("empty", { redisClient: mockRedis, db: mockDb })).toEqual([]);
      expect(mockDb.scanCache.findUnique).not.toHaveBeenCalled();
    });
    it("preserves a refresh that wins the race with expired snapshot cleanup", async () => {
      const key = "refresh-race";
      const expiredAt = new Date(Date.now() - 1000);
      dbStorage.set(key, { id: "old", findingsJson: "[]", expiresAt: expiredAt });
      let cleanup!: () => void;
      mockDb.scanCache.deleteMany.mockImplementation(
        ({ where }: any) =>
          new Promise((resolve) => {
            cleanup = () => {
              const current = dbStorage.get(where.cacheKey);
              if (
                current?.id === where.id &&
                current?.expiresAt.getTime() === where.expiresAt.getTime()
              )
                dbStorage.delete(where.cacheKey);
              resolve({ count: 0 });
            };
          }),
      );
      expect(await getCachedScan(key, { redisClient: null as any, db: mockDb })).toBeNull();
      await setCachedScan(key, sampleFindings, 3600, { redisClient: null as any, db: mockDb });
      cleanup();
      expect(await getCachedScan(key, { redisClient: null as any, db: mockDb })).toEqual(
        sampleFindings,
      );
    });

    it("treats cleanup rejection as a nonfatal miss", async () => {
      dbStorage.set("expired", { id: "old", findingsJson: "[]", expiresAt: new Date(0) });
      mockDb.scanCache.deleteMany.mockRejectedValueOnce(new Error("database offline"));
      expect(await getCachedScan("expired", { redisClient: null as any, db: mockDb })).toBeNull();
    });
    it("returns null on cache miss", async () => {
      const key = scanCacheKey("non-existent-hash");
      const result = await getCachedScan(key, { redisClient: mockRedis, db: mockDb });
      expect(result).toBeNull();
      expect(mockRedis.get).toHaveBeenCalledWith(key);
      expect(mockDb.scanCache.findUnique).toHaveBeenCalledWith({
        where: { cacheKey: key },
        select: expect.any(Object),
      });
    });

    it("stores and retrieves scan findings on cache hit from Redis", async () => {
      const key = scanCacheKey("hash-123");
      await setCachedScan(key, sampleFindings, 3600, {
        redisClient: mockRedis,
        db: mockDb,
      });

      expect(mockRedis.set).toHaveBeenCalled();
      expect(mockDb.scanCache.upsert).toHaveBeenCalled();

      const result = await getCachedScan(key, { redisClient: mockRedis, db: mockDb });
      expect(result).toEqual(sampleFindings);
      // Because Redis succeeded, DB wasn't needed for the read
      expect(mockDb.scanCache.findUnique).not.toHaveBeenCalled();
    });

    it("falls back to Prisma ScanCache when Redis is unavailable or misses", async () => {
      const key = scanCacheKey("hash-456");
      // Populate Prisma directly
      dbStorage.set(key, {
        id: "c-1",
        cacheKey: key,
        findingsJson: JSON.stringify(sampleFindings),
        expiresAt: new Date(Date.now() + 60000),
      });

      // Redis returns null
      const result = await getCachedScan(key, { redisClient: null as any, db: mockDb });
      expect(result).toEqual(sampleFindings);
      expect(mockDb.scanCache.findUnique).toHaveBeenCalledWith({
        where: { cacheKey: key },
        select: expect.any(Object),
      });
    });

    it("does not return expired cache entries from Prisma", async () => {
      const key = scanCacheKey("hash-expired");
      dbStorage.set(key, {
        id: "c-expired",
        cacheKey: key,
        findingsJson: JSON.stringify(sampleFindings),
        expiresAt: new Date(Date.now() - 5000), // expired 5 seconds ago
      });

      const result = await getCachedScan(key, { redisClient: null as any, db: mockDb });
      expect(result).toBeNull();
      expect(mockDb.scanCache.deleteMany).toHaveBeenCalledWith({
        where: { id: "c-expired", cacheKey: key, expiresAt: expect.any(Date) },
      });
    });

    it("invalidates cache entries on demand", async () => {
      const key = scanCacheKey("hash-to-delete");
      await setCachedScan(key, sampleFindings, 3600, {
        redisClient: mockRedis,
        db: mockDb,
      });

      await invalidateScanCache(key, { redisClient: mockRedis, db: mockDb });
      const after = await getCachedScan(key, { redisClient: mockRedis, db: mockDb });
      expect(after).toBeNull();
    });

    it("invalidates hunk cache hashes when scanner prompt version or policy changes (#2368)", () => {
      const hunk = splitPatchIntoHunks("@@ -1,2 +1,3 @@\n const a = 1;\n+const b = 2;")[0];
      const baseHash = computeHunkCacheHash({
        filename: "src/app.ts",
        hunk,
        activePolicies: samplePolicies,
        policyVersion: "1",
        promptVersion: "v1",
      });
      const promptChanged = computeHunkCacheHash({
        filename: "src/app.ts",
        hunk,
        activePolicies: samplePolicies,
        policyVersion: "1",
        promptVersion: "v2",
      });
      const policyChanged = computeHunkCacheHash({
        filename: "src/app.ts",
        hunk,
        activePolicies: [...samplePolicies, { id: "p2", description: "Flag SSRF" }],
        policyVersion: "1",
        promptVersion: "v1",
      });

      expect(promptChanged).not.toBe(baseHash);
      expect(policyChanged).not.toBe(baseHash);
      expect(normalizeHunk("src/app.ts", hunk)).toContain("const b = 2;");
    });

    it("partitions PR files by cached hunk results including clean empty hunks (#2368)", async () => {
      const files: FileChange[] = [
        {
          filename: "src/unchanged.ts",
          patch: "@@ -1,2 +1,3 @@\n const clean = 1;\n+const ok = true;",
        },
        {
          filename: "src/modified.ts",
          patch: [
            "@@ -1,2 +1,3 @@",
            " const first = 1;",
            "+const oldHunk = 2;",
            "@@ -20,2 +21,3 @@",
            " const second = 1;",
            "+const changedHunk = process.env.SECRET;",
          ].join("\n"),
        },
      ];

      // Seed cache for unchanged file (clean empty []) and modified.ts hunk #0 (1 finding)
      const unchangedHunk = splitPatchIntoHunks(files[0].patch)[0];
      const modHunk0 = splitPatchIntoHunks(files[1].patch)[0];

      const unchangedHash = computeHunkCacheHash({
        filename: "src/unchanged.ts",
        hunk: unchangedHunk,
        activePolicies: samplePolicies,
        policyVersion: "1",
      });
      const modHunk0Hash = computeHunkCacheHash({
        filename: "src/modified.ts",
        hunk: modHunk0,
        activePolicies: samplePolicies,
        policyVersion: "1",
      });

      await setCachedHunk(hunkCacheKey(unchangedHash), [], 3600, {
        redisClient: mockRedis,
        db: mockDb,
      });
      await setCachedHunk(
        hunkCacheKey(modHunk0Hash),
        [
          {
            type: "Vulnerability",
            severity: "HIGH",
            description: "Existing finding in hunk 0",
            fileLocation: "src/modified.ts",
            codeSnippet: "const oldHunk = 2;",
            lineStart: 2,
          },
        ],
        3600,
        { redisClient: mockRedis, db: mockDb },
      );

      const partitioned = await partitionFileChangesByHunkCache(
        {
          files,
          activePolicies: samplePolicies,
          policyVersion: "1",
        },
        { redisClient: mockRedis, db: mockDb },
      );

      expect(partitioned.totalHunks).toBe(3);
      expect(partitioned.cachedHunks).toBe(2);
      expect(partitioned.scannedHunks).toBe(1);
      expect(partitioned.cachedFiles).toEqual(["src/unchanged.ts"]);
      expect(partitioned.uncachedFiles).toHaveLength(1);
      expect(partitioned.uncachedFiles[0].filename).toBe("src/modified.ts");
      expect(partitioned.uncachedFiles[0].patch).toContain("changedHunk");
      expect(partitioned.uncachedFiles[0].patch).not.toContain("oldHunk");
      expect(partitioned.cachedFindings).toHaveLength(1);
      expect(partitioned.hunkHashes).toHaveLength(3);
    });

    it("attributes newly scanned findings to their matching uncached hunk (#2368)", () => {
      const hunks = splitPatchIntoHunks(
        [
          "@@ -1,2 +1,3 @@",
          " const a = 1;",
          "+const b = 2;",
          "@@ -50,2 +51,3 @@",
          " const x = 1;",
          "+const y = 2;",
        ].join("\n"),
      );
      const attributed = assignFindingsToHunks(
        [
          {
            type: "Secret",
            severity: "HIGH",
            description: "Line 52 finding",
            fileLocation: "a.ts",
            codeSnippet: "const y = 2;",
            lineStart: 52,
          },
        ],
        hunks,
      );

      expect(attributed.get(0)).toEqual([]);
      expect(attributed.get(1)).toHaveLength(1);
      expect(attributed.get(1)![0].lineStart).toBe(52);
    });
  });
});
