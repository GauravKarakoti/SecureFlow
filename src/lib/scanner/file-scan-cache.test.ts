import { beforeEach, describe, expect, it, vi } from "vitest";
import { mockCreate } from "../../../__mocks__/groq-sdk";
import * as patternRulesModule from "@/lib/rules/pattern-rules";
import { scanner, type FileChange, type ScanFinding } from "@/lib/armor/scanner";
import {
  computeFileContentHash,
  computeFileResultCacheKey,
  computeRulesetVersionHash,
  invalidateTenantFileScanCache,
  partitionFilesByContentCache,
  rehydrateCachedFileFindings,
  resolveCacheTenantId,
  sanitizeFindingsForFileCache,
  setCachedFileScanResult,
  getCachedFileScanResult,
  type FileScanCacheDeps,
} from "./file-scan-cache";

describe("Content-Addressed Per-File Scan Cache (#3275)", () => {
  let memoryStore: Map<string, { payload: string; tenantId: string; expiresAtMs: number }>;
  let currentTimeMs: number;
  let deps: FileScanCacheDeps;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.unstubAllEnvs();
    memoryStore = new Map();
    currentTimeMs = 1_700_000_000_000;
    deps = {
      memoryStore,
      now: () => currentTimeMs,
    };
  });

  describe("cache key composition and selective invalidation", () => {
    const fileA: FileChange = {
      filename: "src/auth.ts",
      content: "export const a = 1;\nexport function check() { return true; }\n",
      patch: "@@ -1,2 +1,2 @@\n+export const a = 1;\n export function check() { return true; }",
    };
    const fileB: FileChange = {
      filename: "src/util.ts",
      content: "export const b = 2;\n",
      patch: "@@ -1,1 +1,1 @@\n+export const b = 2;",
    };

    it("normalizes CRLF line endings identically and varies hash on content edits", () => {
      const unixHash = computeFileContentHash({
        filename: "src/a.ts",
        content: "const x = 1;\nconst y = 2;\n",
        patch: "",
      });
      const crlfHash = computeFileContentHash({
        filename: "src/a.ts",
        content: "const x = 1;\r\nconst y = 2;\r\n",
        patch: "",
      });
      const modifiedHash = computeFileContentHash({
        filename: "src/a.ts",
        content: "const x = 1;\nconst y = 3;\n",
        patch: "",
      });

      expect(unixHash).toBe(crlfHash);
      expect(modifiedHash).not.toBe(unixHash);
    });

    it("invalidates only affected files when ruleset, prompt version, or scoped policies change", () => {
      const basePolicy = [{ id: "pol-1", description: "Check auth", isActive: true }];
      const keyA1 = computeFileResultCacheKey({
        tenantId: "inst:42",
        file: fileA,
        rulesetVersion: "rules-v1",
        promptVersion: "2026-12-15.1",
        activePolicies: basePolicy,
      }).cacheKey;
      const keyB1 = computeFileResultCacheKey({
        tenantId: "inst:42",
        file: fileB,
        rulesetVersion: "rules-v1",
        promptVersion: "2026-12-15.1",
        activePolicies: basePolicy,
      }).cacheKey;

      // Updating a scoped policy only on src/auth.ts leaves src/util.ts cache key intact
      const keyAUpdatedPolicy = computeFileResultCacheKey({
        tenantId: "inst:42",
        file: fileA,
        rulesetVersion: "rules-v1",
        promptVersion: "2026-12-15.1",
        activePolicies: [
          ...basePolicy,
          { id: "pol-auth-only", description: "Strict auth", severity: "CRITICAL" },
        ],
      }).cacheKey;
      const keyBUnchanged = computeFileResultCacheKey({
        tenantId: "inst:42",
        file: fileB,
        rulesetVersion: "rules-v1",
        promptVersion: "2026-12-15.1",
        activePolicies: basePolicy,
      }).cacheKey;

      expect(keyAUpdatedPolicy).not.toBe(keyA1);
      expect(keyBUnchanged).toBe(keyB1);

      // Prompt version bump invalidates
      const keyPromptBump = computeFileResultCacheKey({
        tenantId: "inst:42",
        file: fileA,
        rulesetVersion: "rules-v1",
        promptVersion: "2026-12-27.1",
        activePolicies: basePolicy,
      }).cacheKey;
      expect(keyPromptBump).not.toBe(keyA1);

      // Ruleset version bump invalidates
      const keyRulesBump = computeFileResultCacheKey({
        tenantId: "inst:42",
        file: fileA,
        rulesetVersion: "rules-v2",
        promptVersion: "2026-12-15.1",
        activePolicies: basePolicy,
      }).cacheKey;
      expect(keyRulesBump).not.toBe(keyA1);

      // Detection config change invalidates
      const keyConfigChange = computeFileResultCacheKey({
        tenantId: "inst:42",
        file: fileA,
        rulesetVersion: "rules-v1",
        promptVersion: "2026-12-15.1",
        activePolicies: basePolicy,
        customIgnores: ["*.generated.ts"],
      }).cacheKey;
      expect(keyConfigChange).not.toBe(keyA1);
    });

    it("hashes disabledRules deterministically inside rulesetVersionHash", () => {
      const h1 = computeRulesetVersionHash({ disabledRules: ["SEC_B", "SEC_A"] });
      const h2 = computeRulesetVersionHash({ disabledRules: ["SEC_A", "SEC_B"] });
      const h3 = computeRulesetVersionHash({ disabledRules: ["SEC_A"] });
      expect(h1).toBe(h2);
      expect(h3).not.toBe(h1);
    });
  });

  describe("tenant isolation, expiration, and no raw code persisted", () => {
    it("isolates cache entries per tenant/installation and expires after TTL", async () => {
      const file: FileChange = {
        filename: "src/payment.ts",
        content: "export const charge = () => 1;\n",
        patch: "@@ -1,1 +1,1 @@\n+export const charge = () => 1;",
      };

      const tenantOneDesc = computeFileResultCacheKey({
        tenantId: resolveCacheTenantId({ installationId: 101 }),
        file,
      });
      const tenantTwoDesc = computeFileResultCacheKey({
        tenantId: resolveCacheTenantId({ installationId: 202 }),
        file,
      });

      expect(tenantOneDesc.cacheKey).not.toBe(tenantTwoDesc.cacheKey);

      const finding: ScanFinding = {
        type: "Vulnerability",
        severity: "HIGH",
        description: "Payment flow issue",
        fileLocation: "src/payment.ts",
        codeSnippet: "const secretKey = 'RAW_SOURCE_CODE_SHOULD_NEVER_BE_STORED';",
        lineStart: 1,
        lineEnd: 1,
      };

      await setCachedFileScanResult(tenantOneDesc, [finding], { ttlSeconds: 60 }, deps);

      // Same installation shares hit; different installation misses
      const hitSameTenant = await getCachedFileScanResult(tenantOneDesc, deps);
      const missOtherTenant = await getCachedFileScanResult(tenantTwoDesc, deps);
      expect(hitSameTenant).toHaveLength(1);
      expect(missOtherTenant).toBeNull();

      // Raw code must never be persisted inside cached payload
      const rawStoredEnvelope = memoryStore.get(tenantOneDesc.cacheKey)!.payload;
      expect(rawStoredEnvelope).not.toContain("RAW_SOURCE_CODE_SHOULD_NEVER_BE_STORED");
      expect(rawStoredEnvelope).not.toContain("export const charge");

      // Tenant-scoped invalidation removes only tenantOne entries
      await setCachedFileScanResult(tenantTwoDesc, [finding], { ttlSeconds: 60 }, deps);
      await invalidateTenantFileScanCache("inst:101", deps);
      expect(await getCachedFileScanResult(tenantOneDesc, deps)).toBeNull();
      expect(await getCachedFileScanResult(tenantTwoDesc, deps)).toHaveLength(1);

      // Expiration evicts stale entry
      currentTimeMs += 61_000;
      expect(await getCachedFileScanResult(tenantTwoDesc, deps)).toBeNull();
    });

    it("strips raw code and rehydrates display snippets only in memory on cache hit", () => {
      const sampleCredential = "sk_live_" + "9xK4mQ2pR7vN8wZ3jL5tB6yC1hD0fG2";
      const liveFile: FileChange = {
        filename: "src/handler.ts",
        content: `const safe = true;\nconst rawSecret = "${sampleCredential}";\n`,
        patch: "",
      };

      const sanitized = sanitizeFindingsForFileCache([
        {
          type: "Secret",
          severity: "CRITICAL",
          description: `Live key leaked: ${sampleCredential}`,
          fileLocation: "src/handler.ts",
          codeSnippet: `const rawSecret = "${sampleCredential}";`,
          lineStart: 2,
          lineEnd: 2,
        },
      ]);

      expect(sanitized[0]?.codeSnippet).toBe("");
      expect(sanitized[0]?.description).not.toContain(sampleCredential);

      const rehydrated = rehydrateCachedFileFindings(sanitized, liveFile);
      expect(rehydrated[0]?.codeSnippet).not.toContain(sampleCredential);
      expect(rehydrated[0]?.codeSnippet).toContain("[REDACTED_BY_THE_PROFESSOR]");
    });
  });

  describe("scanner end-to-end reuse skipping rules and AI calls", () => {
    it("reuses cached findings across pull requests of the same installation and measures saved rule/AI calls", async () => {
      const patternSpy = vi.spyOn(patternRulesModule, "runPatternSecurityRules");

      const authFile: FileChange = {
        filename: "src/auth.ts",
        content: "export function login(x: string) { return eval(x); }\n",
        patch: "@@ -1,1 +1,1 @@\n+export function login(x: string) { return eval(x); }",
      };
      const cleanFile: FileChange = {
        filename: "src/math.ts",
        content: "export function add(a: number, b: number) { return a + b; }\n",
        patch: "@@ -1,1 +1,1 @@\n+export function add(a: number, b: number) { return a + b; }",
      };

      mockCreate.mockResolvedValueOnce({
        choices: [
          {
            message: {
              content: JSON.stringify({
                findings: [
                  {
                    type: "Vulnerability",
                    severity: "HIGH",
                    confidence: "HIGH",
                    description: "Unsafe dynamic evaluation in login",
                    fileLocation: "src/auth.ts",
                    codeSnippet: "export function login(x: string) { return eval(x); }",
                    lineStart: 1,
                    lineEnd: 1,
                  },
                ],
              }),
            },
          },
        ],
      });

      // PR #1 (installation 77): cold cache miss — runs rules + AI
      const pr1Findings = await scanner.scanPullRequest(
        [authFile, cleanFile],
        [],
        [],
        [],
        "repo-pr-1",
        undefined,
        {
          installationId: 77,
          rulesetVersion: "rules-v1",
          promptVersion: "2026-12-15.1",
          fileCacheDeps: deps,
        },
      );

      expect(pr1Findings.some((f) => f.fileLocation === "src/auth.ts")).toBe(true);
      expect(scanner.lastFileCacheStats).toEqual({
        totalFiles: 2,
        cacheHits: 0,
        cacheMisses: 2,
        savedRuleEvaluations: 0,
        savedAiCalls: 0,
      });
      expect(patternSpy).toHaveBeenCalledTimes(1);
      expect(mockCreate).toHaveBeenCalledTimes(1);

      // PR #2 (same installation 77, different repoId): unchanged files skip BOTH rules and AI calls!
      patternSpy.mockClear();
      mockCreate.mockClear();

      const pr2Findings = await scanner.scanPullRequest(
        [authFile, cleanFile],
        [],
        [],
        [],
        "repo-pr-2",
        undefined,
        {
          installationId: 77,
          rulesetVersion: "rules-v1",
          promptVersion: "2026-12-15.1",
          fileCacheDeps: deps,
        },
      );

      expect(pr2Findings.some((f) => f.fileLocation === "src/auth.ts")).toBe(true);
      expect(scanner.lastFileCacheStats).toEqual({
        totalFiles: 2,
        cacheHits: 2,
        cacheMisses: 0,
        savedRuleEvaluations: 2,
        savedAiCalls: 2,
      });
      expect(patternSpy).not.toHaveBeenCalled();
      expect(mockCreate).not.toHaveBeenCalled();

      // PR #3 (same installation, ONLY src/math.ts changed): partial hit scans ONLY src/math.ts
      patternSpy.mockClear();
      mockCreate.mockClear();
      mockCreate.mockResolvedValueOnce({
        choices: [{ message: { content: JSON.stringify({ findings: [] }) } }],
      });

      const modifiedCleanFile: FileChange = {
        filename: "src/math.ts",
        content: "export function add(a: number, b: number) { return eval('a + b'); }\n",
        patch:
          "@@ -1,1 +1,1 @@\n+export function add(a: number, b: number) { return eval('a + b'); }",
      };

      const pr3Findings = await scanner.scanPullRequest(
        [authFile, modifiedCleanFile],
        [],
        [],
        [],
        "repo-pr-3",
        undefined,
        {
          installationId: 77,
          rulesetVersion: "rules-v1",
          promptVersion: "2026-12-15.1",
          fileCacheDeps: deps,
        },
      );

      expect(scanner.lastFileCacheStats).toEqual({
        totalFiles: 2,
        cacheHits: 1,
        cacheMisses: 1,
        savedRuleEvaluations: 1,
        savedAiCalls: 1,
      });
      expect(patternSpy).toHaveBeenCalledTimes(1);
      const scannedRuleFiles = patternSpy.mock.calls[0]?.[0] ?? [];
      expect(scannedRuleFiles.map((f) => f.filename)).toEqual(["src/math.ts"]);
      expect(mockCreate).toHaveBeenCalledTimes(1);
      const promptBatch = String(mockCreate.mock.calls[0]?.[0]?.messages?.[1]?.content ?? "");
      expect(promptBatch).toContain("src/math.ts");
      expect(promptBatch).not.toContain("src/auth.ts");
      expect(pr3Findings.some((f) => f.fileLocation === "src/auth.ts")).toBe(true);
      expect(pr3Findings.some((f) => f.fileLocation === "src/math.ts")).toBe(true);

      // PR #4 (different tenant / installation 88): completely isolated, does NOT reuse installation 77's hits
      patternSpy.mockClear();
      mockCreate.mockClear();
      mockCreate.mockResolvedValueOnce({
        choices: [{ message: { content: JSON.stringify({ findings: [] }) } }],
      });

      await scanner.scanPullRequest(
        [authFile, cleanFile],
        [],
        [],
        [],
        "repo-other-tenant",
        undefined,
        {
          installationId: 88,
          rulesetVersion: "rules-v1",
          promptVersion: "2026-12-15.1",
          fileCacheDeps: deps,
        },
      );

      expect(scanner.lastFileCacheStats).toEqual({
        totalFiles: 2,
        cacheHits: 0,
        cacheMisses: 2,
        savedRuleEvaluations: 0,
        savedAiCalls: 0,
      });
      expect(patternSpy).toHaveBeenCalledTimes(1);
      expect(mockCreate).toHaveBeenCalledTimes(1);
    });

    it("invalidates cached entries on rulesetVersion or promptVersion changes while preserving untouched partitions", async () => {
      const file: FileChange = {
        filename: "src/app.ts",
        content: "export const ok = true;\n",
        patch: "@@ -1,1 +1,1 @@\n+export const ok = true;",
      };

      const partition1 = await partitionFilesByContentCache(
        {
          tenantId: "inst:50",
          files: [file],
          rulesetVersion: "rules-v1",
          promptVersion: "2026-12-15.1",
        },
        deps,
      );
      await setCachedFileScanResult(
        partition1.descriptorsByFilename.get("src/app.ts")!,
        [],
        {},
        deps,
      );

      // Prompt version changes -> miss
      const partitionPromptChanged = await partitionFilesByContentCache(
        {
          tenantId: "inst:50",
          files: [file],
          rulesetVersion: "rules-v1",
          promptVersion: "2026-12-27.1",
        },
        deps,
      );
      expect(partitionPromptChanged.stats.cacheMisses).toBe(1);

      // Ruleset version changes -> miss
      const partitionRulesChanged = await partitionFilesByContentCache(
        {
          tenantId: "inst:50",
          files: [file],
          rulesetVersion: "rules-v2",
          promptVersion: "2026-12-15.1",
        },
        deps,
      );
      expect(partitionRulesChanged.stats.cacheMisses).toBe(1);

      // Original combination still hits
      const partitionSame = await partitionFilesByContentCache(
        {
          tenantId: "inst:50",
          files: [file],
          rulesetVersion: "rules-v1",
          promptVersion: "2026-12-15.1",
        },
        deps,
      );
      expect(partitionSame.stats.cacheHits).toBe(1);
      expect(partitionSame.stats.savedRuleEvaluations).toBe(1);
      expect(partitionSame.stats.savedAiCalls).toBe(1);
    });
  });
});
