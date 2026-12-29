import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  exportInstallationArchive,
  eraseInstallationData,
  verifyInstallationErasureReceipt,
  InstallationConfirmationError,
  type QueueLike,
  type RedisClientLike,
  type TableDelegate,
  type TenantDbClient,
} from "./installation-erasure";
import { defaultTenantAuditFilterCache } from "@/lib/admin/tenant-audit-filter-cache";

type Row = Record<string, unknown>;

function matchesWhere(row: Row, where: Row | undefined): boolean {
  if (!where || Object.keys(where).length === 0) return true;
  for (const [key, cond] of Object.entries(where)) {
    if (key === "OR" && Array.isArray(cond)) {
      if (!cond.some((sub) => matchesWhere(row, sub))) return false;
      continue;
    }
    if (cond && typeof cond === "object" && !Array.isArray(cond) && !(cond instanceof Date)) {
      if ("in" in cond && Array.isArray(cond.in)) {
        if (!cond.in.includes(row[key])) return false;
        continue;
      }
      if ("hasSome" in cond && Array.isArray(cond.hasSome)) {
        const arr = Array.isArray(row[key]) ? row[key] : [];
        if (!cond.hasSome.some((val: unknown) => arr.includes(val))) return false;
        continue;
      }
      if ("startsWith" in cond && typeof cond.startsWith === "string") {
        if (typeof row[key] !== "string" || !row[key].startsWith(cond.startsWith)) return false;
        continue;
      }
    }
    if (row[key] !== cond) return false;
  }
  return true;
}

function projectRow(row: Row, select?: Record<string, boolean>): Row {
  if (!select) return { ...row };
  const out: Row = {};
  for (const [k, enabled] of Object.entries(select)) {
    if (enabled) out[k] = row[k];
  }
  return out;
}

function makeTableStore(rows: Row[]) {
  return {
    rows,
    async findMany<T = Row>(args?: Record<string, unknown>): Promise<T[]> {
      const where = args?.where as Row | undefined;
      const select = args?.select as Record<string, boolean> | undefined;
      return rows.filter((r) => matchesWhere(r, where)).map((r) => projectRow(r, select)) as T[];
    },
    async deleteMany(args?: Record<string, unknown>) {
      const where = args?.where as Row | undefined;
      let count = 0;
      for (let i = rows.length - 1; i >= 0; i -= 1) {
        if (matchesWhere(rows[i], where)) {
          rows.splice(i, 1);
          count += 1;
        }
      }
      return { count };
    },
    async delete(args: Record<string, unknown>) {
      const where = args.where as { id: string };
      const idx = rows.findIndex((r) => r.id === where.id);
      if (idx === -1) return null;
      const [removed] = rows.splice(idx, 1);
      return removed;
    },
    async update(args: Record<string, unknown>) {
      const where = args.where as { id: string };
      const data = args.data as Row;
      const row = rows.find((r) => r.id === where.id);
      if (!row) return null;
      Object.assign(row, data);
      return row;
    },
    async updateMany(args?: Record<string, unknown>) {
      const where = args?.where as Row | undefined;
      const data = (args?.data ?? {}) as Row;
      let count = 0;
      for (const row of rows) {
        if (matchesWhere(row, where)) {
          Object.assign(row, data);
          count += 1;
        }
      }
      return { count };
    },
    async create(args: Record<string, unknown>) {
      const data = args.data as Row;
      const next = { id: data.id ?? `id-${rows.length + 1}`, ...data };
      rows.push(next);
      return next;
    },
  };
}

function createInMemoryTenantDb() {
  const tables = {
    repository: [
      {
        id: "repo-acme-1",
        githubId: BigInt(1001),
        installationId: "inst-acme",
        fullName: "acme/web-app",
        owner: "acme",
        userId: "user-admin",
      },
      {
        id: "repo-other-1",
        githubId: BigInt(2001),
        installationId: "inst-other",
        fullName: "other/service",
        owner: "other",
        userId: "user-other",
      },
    ],
    pullRequest: [
      {
        id: "pr-acme-1",
        repositoryId: "repo-acme-1",
        githubId: BigInt(11),
        prNumber: 1,
        title: "Add auth",
      },
      {
        id: "pr-other-1",
        repositoryId: "repo-other-1",
        githubId: BigInt(21),
        prNumber: 1,
        title: "Other PR",
      },
    ],
    scanResult: [
      { id: "scan-acme-1", pullRequestId: "pr-acme-1", riskScore: 80, policyDecision: "BLOCK" },
      { id: "scan-other-1", pullRequestId: "pr-other-1", riskScore: 10, policyDecision: "PASS" },
    ],
    finding: [
      {
        id: "find-acme-1",
        scanResultId: "scan-acme-1",
        type: "SECRET",
        severity: "CRITICAL",
        fileLocation: "src/secret.ts",
        codeSnippet: "const token = 'ghp_1234567890abcdefghijklmnopqrstuvwx99';",
        explanation: "Found hardcoded GitHub token",
        remediation: "Move secret to env",
        fingerprint: "fp-acme-1",
      },
      {
        id: "find-other-1",
        scanResultId: "scan-other-1",
        type: "INFO",
        severity: "LOW",
        fileLocation: "src/ok.ts",
        codeSnippet: "console.log('ok')",
        explanation: "Other tenant finding",
        remediation: "None",
        fingerprint: "fp-other-1",
      },
    ],
    findingNote: [
      {
        id: "note-acme-1",
        findingId: "find-acme-1",
        authorId: "user-admin",
        text: "Rotating token",
      },
      { id: "note-other-1", findingId: "find-other-1", authorId: "user-other", text: "Keep this" },
    ],
    remediationPatch: [
      {
        id: "patch-acme-1",
        findingId: "find-acme-1",
        patchDiff: "- ghp_1234567890abcdefghijklmnopqrstuvwx99",
      },
      { id: "patch-other-1", findingId: "find-other-1", patchDiff: "- old" },
    ],
    findingTriage: [
      {
        id: "triage-acme-1",
        repositoryId: "repo-acme-1",
        fingerprint: "fp-acme-1",
        status: "OPEN",
      },
      {
        id: "triage-other-1",
        repositoryId: "repo-other-1",
        fingerprint: "fp-other-1",
        status: "OPEN",
      },
    ],
    dismissalApprovalRequest: [
      { id: "dar-acme-1", repositoryId: "repo-acme-1", fingerprint: "fp-acme-1", state: "PENDING" },
      {
        id: "dar-other-1",
        repositoryId: "repo-other-1",
        fingerprint: "fp-other-1",
        state: "PENDING",
      },
    ],
    storedScanInput: [
      {
        id: "ssi-acme-1",
        repositoryId: "repo-acme-1",
        pullRequestId: "pr-acme-1",
        filesJson: '{"files":[{"patch":"password=super_secret_pw"}]}',
      },
      {
        id: "ssi-other-1",
        repositoryId: "repo-other-1",
        pullRequestId: "pr-other-1",
        filesJson: '{"files":[]}',
      },
    ],
    suppressionRuleEvent: [
      { id: "sre-acme-1", ruleId: "sr-shared", repositoryId: "repo-acme-1" },
      { id: "sre-other-1", ruleId: "sr-shared", repositoryId: "repo-other-1" },
    ],
    suppressionRule: [
      {
        id: "sr-acme-only",
        name: "Acme rule",
        scope: "SELECTED",
        repositoryIds: ["repo-acme-1"],
      },
      {
        id: "sr-shared",
        name: "Shared rule",
        scope: "SELECTED",
        repositoryIds: ["repo-acme-1", "repo-other-1"],
      },
    ],
    repositoryGroupMember: [
      { id: "rgm-acme-1", groupId: "grp-1", repositoryId: "repo-acme-1" },
      { id: "rgm-other-1", groupId: "grp-2", repositoryId: "repo-other-1" },
    ],
    repositoryPolicyOverride: [
      { id: "rpo-acme-1", repositoryId: "repo-acme-1", gateBlockOn: "HIGH" },
      { id: "rpo-other-1", repositoryId: "repo-other-1", gateBlockOn: "CRITICAL" },
    ],
    repositoryPolicyRuleOverride: [
      { id: "rpro-acme-1", repositoryId: "repo-acme-1", policyTemplateId: "tpl-1", isActive: true },
      {
        id: "rpro-other-1",
        repositoryId: "repo-other-1",
        policyTemplateId: "tpl-1",
        isActive: false,
      },
    ],
    webhookEvent: [
      {
        id: "we-acme-1",
        deliveryId: "deliv-acme-1",
        repositoryId: "repo-acme-1",
        pullRequestId: "pr-acme-1",
      },
      {
        id: "we-other-1",
        deliveryId: "deliv-other-1",
        repositoryId: "repo-other-1",
        pullRequestId: "pr-other-1",
      },
    ],
    webhookDelivery: [
      {
        id: "wd-acme-1",
        deliveryId: "deliv-acme-1",
        installationId: "inst-acme",
        repository: "acme/web-app",
        outcome: "scanned",
        reasonCode: "SCANNED",
      },
      {
        id: "wd-other-1",
        deliveryId: "deliv-other-1",
        installationId: "inst-other",
        repository: "other/service",
        outcome: "scanned",
        reasonCode: "SCANNED",
      },
    ],
    scanJob: [
      {
        id: "job-acme-1",
        repositoryId: "repo-acme-1",
        pullRequestId: "pr-acme-1",
        deliveryId: "deliv-acme-1",
        repositoryFullName: "acme/web-app",
        status: "COMPLETED",
      },
      {
        id: "job-other-1",
        repositoryId: "repo-other-1",
        pullRequestId: "pr-other-1",
        deliveryId: "deliv-other-1",
        repositoryFullName: "other/service",
        status: "COMPLETED",
      },
    ],
    notification: [
      { id: "notif-acme-1", userId: "user-admin", findingId: "find-acme-1", scanId: "scan-acme-1" },
      {
        id: "notif-other-1",
        userId: "user-other",
        findingId: "find-other-1",
        scanId: "scan-other-1",
      },
    ],
    audioDebriefCache: [
      {
        id: "audio-acme-1",
        findingId: "find-acme-1",
        contentHash: "audiohash-acme-1",
        audioBase64: "abc",
      },
      {
        id: "audio-other-1",
        findingId: "find-other-1",
        contentHash: "audiohash-other-1",
        audioBase64: "def",
      },
    ],
    scanCache: [
      {
        id: "sc-acme-inst",
        cacheKey: "cachehash-acme-1",
        tenantId: "inst:inst-acme",
        findingsJson: "[]",
      },
      {
        id: "sc-acme-repo",
        cacheKey: "cachehash-acme-2",
        tenantId: "repo:repo-acme-1",
        findingsJson: "[]",
      },
      {
        id: "sc-other-inst",
        cacheKey: "cachehash-other-1",
        tenantId: "inst:inst-other",
        findingsJson: "[]",
      },
    ],
    installationSettings: [
      { id: "is-acme", installationId: "inst-acme", gateBlockOn: "CRITICAL" },
      { id: "is-other", installationId: "inst-other", gateBlockOn: "HIGH" },
    ],
    installationTokenUsage: [
      {
        id: "itu-acme",
        installationId: "inst-acme",
        repositoryId: "repo-acme-1",
        totalTokens: 1500,
      },
      {
        id: "itu-other",
        installationId: "inst-other",
        repositoryId: "repo-other-1",
        totalTokens: 200,
      },
    ],
    idempotencyKey: [
      { id: "idem-acme", userId: "user-admin", scope: "installation:inst-acme:export", key: "k1" },
      {
        id: "idem-other",
        userId: "user-other",
        scope: "installation:inst-other:export",
        key: "k2",
      },
    ],
    backupIndexRecord: [
      {
        id: "bkp-acme",
        installationId: "inst-acme",
        repositoryId: "repo-acme-1",
        backupFileName: "daily-1.dump",
      },
      {
        id: "bkp-other",
        installationId: "inst-other",
        repositoryId: "repo-other-1",
        backupFileName: "daily-1.dump",
      },
    ],
    armorIQEnforcementLog: [
      { id: "armor-acme", scanJobId: "job-acme-1", findingId: "find-acme-1", proofHash: "proof-1" },
      {
        id: "armor-other",
        scanJobId: "job-other-1",
        findingId: "find-other-1",
        proofHash: "proof-2",
      },
    ],
    auditLog: [
      {
        id: "audit-initial",
        userId: "user-admin",
        action: "BASELINE",
        resource: "system",
        entryHash: "abc",
      },
    ],
  };

  const clientObj: Record<string, TableDelegate | TenantDbClient["$transaction"]> = {
    $transaction: async <T>(fn: (tx: TenantDbClient) => Promise<T>): Promise<T> =>
      fn(clientObj as TenantDbClient),
  };
  for (const [name, rows] of Object.entries(tables)) {
    clientObj[name] = makeTableStore(rows);
  }
  return { client: clientObj as TenantDbClient, tables };
}

describe("Installation data export & verified erasure (#3269)", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    defaultTenantAuditFilterCache.invalidateTenant("inst-acme");
    defaultTenantAuditFilterCache.invalidateTenant("repo-acme-1");
    await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
  });

  it("enforces separate confirmed export & erasure actions and masks secrets in export archives", async () => {
    const { client, tables } = createInMemoryTenantDb();

    await expect(
      exportInstallationArchive({
        installationId: "inst-acme",
        actorUserId: "user-admin",
        confirmation: "ERASE inst-acme",
        db: client,
      }),
    ).rejects.toThrow(InstallationConfirmationError);

    const archive = await exportInstallationArchive({
      installationId: "inst-acme",
      actorUserId: "user-admin",
      confirmation: "EXPORT inst-acme",
      db: client,
      now: () => new Date("2026-12-29T10:00:00.000Z"),
    });

    expect(archive.installationId).toBe("inst-acme");
    expect(archive.summaryCounts.repositories).toBe(1);
    expect(archive.summaryCounts.findings).toBe(1);
    expect(JSON.stringify(archive)).not.toContain("ghp_1234567890abcdefghijklmnopqrstuvwx99");
    expect(archive.manifest.archiveSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(archive.nonErasableNotice.map((n) => n.category)).toContain("auditLog");

    // Export leaves rows in place and writes an audit entry
    expect(tables.repository).toHaveLength(2);
    expect(tables.auditLog.some((a) => a.action === "INSTALLATION_DATA_EXPORTED")).toBe(true);

    // Wrong confirmation on erase is rejected
    await expect(
      eraseInstallationData({
        installationId: "inst-acme",
        actorUserId: "user-admin",
        confirmation: "EXPORT inst-acme",
        signingSecret: "super-secret-signing-key-123456",
        db: client,
      }),
    ).rejects.toThrow(InstallationConfirmationError);
  });

  it("erases every tenant-scoped table, Redis/memory cache, queued jobs, and backup index records without leaving orphaned rows or sensitive receipt data", async () => {
    const { client, tables } = createInMemoryTenantDb();
    const signingSecret = "test-erasure-signing-secret-abcdef123456";

    // Seed Redis keys (target + unrelated tenant)
    const redisStore = new Map<string, string>([
      ["scan-cache:file:v1:inst:inst-acme:filehash1", "cached-1"],
      ["scan-cache:file:v1:repo:repo-acme-1:filehash2", "cached-2"],
      ["scan-cache:cachehash-acme-1", "cached-3"],
      ["audio-cache:audiohash-acme-1", "audio-bytes"],
      ["sbom:result:job-acme-1", "{}"],
      ["webhook:delivery:deliv-acme-1", "1"],
      ["scan-slot:inst-acme", "1"],
      ["scan-cache:file:v1:inst:inst-other:keep", "keep-1"],
      ["webhook:delivery:deliv-other-1", "keep-2"],
    ]);

    const redisClient: RedisClientLike = {
      async scan(_cursor, _match, pattern) {
        const regex = new RegExp(
          "^" +
            String(pattern)
              .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
              .replace(/\*/g, ".*") +
            "$",
        );
        const matched = [...redisStore.keys()].filter((k) => regex.test(k));
        return ["0", matched];
      },
      async del(...keys) {
        let count = 0;
        for (const k of keys) {
          if (redisStore.delete(k)) count += 1;
        }
        return count;
      },
    };

    defaultTenantAuditFilterCache.write("inst-acme", ["SCAN"]);
    defaultTenantAuditFilterCache.write("repo-acme-1", ["TRIAGE"]);

    // Seed queues (target + unrelated tenant)
    const queueJobs = [
      { id: "q-1", data: { installationId: "inst-acme", repositoryId: "repo-acme-1" } },
      {
        id: "q-2",
        data: {
          payload: { installation: { id: "inst-acme" }, repository: { full_name: "acme/web-app" } },
        },
      },
      { id: "q-3", data: { scanJobId: "job-acme-1" } },
      { id: "q-keep", data: { installationId: "inst-other", repositoryId: "repo-other-1" } },
    ];
    const mockQueues: QueueLike[] = [
      {
        name: "test-queue",
        async getJobs() {
          return queueJobs.map((j) => ({
            ...j,
            async remove() {
              const idx = queueJobs.findIndex((item) => item.id === j.id);
              if (idx !== -1) queueJobs.splice(idx, 1);
            },
          }));
        },
      },
    ];

    // Seed backup index JSON file
    const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "secureflow-bkp-idx-"));
    tempDirs.push(tempDir);
    const backupIndexFilePath = path.join(tempDir, "backup-index.json");
    await fs.writeFile(
      backupIndexFilePath,
      JSON.stringify({
        records: [
          { installationId: "inst-acme", repositoryId: "repo-acme-1", file: "snap-1.dump" },
          { installationId: "inst-other", repositoryId: "repo-other-1", file: "snap-1.dump" },
        ],
      }),
      "utf8",
    );

    const receipt = await eraseInstallationData({
      installationId: "inst-acme",
      actorUserId: "user-admin",
      confirmation: "ERASE inst-acme",
      db: client,
      redisClient,
      queues: mockQueues,
      backupIndexFilePath,
      signingSecret,
      now: () => new Date("2026-12-29T11:30:00.000Z"),
    });

    // Scan EVERY tenant-scoped table for any remaining rows referencing inst-acme / repo-acme-1
    const tenantTableNames = [
      "repository",
      "pullRequest",
      "scanResult",
      "finding",
      "findingNote",
      "remediationPatch",
      "findingTriage",
      "dismissalApprovalRequest",
      "storedScanInput",
      "suppressionRuleEvent",
      "repositoryGroupMember",
      "repositoryPolicyOverride",
      "repositoryPolicyRuleOverride",
      "webhookEvent",
      "webhookDelivery",
      "scanJob",
      "notification",
      "audioDebriefCache",
      "scanCache",
      "installationSettings",
      "installationTokenUsage",
      "idempotencyKey",
      "backupIndexRecord",
    ] as const;

    for (const tableName of tenantTableNames) {
      const remaining = tables[tableName];
      // Only unrelated inst-other records may survive
      expect(remaining, `expected 1 unrelated row left in ${tableName}`).toHaveLength(1);
      const serializedRemaining = JSON.stringify(remaining, (_key, val) =>
        typeof val === "bigint" ? val.toString() : val,
      );
      expect(serializedRemaining).not.toContain("acme");
    }

    // Shared suppression rule kept only unrelated repo; acme-only rule removed
    expect(tables.suppressionRule).toHaveLength(1);
    expect(tables.suppressionRule[0].id).toBe("sr-shared");
    expect(tables.suppressionRule[0].repositoryIds).toEqual(["repo-other-1"]);

    // Redis & memory caches cleaned for inst-acme only
    expect([...redisStore.keys()]).toEqual([
      "scan-cache:file:v1:inst:inst-other:keep",
      "webhook:delivery:deliv-other-1",
    ]);
    expect(defaultTenantAuditFilterCache.read("inst-acme")).toBeNull();
    expect(defaultTenantAuditFilterCache.read("repo-acme-1")).toBeNull();

    // Queue jobs cleaned for inst-acme only
    expect(queueJobs.map((j) => j.id)).toEqual(["q-keep"]);

    // Backup index JSON cleaned for inst-acme only
    const updatedIndex = JSON.parse(await fs.readFile(backupIndexFilePath, "utf8"));
    expect(updatedIndex.records).toEqual([
      { installationId: "inst-other", repositoryId: "repo-other-1", file: "snap-1.dump" },
    ]);

    // Immutable logs preserved (and ArmorIQ foreign keys unlinked, not deleted)
    const unlinkedArmor = tables.armorIQEnforcementLog.find((a) => a.id === "armor-acme");
    expect(unlinkedArmor).toBeDefined();
    expect(unlinkedArmor?.findingId).toBeNull();
    expect(unlinkedArmor?.scanJobId).toBeNull();
    expect(tables.auditLog.some((a) => a.action === "INSTALLATION_DATA_ERASED")).toBe(true);

    // Receipt signature & content checks: no sensitive data present
    expect(receipt.deletedAt).toBe("2026-12-29T11:30:00.000Z");
    expect(receipt.countsByCategory.repositories).toBe(1);
    expect(receipt.countsByCategory.findings).toBe(1);
    expect(receipt.countsByCategory.queuedJobs).toBe(3);
    expect(receipt.countsByCategory.backupIndexRecords).toBe(1);
    expect(receipt.countsByCategory.backupIndexFileEntries).toBe(1);
    expect(verifyInstallationErasureReceipt(receipt, signingSecret)).toBe(true);
    expect(verifyInstallationErasureReceipt(receipt, "wrong-secret-key-123456")).toBe(false);
    expect(
      verifyInstallationErasureReceipt(
        { ...receipt, totalErased: receipt.totalErased + 1 },
        signingSecret,
      ),
    ).toBe(false);

    const serializedReceipt = JSON.stringify(receipt);
    expect(serializedReceipt).not.toContain("ghp_1234567890abcdefghijklmnopqrstuvwx99");
    expect(serializedReceipt).not.toContain("super_secret_pw");
    expect(serializedReceipt).not.toContain("acme/web-app");
    expect(serializedReceipt).not.toContain(signingSecret);
  });
});
