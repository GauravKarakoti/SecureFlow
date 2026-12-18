import fs from "fs";
import path from "path";
import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  buildWebhookCommitKey,
  claimWebhookScanJob,
  completeWebhookScanJob,
  enqueueWebhookScanJob,
  extractWebhookCommitTarget,
  failWebhookScanJob,
  recoverStuckRunningScanJobs,
  renewWebhookScanJobLease,
  type ScanJobDbClient,
  type ScanJobRecord,
} from "./webhook-scan-job";

function createInMemoryScanJobDb(initial: ScanJobRecord[] = []) {
  const rows = new Map<string, ScanJobRecord>(initial.map((r) => [r.id, { ...r }]));
  let seq = initial.length + 1;

  function matchesWhere(row: ScanJobRecord, where: any): boolean {
    if (!where) return true;
    for (const [key, val] of Object.entries(where)) {
      if (key === "OR" && Array.isArray(val)) {
        if (!val.some((branch) => matchesWhere(row, branch))) return false;
        continue;
      }
      if (val && typeof val === "object" && !(val instanceof Date)) {
        const cond = val as Record<string, any>;
        const actual = (row as any)[key];
        if ("in" in cond && !cond.in.includes(actual)) return false;
        if ("not" in cond && actual === cond.not) return false;
        if ("lte" in cond) {
          if (actual === null || actual === undefined) return false;
          if (new Date(actual).getTime() > new Date(cond.lte).getTime()) return false;
        }
        continue;
      }
      if ((row as any)[key] !== val) return false;
    }
    return true;
  }

  const db: ScanJobDbClient & { rows: Map<string, ScanJobRecord> } = {
    rows,
    scanJob: {
      findFirst: async ({ where, orderBy }: any) => {
        const list = Array.from(rows.values()).filter((r) => matchesWhere(r, where));
        if (orderBy?.createdAt === "desc") {
          list.sort(
            (a, b) => new Date(b.createdAt ?? 0).getTime() - new Date(a.createdAt ?? 0).getTime(),
          );
        }
        return list[0] ? { ...list[0] } : null;
      },
      findUnique: async ({ where }: any) => {
        const hit = rows.get(where.id);
        return hit ? { ...hit } : null;
      },
      findMany: async ({ where, orderBy, take }: any) => {
        let list = Array.from(rows.values()).filter((r) => matchesWhere(r, where));
        if (orderBy?.startedAt === "asc") {
          list.sort(
            (a, b) => new Date(a.startedAt ?? 0).getTime() - new Date(b.startedAt ?? 0).getTime(),
          );
        }
        if (typeof take === "number") list = list.slice(0, take);
        return list.map((r) => ({ ...r }));
      },
      create: async ({ data }: any) => {
        const now = new Date();
        // Mirror Postgres partial unique index ScanJob_active_commitKey_key
        if (data.commitKey && (data.status === "PENDING" || data.status === "RUNNING")) {
          const conflict = Array.from(rows.values()).find(
            (r) =>
              r.commitKey === data.commitKey && (r.status === "PENDING" || r.status === "RUNNING"),
          );
          if (conflict) {
            const err = Object.assign(new Error("Unique constraint failed on commitKey"), {
              code: "P2002",
            });
            throw err;
          }
        }
        const record: ScanJobRecord = {
          id: data.id ?? `sj-${seq++}`,
          status: data.status ?? "PENDING",
          attempts: data.attempts ?? 0,
          maxAttempts: data.maxAttempts ?? 3,
          queuedAt: data.queuedAt ?? now,
          createdAt: now,
          updatedAt: now,
          ...data,
        };
        rows.set(record.id, record);
        return { ...record };
      },
      updateMany: async ({ where, data }: any) => {
        let count = 0;
        for (const [id, row] of rows.entries()) {
          if (!matchesWhere(row, where)) continue;
          const updated = { ...row };
          for (const [k, v] of Object.entries(data)) {
            if (v && typeof v === "object" && "increment" in (v as any)) {
              (updated as any)[k] = Number((updated as any)[k] ?? 0) + (v as any).increment;
            } else {
              (updated as any)[k] = v;
            }
          }
          updated.updatedAt = new Date();
          rows.set(id, updated);
          count += 1;
        }
        return { count };
      },
    },
  };

  return db;
}

const samplePrPayload = {
  action: "synchronize",
  repository: { full_name: "Acme/SecureFlow" },
  pull_request: {
    id: 42,
    number: 17,
    head: { sha: "DEADbeef1234" },
  },
};

describe("webhook-scan-job durable lifecycle", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("extracts normalized commit key and enqueues a PENDING ScanJob", async () => {
    const db = createInMemoryScanJobDb();
    const target = extractWebhookCommitTarget("pull_request", samplePrPayload);
    expect(target.commitKey).toBe("pr:acme/secureflow#17@deadbeef1234");
    expect(buildWebhookCommitKey("Acme/SecureFlow", 17, "DEADbeef1234")).toBe(
      "pr:acme/secureflow#17@deadbeef1234",
    );

    const res = await enqueueWebhookScanJob({
      deliveryId: "del-1",
      correlationId: "corr-1",
      event: "pull_request",
      payload: samplePrPayload,
      db,
    });

    expect(res.created).toBe(true);
    expect(res.commitDeduplicated).toBe(false);
    expect(res.scanJob.status).toBe("PENDING");
    expect(res.scanJob.attempts).toBe(0);
    expect(res.scanJob.maxAttempts).toBe(3);
    expect(res.scanJob.commitKey).toBe("pr:acme/secureflow#17@deadbeef1234");
    expect(db.rows.size).toBe(1);
  });

  it("deduplicates concurrent webhook deliveries for the same PR commit", async () => {
    const db = createInMemoryScanJobDb();
    const first = await enqueueWebhookScanJob({
      deliveryId: "del-1",
      correlationId: "corr-1",
      event: "pull_request",
      payload: samplePrPayload,
      db,
    });

    const duplicate = await enqueueWebhookScanJob({
      deliveryId: "del-2",
      correlationId: "corr-2",
      event: "pull_request",
      payload: samplePrPayload,
      db,
    });

    expect(duplicate.created).toBe(false);
    expect(duplicate.commitDeduplicated).toBe(true);
    expect(duplicate.scanJob.id).toBe(first.scanJob.id);
    expect(db.rows.size).toBe(1);

    // Simulate a P2002 race where findFirst missed but create hits unique partial index
    const racingDb = createInMemoryScanJobDb();
    const winner = await racingDb.scanJob.create({
      data: {
        deliveryId: "del-race-1",
        commitKey: "pr:acme/secureflow#17@deadbeef1234",
        status: "PENDING",
      },
    });
    const origFindFirst = racingDb.scanJob.findFirst;
    let firstLookup = true;
    racingDb.scanJob.findFirst = async (args: any) => {
      if (firstLookup) {
        firstLookup = false;
        return null;
      }
      return origFindFirst(args);
    };

    const raceRes = await enqueueWebhookScanJob({
      deliveryId: "del-race-2",
      event: "pull_request",
      payload: samplePrPayload,
      db: racingDb,
    });
    expect(raceRes.created).toBe(false);
    expect(raceRes.commitDeduplicated).toBe(true);
    expect(raceRes.scanJob.id).toBe(winner.id);
  });

  it("executes PENDING -> RUNNING -> DONE and prevents concurrent double processing", async () => {
    const nowMs = 1_700_000_000_000;
    const db = createInMemoryScanJobDb();
    const { scanJob } = await enqueueWebhookScanJob({
      deliveryId: "del-success",
      event: "pull_request",
      payload: samplePrPayload,
      db,
      now: () => nowMs,
    });

    const [claimA, claimB] = await Promise.all([
      claimWebhookScanJob(scanJob.id, { db, now: () => nowMs, leaseTimeoutMs: 60_000 }),
      claimWebhookScanJob(scanJob.id, { db, now: () => nowMs, leaseTimeoutMs: 60_000 }),
    ]);

    const winners = [claimA, claimB].filter((c) => c.claimed);
    const losers = [claimA, claimB].filter((c) => !c.claimed);
    expect(winners.length).toBe(1);
    expect(losers.length).toBe(1);

    const winner = winners[0] as Extract<typeof claimA, { claimed: true }>;
    expect(winner.scanJob.status).toBe("RUNNING");
    expect(winner.scanJob.attempts).toBe(1);

    // Even if a second ScanJob row exists for the same commitKey, claim refuses to run it twice
    const secondJob = await db.scanJob.create({
      data: {
        id: "sj-dup",
        deliveryId: "del-dup",
        commitKey: "pr:acme/secureflow#different-race@abc",
        status: "PENDING",
      },
    });
    // Force secondJob.commitKey to match active job's commitKey to test worker-side commit guard
    db.rows.get(secondJob.id)!.commitKey = "pr:acme/secureflow#17@deadbeef1234";
    const dupClaim = await claimWebhookScanJob(secondJob.id, { db, now: () => nowMs });
    expect(dupClaim.claimed).toBe(false);
    if (!dupClaim.claimed) {
      expect(dupClaim.reason).toBe("duplicate_commit");
    }

    const renewed = await renewWebhookScanJobLease(scanJob.id, winner.processingToken, {
      db,
      now: () => nowMs + 10_000,
      leaseTimeoutMs: 60_000,
    });
    expect(renewed).toBe(true);

    const completed = await completeWebhookScanJob(scanJob.id, winner.processingToken, {
      db,
      now: () => nowMs + 15_000,
      repositoryId: "repo-1",
      pullRequestId: "pr-1",
    });
    expect(completed).toBe(true);

    const stored = await db.scanJob.findUnique({ where: { id: scanJob.id } });
    expect(stored?.status).toBe("DONE");
    expect(stored?.processingToken).toBeNull();
    expect(stored?.leaseExpiresAt).toBeNull();
    expect(stored?.completedAt).toEqual(new Date(nowMs + 15_000));
  });

  it("retries failed RUNNING jobs up to maxAttempts and marks terminal FAILED when exhausted", async () => {
    let clock = 1_700_000_000_000;
    const db = createInMemoryScanJobDb();
    const { scanJob } = await enqueueWebhookScanJob({
      deliveryId: "del-fail",
      event: "pull_request",
      payload: samplePrPayload,
      maxAttempts: 2,
      db,
      now: () => clock,
    });

    // Attempt 1 fails -> back to PENDING
    const claim1 = await claimWebhookScanJob(scanJob.id, { db, now: () => clock });
    expect(claim1.claimed).toBe(true);
    if (!claim1.claimed) return;

    const fail1 = await failWebhookScanJob(
      scanJob.id,
      new Error("LLM timeout"),
      claim1.processingToken,
      { db, now: () => clock, baseRetryDelayMs: 5_000 },
    );
    expect(fail1.status).toBe("PENDING");
    expect(fail1.retryable).toBe(true);
    expect(fail1.attempts).toBe(1);

    // Before backoff expires -> retry_deferred
    const earlyClaim = await claimWebhookScanJob(scanJob.id, { db, now: () => clock + 1_000 });
    expect(earlyClaim.claimed).toBe(false);
    if (!earlyClaim.claimed) {
      expect(earlyClaim.reason).toBe("retry_deferred");
    }

    // After backoff expires -> Attempt 2 runs and fails terminally
    clock += 6_000;
    const claim2 = await claimWebhookScanJob(scanJob.id, { db, now: () => clock });
    expect(claim2.claimed).toBe(true);
    if (!claim2.claimed) return;
    expect(claim2.scanJob.attempts).toBe(2);

    const fail2 = await failWebhookScanJob(
      scanJob.id,
      new Error("GitHub 502"),
      claim2.processingToken,
      { db, now: () => clock },
    );
    expect(fail2.status).toBe("FAILED");
    expect(fail2.retryable).toBe(false);

    const stored = await db.scanJob.findUnique({ where: { id: scanJob.id } });
    expect(stored?.status).toBe("FAILED");
    expect(stored?.error).toContain("GitHub 502");
  });

  it("recovers crashed/stuck RUNNING jobs back to PENDING and fails exhausted stuck jobs", async () => {
    const startMs = 1_700_000_000_000;
    const db = createInMemoryScanJobDb([
      {
        id: "sj-stuck-retryable",
        deliveryId: "del-stuck-1",
        status: "RUNNING",
        attempts: 1,
        maxAttempts: 3,
        startedAt: new Date(startMs),
        leaseExpiresAt: new Date(startMs + 60_000),
        processingToken: "dead-worker-token-1",
        payload: { event: "pull_request", payload: samplePrPayload },
      },
      {
        id: "sj-stuck-exhausted",
        deliveryId: "del-stuck-2",
        status: "RUNNING",
        attempts: 3,
        maxAttempts: 3,
        startedAt: new Date(startMs),
        leaseExpiresAt: new Date(startMs + 60_000),
        processingToken: "dead-worker-token-2",
      },
      {
        id: "sj-healthy-running",
        deliveryId: "del-healthy",
        status: "RUNNING",
        attempts: 1,
        maxAttempts: 3,
        startedAt: new Date(startMs + 50_000),
        leaseExpiresAt: new Date(startMs + 300_000),
        processingToken: "alive-worker-token",
      },
    ]);

    const requeued: string[] = [];
    const sweep = await recoverStuckRunningScanJobs({
      db,
      now: () => startMs + 120_000,
      leaseTimeoutMs: 60_000,
      onRequeue: async (job) => {
        requeued.push(job.id);
      },
    });

    expect(sweep.checked).toBe(2);
    expect(sweep.requeued).toBe(1);
    expect(sweep.failed).toBe(1);
    expect(requeued).toEqual(["sj-stuck-retryable"]);

    const recoveredRow = await db.scanJob.findUnique({ where: { id: "sj-stuck-retryable" } });
    expect(recoveredRow?.status).toBe("PENDING");
    expect(recoveredRow?.processingToken).toBeNull();

    // Crashed job can now be claimed again by a healthy worker and completed
    const reclaimed = await claimWebhookScanJob("sj-stuck-retryable", {
      db,
      now: () => startMs + 121_000,
    });
    expect(reclaimed.claimed).toBe(true);
    if (reclaimed.claimed) {
      expect(reclaimed.scanJob.attempts).toBe(2);
      const done = await completeWebhookScanJob("sj-stuck-retryable", reclaimed.processingToken, {
        db,
        now: () => startMs + 125_000,
      });
      expect(done).toBe(true);
    }

    const exhaustedRow = await db.scanJob.findUnique({ where: { id: "sj-stuck-exhausted" } });
    expect(exhaustedRow?.status).toBe("FAILED");

    const healthyRow = await db.scanJob.findUnique({ where: { id: "sj-healthy-running" } });
    expect(healthyRow?.status).toBe("RUNNING");
  });

  it("enqueues a fresh scan for the same commit SHA when check_run/check_suite rerequested fixtures arrive (#2726)", async () => {
    const fixturesDir = path.resolve(__dirname, "../../app/api/webhooks/github/__fixtures__");
    const commitSha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
    const commitKey = buildWebhookCommitKey("example-org/sample-app", 101, commitSha);
    expect(commitKey).toBe(`pr:example-org/sample-app#101@${commitSha}`);

    const db = createInMemoryScanJobDb([
      {
        id: "sj-initial-done",
        deliveryId: "del-initial",
        repositoryFullName: "example-org/sample-app",
        prNumber: 101,
        headSha: commitSha,
        commitKey,
        status: "DONE",
        attempts: 1,
        maxAttempts: 3,
      },
    ]);

    for (const [event, filename] of [
      ["check_run", "check_run.rerequested.json"],
      ["check_suite", "check_suite.rerequested.json"],
    ] as const) {
      const payload = JSON.parse(fs.readFileSync(path.join(fixturesDir, filename), "utf8"));
      const enqueued = await enqueueWebhookScanJob({
        deliveryId: `del-${filename}`,
        correlationId: `corr-${filename}`,
        event,
        payload,
        db,
      });

      expect(enqueued.created).toBe(true);
      expect(enqueued.commitDeduplicated).toBe(false);
      expect(enqueued.scanJob.headSha).toBe(commitSha);
      expect(enqueued.scanJob.commitKey).toBe(commitKey);
      expect(enqueued.scanJob.status).toBe("PENDING");

      const claimed = await claimWebhookScanJob(enqueued.scanJob.id, {
        db,
        allowRerunOfDone: true,
      });
      expect(claimed.claimed).toBe(true);

      if (claimed.claimed) {
        await completeWebhookScanJob(enqueued.scanJob.id, claimed.processingToken, { db });
      }
    }
  });
});
