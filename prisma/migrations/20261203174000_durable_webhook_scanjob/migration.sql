-- Durable webhook ScanJob states (`RUNNING`, `DONE`), retry tracking, commit deduplication, and stuck-job lease recovery
ALTER TYPE "ScanJobStatus" ADD VALUE IF NOT EXISTS 'RUNNING';
ALTER TYPE "ScanJobStatus" ADD VALUE IF NOT EXISTS 'DONE';

ALTER TABLE "ScanJob"
  ADD COLUMN IF NOT EXISTS "deliveryId" TEXT,
  ADD COLUMN IF NOT EXISTS "correlationId" TEXT,
  ADD COLUMN IF NOT EXISTS "repositoryFullName" TEXT,
  ADD COLUMN IF NOT EXISTS "prNumber" INTEGER,
  ADD COLUMN IF NOT EXISTS "headSha" TEXT,
  ADD COLUMN IF NOT EXISTS "commitKey" TEXT,
  ADD COLUMN IF NOT EXISTS "attempts" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS "maxAttempts" INTEGER NOT NULL DEFAULT 3,
  ADD COLUMN IF NOT EXISTS "nextRetryAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "payload" JSONB;

CREATE INDEX IF NOT EXISTS "ScanJob_commitKey_idx" ON "ScanJob"("commitKey");
CREATE INDEX IF NOT EXISTS "ScanJob_deliveryId_idx" ON "ScanJob"("deliveryId");
CREATE INDEX IF NOT EXISTS "ScanJob_status_nextRetryAt_idx" ON "ScanJob"("status", "nextRetryAt");

-- Prevent two active (PENDING/RUNNING) ScanJobs for the same PR commit simultaneously
CREATE UNIQUE INDEX IF NOT EXISTS "ScanJob_active_commitKey_key"
  ON "ScanJob"("commitKey")
  WHERE "status" IN ('PENDING', 'RUNNING') AND "commitKey" IS NOT NULL;
