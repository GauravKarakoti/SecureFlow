-- ScanHistory table to track webhook scan executions, file counts, optional token usage, and failure reasons (#2405)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'ScanHistoryStatus') THEN
    CREATE TYPE "ScanHistoryStatus" AS ENUM ('RUNNING', 'COMPLETED', 'PARTIAL', 'SKIPPED', 'FAILED');
  END IF;
END
$$;

CREATE TABLE IF NOT EXISTS "scan_histories" (
  "id" TEXT NOT NULL,
  "userId" TEXT,
  "repositoryId" TEXT,
  "repositoryFullName" TEXT NOT NULL,
  "pullRequestId" TEXT,
  "prNumber" INTEGER,
  "headSha" TEXT,
  "scanResultId" TEXT,
  "deliveryId" TEXT,
  "correlationId" TEXT,
  "eventType" TEXT NOT NULL DEFAULT 'pull_request',
  "status" "ScanHistoryStatus" NOT NULL DEFAULT 'RUNNING',
  "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "finishedAt" TIMESTAMP(3),
  "durationMs" INTEGER,
  "filesScanned" INTEGER NOT NULL DEFAULT 0,
  "filesSkipped" INTEGER NOT NULL DEFAULT 0,
  "skippedDetails" JSONB,
  "model" TEXT,
  "promptTokens" INTEGER,
  "completionTokens" INTEGER,
  "totalTokens" INTEGER,
  "findingsCount" INTEGER NOT NULL DEFAULT 0,
  "policyDecision" TEXT,
  "errorMessage" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "scan_histories_pkey" PRIMARY KEY ("id")
);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.table_constraints
    WHERE constraint_name = 'scan_histories_repositoryId_fkey' AND table_name = 'scan_histories'
  ) THEN
    ALTER TABLE "scan_histories"
      ADD CONSTRAINT "scan_histories_repositoryId_fkey"
      FOREIGN KEY ("repositoryId") REFERENCES "Repository"("id") ON DELETE SET NULL ON UPDATE CASCADE;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.table_constraints
    WHERE constraint_name = 'scan_histories_pullRequestId_fkey' AND table_name = 'scan_histories'
  ) THEN
    ALTER TABLE "scan_histories"
      ADD CONSTRAINT "scan_histories_pullRequestId_fkey"
      FOREIGN KEY ("pullRequestId") REFERENCES "PullRequest"("id") ON DELETE SET NULL ON UPDATE CASCADE;
  END IF;
END
$$;

CREATE INDEX IF NOT EXISTS "scan_histories_userId_createdAt_idx" ON "scan_histories"("userId", "createdAt" DESC);
CREATE INDEX IF NOT EXISTS "scan_histories_repositoryId_createdAt_idx" ON "scan_histories"("repositoryId", "createdAt" DESC);
CREATE INDEX IF NOT EXISTS "scan_histories_repositoryFullName_createdAt_idx" ON "scan_histories"("repositoryFullName", "createdAt" DESC);
CREATE INDEX IF NOT EXISTS "scan_histories_status_createdAt_idx" ON "scan_histories"("status", "createdAt" DESC);
CREATE INDEX IF NOT EXISTS "scan_histories_deliveryId_idx" ON "scan_histories"("deliveryId");
CREATE INDEX IF NOT EXISTS "scan_histories_scanResultId_idx" ON "scan_histories"("scanResultId");
