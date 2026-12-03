-- CreateEnum
CREATE TYPE "FindingSource" AS ENUM ('PR', 'BASELINE', 'POST_MERGE');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "ScanJobStatus" ADD VALUE 'RUNNING';
ALTER TYPE "ScanJobStatus" ADD VALUE 'DONE';

-- AlterTable
ALTER TABLE "Finding" ADD COLUMN     "source" "FindingSource" NOT NULL DEFAULT 'PR';

-- AlterTable
ALTER TABLE "ScanJob" ADD COLUMN     "attempts" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "commitKey" TEXT,
ADD COLUMN     "correlationId" TEXT,
ADD COLUMN     "deliveryId" TEXT,
ADD COLUMN     "headSha" TEXT,
ADD COLUMN     "maxAttempts" INTEGER NOT NULL DEFAULT 3,
ADD COLUMN     "nextRetryAt" TIMESTAMP(3),
ADD COLUMN     "payload" JSONB,
ADD COLUMN     "prNumber" INTEGER,
ADD COLUMN     "repositoryFullName" TEXT;

-- CreateIndex
CREATE INDEX "Finding_source_idx" ON "Finding"("source");

-- CreateIndex
CREATE INDEX "ScanJob_commitKey_idx" ON "ScanJob"("commitKey");

-- CreateIndex
CREATE INDEX "ScanJob_deliveryId_idx" ON "ScanJob"("deliveryId");

-- CreateIndex
CREATE INDEX "ScanJob_status_nextRetryAt_idx" ON "ScanJob"("status", "nextRetryAt");
