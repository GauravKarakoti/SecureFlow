-- AlterTable
ALTER TABLE "FindingTriage" ADD COLUMN     "firstSeenAt" TIMESTAMP(3),
ADD COLUMN     "firstSeenCommitSha" TEXT,
ADD COLUMN     "lastSeenAt" TIMESTAMP(3),
ADD COLUMN     "lastSeenCommitSha" TEXT;

-- AlterTable
ALTER TABLE "ScanResult" ADD COLUMN     "completedAt" TIMESTAMP(3),
ADD COLUMN     "completionTokens" INTEGER,
ADD COLUMN     "durationMs" INTEGER,
ADD COLUMN     "promptTokens" INTEGER,
ADD COLUMN     "startedAt" TIMESTAMP(3),
ADD COLUMN     "totalTokens" INTEGER;

-- AlterTable
ALTER TABLE "User" ADD COLUMN     "prCommentFormat" TEXT NOT NULL DEFAULT 'detailed';

-- CreateIndex
CREATE INDEX "ScanResult_completedAt_idx" ON "ScanResult"("completedAt");
