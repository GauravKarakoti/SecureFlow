-- AlterTable
ALTER TABLE "ScanResult" ADD COLUMN     "archivedAt" TIMESTAMP(3);

-- AlterTable
ALTER TABLE "UserPolicyToggle" ADD COLUMN     "severityOverride" "FindingSeverity";

-- CreateIndex
CREATE INDEX "ScanResult_archivedAt_idx" ON "ScanResult"("archivedAt");

-- CreateIndex
CREATE INDEX "ScanResult_pullRequestId_archivedAt_idx" ON "ScanResult"("pullRequestId", "archivedAt");
