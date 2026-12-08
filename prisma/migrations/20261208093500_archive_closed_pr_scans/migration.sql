-- Archive PR scan results once a pull request is closed or merged (#2605)
ALTER TABLE "ScanResult" ADD COLUMN IF NOT EXISTS "archivedAt" TIMESTAMP(3);

CREATE INDEX IF NOT EXISTS "ScanResult_archivedAt_idx" ON "ScanResult"("archivedAt");
CREATE INDEX IF NOT EXISTS "ScanResult_pullRequestId_archivedAt_idx" ON "ScanResult"("pullRequestId", "archivedAt");
