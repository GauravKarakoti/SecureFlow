-- AlterTable
ALTER TABLE "scan_cache"
ADD COLUMN "tenantId" TEXT NOT NULL DEFAULT 'global',
ADD COLUMN "rulesetVersion" TEXT,
ADD COLUMN "promptVersion" TEXT;

-- CreateIndex
CREATE INDEX "scan_cache_tenantId_idx" ON "scan_cache"("tenantId");

-- CreateIndex
CREATE INDEX "scan_cache_tenantId_expiresAt_idx" ON "scan_cache"("tenantId", "expiresAt");
