-- AlterTable
ALTER TABLE "webhook_deliveries" ADD COLUMN IF NOT EXISTS "installationId" TEXT;

-- CreateIndex
CREATE INDEX IF NOT EXISTS "webhook_deliveries_installationId_createdAt_idx" ON "webhook_deliveries"("installationId", "createdAt" DESC);
