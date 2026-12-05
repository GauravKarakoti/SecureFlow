-- AlterTable
ALTER TABLE "webhook_deliveries" ADD COLUMN     "installationId" TEXT;

-- CreateIndex
CREATE INDEX "webhook_deliveries_installationId_createdAt_idx" ON "webhook_deliveries"("installationId", "createdAt" DESC);
