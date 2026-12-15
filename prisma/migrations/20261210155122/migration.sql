-- AlterTable
ALTER TABLE "Finding" ADD COLUMN     "confidence" TEXT DEFAULT 'MEDIUM',
ADD COLUMN     "confidenceReason" TEXT;

-- AlterTable
ALTER TABLE "installation_settings" ADD COLUMN     "filterBlocking" BOOLEAN,
ADD COLUMN     "minBlockingConfidence" TEXT;

-- CreateIndex
CREATE INDEX "Finding_confidence_idx" ON "Finding"("confidence");
