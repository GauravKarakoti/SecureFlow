-- AlterTable
ALTER TABLE "ScanResult" ADD COLUMN     "promptVersion" TEXT;

-- AlterTable
ALTER TABLE "Finding" ADD COLUMN     "promptVersion" TEXT;

-- CreateIndex
CREATE INDEX "ScanResult_promptVersion_idx" ON "ScanResult"("promptVersion");

-- CreateIndex
CREATE INDEX "Finding_promptVersion_idx" ON "Finding"("promptVersion");
