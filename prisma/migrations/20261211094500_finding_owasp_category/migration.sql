-- AlterTable
ALTER TABLE "Finding" ADD COLUMN     "owaspCategory" TEXT;

-- CreateIndex
CREATE INDEX "Finding_owaspCategory_idx" ON "Finding"("owaspCategory");
