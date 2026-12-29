-- AlterTable
ALTER TABLE "Repository" ADD COLUMN     "installationId" TEXT;

-- CreateTable
CREATE TABLE "backup_index_records" (
    "id" TEXT NOT NULL,
    "installationId" TEXT NOT NULL,
    "repositoryId" TEXT,
    "backupFileName" TEXT NOT NULL,
    "manifestId" TEXT,
    "checksumSha256" TEXT,
    "recordCategory" TEXT NOT NULL DEFAULT 'snapshot',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "backup_index_records_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "Repository_installationId_idx" ON "Repository"("installationId");

-- CreateIndex
CREATE INDEX "backup_index_records_installationId_idx" ON "backup_index_records"("installationId");

-- CreateIndex
CREATE INDEX "backup_index_records_repositoryId_idx" ON "backup_index_records"("repositoryId");

-- CreateIndex
CREATE INDEX "backup_index_records_backupFileName_idx" ON "backup_index_records"("backupFileName");
