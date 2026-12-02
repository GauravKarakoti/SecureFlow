-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "NotificationType" ADD VALUE 'TOKEN_BUDGET_WARNING';
ALTER TYPE "NotificationType" ADD VALUE 'TOKEN_BUDGET_EXHAUSTED';

-- AlterTable
ALTER TABLE "installation_settings" ADD COLUMN     "budgetAlert100Month" TEXT,
ADD COLUMN     "budgetAlert80Month" TEXT,
ADD COLUMN     "budgetExhaustedAction" TEXT NOT NULL DEFAULT 'DETERMINISTIC_ONLY',
ADD COLUMN     "monthlyTokenBudget" INTEGER;

-- CreateTable
CREATE TABLE "installation_token_usage" (
    "id" TEXT NOT NULL,
    "installationId" TEXT NOT NULL DEFAULT 'default',
    "repositoryId" TEXT,
    "pullRequestId" TEXT,
    "scanResultId" TEXT,
    "promptTokens" INTEGER NOT NULL DEFAULT 0,
    "completionTokens" INTEGER NOT NULL DEFAULT 0,
    "totalTokens" INTEGER NOT NULL DEFAULT 0,
    "source" TEXT NOT NULL DEFAULT 'scan',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "installation_token_usage_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "installation_token_usage_installationId_createdAt_idx" ON "installation_token_usage"("installationId", "createdAt");

-- CreateIndex
CREATE INDEX "installation_token_usage_createdAt_idx" ON "installation_token_usage"("createdAt");
