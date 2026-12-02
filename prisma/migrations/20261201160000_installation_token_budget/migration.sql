-- AlterEnum
ALTER TYPE "NotificationType" ADD VALUE IF NOT EXISTS 'TOKEN_BUDGET_WARNING';
ALTER TYPE "NotificationType" ADD VALUE IF NOT EXISTS 'TOKEN_BUDGET_EXHAUSTED';

-- AlterTable
ALTER TABLE "installation_settings"
ADD COLUMN IF NOT EXISTS "monthlyTokenBudget" INTEGER,
ADD COLUMN IF NOT EXISTS "budgetExhaustedAction" TEXT NOT NULL DEFAULT 'DETERMINISTIC_ONLY',
ADD COLUMN IF NOT EXISTS "budgetAlert80Month" TEXT,
ADD COLUMN IF NOT EXISTS "budgetAlert100Month" TEXT;

-- CreateTable
CREATE TABLE IF NOT EXISTS "installation_token_usage" (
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
CREATE INDEX IF NOT EXISTS "installation_token_usage_installationId_createdAt_idx" ON "installation_token_usage"("installationId", "createdAt");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "installation_token_usage_createdAt_idx" ON "installation_token_usage"("createdAt");
