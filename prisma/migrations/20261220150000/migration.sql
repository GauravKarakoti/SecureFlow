-- CreateEnum / AlterEnum
ALTER TYPE "FindingTriageStatus" ADD VALUE IF NOT EXISTS 'PENDING_APPROVAL';

CREATE TYPE "DismissalApprovalState" AS ENUM ('PENDING', 'APPROVED', 'REJECTED');

-- CreateTable
CREATE TABLE "dismissal_approval_policies" (
    "id" TEXT NOT NULL,
    "scopeKey" TEXT NOT NULL DEFAULT 'default',
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "requiredSeverities" TEXT[] DEFAULT ARRAY['CRITICAL', 'HIGH']::TEXT[],
    "approverRoles" TEXT[] DEFAULT ARRAY['OWNER', 'ADMIN']::TEXT[],
    "approverUserIds" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "updatedById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "dismissal_approval_policies_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "dismissal_approval_requests" (
    "id" TEXT NOT NULL,
    "repositoryId" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "findingId" TEXT,
    "findingSeverity" "FindingSeverity" NOT NULL DEFAULT 'MEDIUM',
    "requestedStatus" "FindingTriageStatus" NOT NULL DEFAULT 'DISMISSED',
    "dismissalReason" "DismissalReason",
    "requestNote" TEXT,
    "expiresAt" TIMESTAMP(3),
    "state" "DismissalApprovalState" NOT NULL DEFAULT 'PENDING',
    "requestedById" TEXT NOT NULL,
    "reviewedById" TEXT,
    "reviewComment" TEXT,
    "reviewedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "dismissal_approval_requests_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "dismissal_approval_policies_scopeKey_key" ON "dismissal_approval_policies"("scopeKey");
CREATE INDEX "dismissal_approval_policies_scopeKey_idx" ON "dismissal_approval_policies"("scopeKey");

CREATE INDEX "dismissal_approval_requests_repositoryId_fingerprint_idx" ON "dismissal_approval_requests"("repositoryId", "fingerprint");
CREATE INDEX "dismissal_approval_requests_state_createdAt_idx" ON "dismissal_approval_requests"("state", "createdAt" DESC);
CREATE INDEX "dismissal_approval_requests_requestedById_idx" ON "dismissal_approval_requests"("requestedById");
CREATE INDEX "dismissal_approval_requests_reviewedById_idx" ON "dismissal_approval_requests"("reviewedById");

-- AddForeignKey
ALTER TABLE "dismissal_approval_requests" ADD CONSTRAINT "dismissal_approval_requests_repositoryId_fkey" FOREIGN KEY ("repositoryId") REFERENCES "Repository"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "dismissal_approval_requests" ADD CONSTRAINT "dismissal_approval_requests_requestedById_fkey" FOREIGN KEY ("requestedById") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "dismissal_approval_requests" ADD CONSTRAINT "dismissal_approval_requests_reviewedById_fkey" FOREIGN KEY ("reviewedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
