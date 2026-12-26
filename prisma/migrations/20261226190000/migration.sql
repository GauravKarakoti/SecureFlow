-- CreateEnum
CREATE TYPE "PolicyEnforcementMode" AS ENUM ('ENFORCE', 'SHADOW');

-- AlterTable
ALTER TABLE "PolicyTemplate" ADD COLUMN     "enforcementMode" "PolicyEnforcementMode" NOT NULL DEFAULT 'ENFORCE';

-- AlterTable
ALTER TABLE "UserPolicyToggle" ADD COLUMN     "enforcementMode" "PolicyEnforcementMode";

-- AlterTable
ALTER TABLE "PolicyVersion" ADD COLUMN     "enforcementMode" "PolicyEnforcementMode";

-- AlterTable
ALTER TABLE "Finding" ADD COLUMN     "isShadow" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "shadowPolicyId" TEXT,
ADD COLUMN     "shadowPolicyName" TEXT;

-- CreateIndex
CREATE INDEX "Finding_isShadow_idx" ON "Finding"("isShadow");

-- CreateIndex
CREATE INDEX "Finding_shadowPolicyId_idx" ON "Finding"("shadowPolicyId");
