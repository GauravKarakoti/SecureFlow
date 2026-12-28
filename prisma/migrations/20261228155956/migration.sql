-- AlterTable
ALTER TABLE "scan_cache" ADD COLUMN     "promptVersion" TEXT,
ADD COLUMN     "rulesetVersion" TEXT,
ADD COLUMN     "tenantId" TEXT NOT NULL DEFAULT 'global';

-- CreateTable
CREATE TABLE "organization_policy_sets" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "organizationSlug" TEXT NOT NULL DEFAULT 'default',
    "name" TEXT NOT NULL DEFAULT 'Organization Default Policy Set',
    "gateBlockOn" TEXT,
    "gateReviewOn" TEXT,
    "minCommentConfidence" TEXT,
    "minBlockingConfidence" TEXT,
    "filterBlocking" BOOLEAN,
    "includeDefaults" BOOLEAN,
    "skipDrafts" BOOLEAN,
    "requestChangesOnCritical" BOOLEAN,
    "commitEmailCheckEnabled" BOOLEAN,
    "enabledPresets" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "lockedSettings" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "lockedPolicyIds" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "updatedBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "organization_policy_sets_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "organization_policy_rules" (
    "id" TEXT NOT NULL,
    "policySetId" TEXT NOT NULL,
    "policyTemplateId" TEXT NOT NULL,
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "severityOverride" "FindingSeverity",
    "enforcementMode" "PolicyEnforcementMode",
    "isLocked" BOOLEAN NOT NULL DEFAULT false,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "organization_policy_rules_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "repository_policy_overrides" (
    "id" TEXT NOT NULL,
    "repositoryId" TEXT NOT NULL,
    "gateBlockOn" TEXT,
    "gateReviewOn" TEXT,
    "minCommentConfidence" TEXT,
    "minBlockingConfidence" TEXT,
    "filterBlocking" BOOLEAN,
    "includeDefaults" BOOLEAN,
    "skipDrafts" BOOLEAN,
    "requestChangesOnCritical" BOOLEAN,
    "commitEmailCheckEnabled" BOOLEAN,
    "enabledPresets" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "hasPresetsOverride" BOOLEAN NOT NULL DEFAULT false,
    "updatedBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "repository_policy_overrides_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "repository_policy_rule_overrides" (
    "id" TEXT NOT NULL,
    "repositoryId" TEXT NOT NULL,
    "policyTemplateId" TEXT NOT NULL,
    "isActive" BOOLEAN,
    "severityOverride" "FindingSeverity",
    "enforcementMode" "PolicyEnforcementMode",
    "updatedBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "repository_policy_rule_overrides_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "organization_policy_sets_userId_idx" ON "organization_policy_sets"("userId");

-- CreateIndex
CREATE INDEX "organization_policy_sets_organizationSlug_idx" ON "organization_policy_sets"("organizationSlug");

-- CreateIndex
CREATE UNIQUE INDEX "organization_policy_sets_userId_organizationSlug_key" ON "organization_policy_sets"("userId", "organizationSlug");

-- CreateIndex
CREATE INDEX "organization_policy_rules_policySetId_idx" ON "organization_policy_rules"("policySetId");

-- CreateIndex
CREATE INDEX "organization_policy_rules_policyTemplateId_idx" ON "organization_policy_rules"("policyTemplateId");

-- CreateIndex
CREATE UNIQUE INDEX "organization_policy_rules_policySetId_policyTemplateId_key" ON "organization_policy_rules"("policySetId", "policyTemplateId");

-- CreateIndex
CREATE UNIQUE INDEX "repository_policy_overrides_repositoryId_key" ON "repository_policy_overrides"("repositoryId");

-- CreateIndex
CREATE INDEX "repository_policy_rule_overrides_repositoryId_idx" ON "repository_policy_rule_overrides"("repositoryId");

-- CreateIndex
CREATE INDEX "repository_policy_rule_overrides_policyTemplateId_idx" ON "repository_policy_rule_overrides"("policyTemplateId");

-- CreateIndex
CREATE UNIQUE INDEX "repository_policy_rule_overrides_repositoryId_policyTemplat_key" ON "repository_policy_rule_overrides"("repositoryId", "policyTemplateId");

-- CreateIndex
CREATE INDEX "scan_cache_tenantId_idx" ON "scan_cache"("tenantId");

-- CreateIndex
CREATE INDEX "scan_cache_tenantId_expiresAt_idx" ON "scan_cache"("tenantId", "expiresAt");

-- AddForeignKey
ALTER TABLE "organization_policy_sets" ADD CONSTRAINT "organization_policy_sets_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "organization_policy_rules" ADD CONSTRAINT "organization_policy_rules_policySetId_fkey" FOREIGN KEY ("policySetId") REFERENCES "organization_policy_sets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "organization_policy_rules" ADD CONSTRAINT "organization_policy_rules_policyTemplateId_fkey" FOREIGN KEY ("policyTemplateId") REFERENCES "PolicyTemplate"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "repository_policy_overrides" ADD CONSTRAINT "repository_policy_overrides_repositoryId_fkey" FOREIGN KEY ("repositoryId") REFERENCES "Repository"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "repository_policy_rule_overrides" ADD CONSTRAINT "repository_policy_rule_overrides_repositoryId_fkey" FOREIGN KEY ("repositoryId") REFERENCES "Repository"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "repository_policy_rule_overrides" ADD CONSTRAINT "repository_policy_rule_overrides_policyTemplateId_fkey" FOREIGN KEY ("policyTemplateId") REFERENCES "PolicyTemplate"("id") ON DELETE CASCADE ON UPDATE CASCADE;
