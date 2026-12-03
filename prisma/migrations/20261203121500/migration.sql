-- CreateEnum
CREATE TYPE "OrganizationMemberRole" AS ENUM ('OWNER', 'ADMIN', 'VIEWER');

-- CreateTable
CREATE TABLE "OrganizationMember" (
    "id" TEXT NOT NULL,
    "organizationSlug" TEXT NOT NULL DEFAULT 'default',
    "userId" TEXT NOT NULL,
    "role" "OrganizationMemberRole" NOT NULL DEFAULT 'OWNER',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "OrganizationMember_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "OrganizationMember_userId_key" ON "OrganizationMember"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "OrganizationMember_organizationSlug_userId_key" ON "OrganizationMember"("organizationSlug", "userId");

-- CreateIndex
CREATE INDEX "OrganizationMember_userId_idx" ON "OrganizationMember"("userId");

-- CreateIndex
CREATE INDEX "OrganizationMember_organizationSlug_role_idx" ON "OrganizationMember"("organizationSlug", "role");

-- AddForeignKey
ALTER TABLE "OrganizationMember" ADD CONSTRAINT "OrganizationMember_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Backfill all existing users as OWNER so existing installations continue working cleanly.
INSERT INTO "OrganizationMember" ("id", "organizationSlug", "userId", "role", "createdAt", "updatedAt")
SELECT
    CONCAT('orgm_', u."id"),
    'default',
    u."id",
    'OWNER'::"OrganizationMemberRole",
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP
FROM "User" u
ON CONFLICT ("userId") DO NOTHING;
