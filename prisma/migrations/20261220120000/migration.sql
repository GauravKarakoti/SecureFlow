-- CreateTable
CREATE TABLE "RepositoryGroup" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "color" TEXT DEFAULT '#6366f1',
    "userId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "RepositoryGroup_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RepositoryGroupMember" (
    "id" TEXT NOT NULL,
    "groupId" TEXT NOT NULL,
    "repositoryId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "RepositoryGroupMember_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "RepositoryGroup_userId_idx" ON "RepositoryGroup"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "RepositoryGroup_userId_name_key" ON "RepositoryGroup"("userId", "name");

-- CreateIndex
CREATE INDEX "RepositoryGroupMember_groupId_idx" ON "RepositoryGroupMember"("groupId");

-- CreateIndex
CREATE INDEX "RepositoryGroupMember_repositoryId_idx" ON "RepositoryGroupMember"("repositoryId");

-- CreateIndex
CREATE UNIQUE INDEX "RepositoryGroupMember_groupId_repositoryId_key" ON "RepositoryGroupMember"("groupId", "repositoryId");

-- AddForeignKey
ALTER TABLE "RepositoryGroup" ADD CONSTRAINT "RepositoryGroup_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RepositoryGroupMember" ADD CONSTRAINT "RepositoryGroupMember_groupId_fkey" FOREIGN KEY ("groupId") REFERENCES "RepositoryGroup"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RepositoryGroupMember" ADD CONSTRAINT "RepositoryGroupMember_repositoryId_fkey" FOREIGN KEY ("repositoryId") REFERENCES "Repository"("id") ON DELETE CASCADE ON UPDATE CASCADE;
