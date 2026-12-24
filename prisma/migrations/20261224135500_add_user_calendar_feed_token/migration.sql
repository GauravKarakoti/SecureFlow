-- AlterTable
ALTER TABLE "User" ADD COLUMN "calendarFeedTokenHash" TEXT;
ALTER TABLE "User" ADD COLUMN "calendarFeedTokenPrefix" TEXT;
ALTER TABLE "User" ADD COLUMN "calendarFeedTokenCreatedAt" TIMESTAMP(3);

-- CreateIndex
CREATE UNIQUE INDEX "User_calendarFeedTokenHash_key" ON "User"("calendarFeedTokenHash");
