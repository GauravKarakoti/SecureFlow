/*
  Warnings:

  - A unique constraint covering the columns `[calendarFeedTokenHash]` on the table `User` will be added. If there are existing duplicate values, this will fail.

*/
-- AlterTable
ALTER TABLE "User" ADD COLUMN     "calendarFeedTokenCreatedAt" TIMESTAMP(3),
ADD COLUMN     "calendarFeedTokenHash" TEXT,
ADD COLUMN     "calendarFeedTokenPrefix" TEXT;

-- CreateIndex
CREATE UNIQUE INDEX "User_calendarFeedTokenHash_key" ON "User"("calendarFeedTokenHash");
