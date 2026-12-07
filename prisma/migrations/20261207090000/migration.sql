-- AlterTable
ALTER TABLE "FindingTriage" ADD COLUMN     "rotationConfirmedAt" TIMESTAMP(3),
ADD COLUMN     "rotationConfirmedById" TEXT,
ADD COLUMN     "rotationNote" TEXT;
