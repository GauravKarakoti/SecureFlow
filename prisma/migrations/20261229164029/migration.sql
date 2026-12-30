-- AlterTable
ALTER TABLE "Finding" ADD COLUMN     "livenessCheckedAt" TIMESTAMP(3),
ADD COLUMN     "livenessStatus" TEXT;

-- AlterTable
ALTER TABLE "installation_settings" ADD COLUMN     "secretLivenessAcknowledgedAt" TIMESTAMP(3),
ADD COLUMN     "secretLivenessAcknowledgedBy" TEXT,
ADD COLUMN     "secretLivenessAcknowledgedText" TEXT,
ADD COLUMN     "secretLivenessVerificationEnabled" BOOLEAN NOT NULL DEFAULT false;
