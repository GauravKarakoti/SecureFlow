-- AlterTable
ALTER TABLE "Finding"
ADD COLUMN "livenessStatus" TEXT,
ADD COLUMN "livenessCheckedAt" TIMESTAMP(3);

-- AlterTable
ALTER TABLE "installation_settings"
ADD COLUMN "secretLivenessVerificationEnabled" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN "secretLivenessAcknowledgedBy" TEXT,
ADD COLUMN "secretLivenessAcknowledgedAt" TIMESTAMP(3),
ADD COLUMN "secretLivenessAcknowledgedText" TEXT;
