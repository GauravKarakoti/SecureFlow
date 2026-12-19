-- AlterEnum
ALTER TYPE "NotificationType" ADD VALUE 'SECURITY_ALERT';

-- CreateTable
CREATE TABLE "security_events" (
    "id" TEXT NOT NULL,
    "type" TEXT NOT NULL DEFAULT 'WEBHOOK_SIGNATURE_REJECTED',
    "sourceHash" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "deliveryId" TEXT,
    "eventType" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "security_events_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "security_events_type_createdAt_idx" ON "security_events"("type", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "security_events_sourceHash_createdAt_idx" ON "security_events"("sourceHash", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "security_events_createdAt_idx" ON "security_events"("createdAt" DESC);
