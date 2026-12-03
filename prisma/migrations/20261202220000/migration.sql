-- Multi-channel real-time chat alert webhooks (Slack, Discord, Microsoft Teams) (#2357)

-- CreateTable
CREATE TABLE IF NOT EXISTS "chat_alert_channels" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "organizationLogin" TEXT,
    "name" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "encryptedUrl" TEXT NOT NULL,
    "maskedUrl" TEXT NOT NULL,
    "minSeverity" TEXT NOT NULL DEFAULT 'HIGH',
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "lastStatus" TEXT,
    "lastError" TEXT,
    "lastSentAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "chat_alert_channels_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX IF NOT EXISTS "chat_alert_channels_userId_enabled_idx" ON "chat_alert_channels"("userId", "enabled");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "chat_alert_channels_organizationLogin_idx" ON "chat_alert_channels"("organizationLogin");

-- AddForeignKey
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'chat_alert_channels_userId_fkey'
    ) THEN
        ALTER TABLE "chat_alert_channels"
        ADD CONSTRAINT "chat_alert_channels_userId_fkey"
        FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
    END IF;
END $$;
