-- Track webhook completion timestamp on WebhookEvent for atomic DB deduplication and retry-safe release (#2354).
ALTER TABLE "WebhookEvent" ADD COLUMN IF NOT EXISTS "processedAt" TIMESTAMP(3);
CREATE INDEX IF NOT EXISTS "WebhookEvent_processedAt_idx" ON "WebhookEvent"("processedAt");
