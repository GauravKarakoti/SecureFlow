-- Add scan start/end timestamps, duration, and LLM token usage telemetry to ScanResult (#2544)
ALTER TABLE "ScanResult"
  ADD COLUMN IF NOT EXISTS "startedAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "completedAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "durationMs" INTEGER,
  ADD COLUMN IF NOT EXISTS "promptTokens" INTEGER,
  ADD COLUMN IF NOT EXISTS "completionTokens" INTEGER,
  ADD COLUMN IF NOT EXISTS "totalTokens" INTEGER;

CREATE INDEX IF NOT EXISTS "ScanResult_completedAt_idx" ON "ScanResult"("completedAt");
