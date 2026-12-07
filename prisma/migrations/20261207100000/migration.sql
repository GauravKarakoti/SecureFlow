-- Record the LLM model identifier used for each scan result (#2494)
ALTER TABLE "ScanResult" ADD COLUMN IF NOT EXISTS "modelUsed" TEXT;
