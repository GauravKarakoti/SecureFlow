-- Store per-hunk content + policy hashes on ScanResult for incremental PR synchronize caching (#2368).
ALTER TABLE "ScanResult" ADD COLUMN IF NOT EXISTS "hunkHashes" JSONB;
