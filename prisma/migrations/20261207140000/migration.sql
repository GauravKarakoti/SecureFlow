-- Record first-seen and last-seen commit metadata per finding fingerprint (#2555)
ALTER TABLE "FindingTriage"
  ADD COLUMN IF NOT EXISTS "firstSeenCommitSha" TEXT,
  ADD COLUMN IF NOT EXISTS "lastSeenCommitSha" TEXT,
  ADD COLUMN IF NOT EXISTS "firstSeenAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "lastSeenAt" TIMESTAMP(3);
