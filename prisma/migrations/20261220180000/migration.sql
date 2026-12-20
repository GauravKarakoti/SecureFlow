-- Add per-repository opt-in commit email privacy check settings (#3001)
ALTER TABLE "Repository"
  ADD COLUMN IF NOT EXISTS "commitEmailCheckEnabled" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS "commitEmailAllowedDomains" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
