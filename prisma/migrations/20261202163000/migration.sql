-- Per-repository PR skip settings for draft PRs and skip-secureflow labels (#2369)

-- AlterTable
ALTER TABLE "Repository"
  ADD COLUMN IF NOT EXISTS "skipDrafts" BOOLEAN,
  ADD COLUMN IF NOT EXISTS "skipLabelEnabled" BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN IF NOT EXISTS "skipLabel" TEXT NOT NULL DEFAULT 'skip-secureflow';
