-- Add explicit FindingSource enum and column so baseline findings are tagged source=BASELINE
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'FindingSource') THEN
    CREATE TYPE "FindingSource" AS ENUM ('PR', 'BASELINE', 'POST_MERGE');
  END IF;
END
$$;

ALTER TABLE "Finding"
  ADD COLUMN IF NOT EXISTS "source" "FindingSource" NOT NULL DEFAULT 'PR';

UPDATE "Finding"
  SET "source" = 'BASELINE'
  WHERE ("isBaseline" = true OR "tag" = 'BASELINE') AND "source" <> 'BASELINE';

UPDATE "Finding"
  SET "source" = 'POST_MERGE'
  WHERE "tag" = 'POST_MERGE' AND "source" = 'PR';

CREATE INDEX IF NOT EXISTS "Finding_source_idx" ON "Finding"("source");
