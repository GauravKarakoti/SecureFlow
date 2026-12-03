-- Track enabled state and changeType (CREATE, EDIT, TOGGLE, RESTORE, IMPORT) on PolicyVersion (#2407)
ALTER TABLE "PolicyVersion"
  ADD COLUMN IF NOT EXISTS "isActive" BOOLEAN,
  ADD COLUMN IF NOT EXISTS "changeType" TEXT;
