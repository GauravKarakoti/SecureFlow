-- Add per-user/org policy severity override on UserPolicyToggle (#2603)
ALTER TABLE "UserPolicyToggle" ADD COLUMN IF NOT EXISTS "severityOverride" "FindingSeverity";
