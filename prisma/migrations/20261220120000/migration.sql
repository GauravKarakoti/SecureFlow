-- Composite dashboard filter & time-range indexes for Finding and AuditLog (#2495)
-- Uses IF NOT EXISTS so the migration applies idempotently on existing databases.

-- Finding: per-scan / pull-request findings filtered by type and date
CREATE INDEX IF NOT EXISTS "Finding_scanResultId_type_createdAt_idx"
  ON "Finding"("scanResultId", "type", "createdAt" DESC);

-- Finding: dashboard findings & analytics filtered by type + severity + date window
CREATE INDEX IF NOT EXISTS "Finding_type_severity_createdAt_idx"
  ON "Finding"("type", "severity", "createdAt" DESC);

-- Finding: tabbed views (tag = 'BASELINE' | 'POST_MERGE') filtered by severity + date
CREATE INDEX IF NOT EXISTS "Finding_tag_severity_createdAt_idx"
  ON "Finding"("tag", "severity", "createdAt" DESC);

-- Finding: source-filtered findings (PR | BASELINE | POST_MERGE) by severity + date
CREATE INDEX IF NOT EXISTS "Finding_source_severity_createdAt_idx"
  ON "Finding"("source", "severity", "createdAt" DESC);

-- Finding: file-path scoped findings with newest-first tiebreaker
CREATE INDEX IF NOT EXISTS "Finding_fileLocation_createdAt_idx"
  ON "Finding"("fileLocation", "createdAt" DESC);

-- AuditLog: global/admin chronological keyset export & listing (timestamp DESC, id DESC)
CREATE INDEX IF NOT EXISTS "AuditLog_timestamp_id_idx"
  ON "AuditLog"("timestamp" DESC, "id" DESC);

-- AuditLog: time-ordered queries filtered by decision
CREATE INDEX IF NOT EXISTS "AuditLog_decision_timestamp_idx"
  ON "AuditLog"("decision", "timestamp" DESC);

-- AuditLog: time-ordered queries filtered by actor
CREATE INDEX IF NOT EXISTS "AuditLog_actor_timestamp_idx"
  ON "AuditLog"("actor", "timestamp" DESC);

-- AuditLog: user-scoped dashboard queries combining action + decision + date range
CREATE INDEX IF NOT EXISTS "AuditLog_userId_action_decision_timestamp_idx"
  ON "AuditLog"("userId", "action", "decision", "timestamp" DESC);
