-- Composite keyset pagination indexes for Findings and AuditLog (#2371)
-- Designed from EXPLAIN (ANALYZE, BUFFERS) review of cursor-paginated queries
-- ordered by (createdAt DESC, id DESC) and (timestamp DESC, id DESC).

-- CreateIndex
CREATE INDEX IF NOT EXISTS "Finding_createdAt_id_idx"
  ON "Finding"("createdAt" DESC, "id" DESC);

-- CreateIndex
CREATE INDEX IF NOT EXISTS "Finding_severity_createdAt_id_idx"
  ON "Finding"("severity", "createdAt" DESC, "id" DESC);

-- CreateIndex
CREATE INDEX IF NOT EXISTS "Finding_scanResultId_createdAt_id_idx"
  ON "Finding"("scanResultId", "createdAt" DESC, "id" DESC);

-- CreateIndex
CREATE INDEX IF NOT EXISTS "Finding_scanResultId_severity_createdAt_id_idx"
  ON "Finding"("scanResultId", "severity", "createdAt" DESC, "id" DESC);

-- CreateIndex
CREATE INDEX IF NOT EXISTS "AuditLog_userId_timestamp_id_idx"
  ON "AuditLog"("userId", "timestamp" DESC, "id" DESC);

-- CreateIndex
CREATE INDEX IF NOT EXISTS "AuditLog_userId_action_timestamp_id_idx"
  ON "AuditLog"("userId", "action", "timestamp" DESC, "id" DESC);

-- CreateIndex
CREATE INDEX IF NOT EXISTS "AuditLog_userId_decision_timestamp_id_idx"
  ON "AuditLog"("userId", "decision", "timestamp" DESC, "id" DESC);
