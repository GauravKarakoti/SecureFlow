-- CreateIndex
CREATE INDEX "AuditLog_timestamp_id_idx" ON "AuditLog"("timestamp" DESC, "id" DESC);

-- CreateIndex
CREATE INDEX "AuditLog_decision_timestamp_idx" ON "AuditLog"("decision", "timestamp" DESC);

-- CreateIndex
CREATE INDEX "AuditLog_actor_timestamp_idx" ON "AuditLog"("actor", "timestamp" DESC);

-- CreateIndex
CREATE INDEX "AuditLog_userId_action_decision_timestamp_idx" ON "AuditLog"("userId", "action", "decision", "timestamp" DESC);

-- CreateIndex
CREATE INDEX "Finding_scanResultId_type_createdAt_idx" ON "Finding"("scanResultId", "type", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "Finding_type_severity_createdAt_idx" ON "Finding"("type", "severity", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "Finding_tag_severity_createdAt_idx" ON "Finding"("tag", "severity", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "Finding_source_severity_createdAt_idx" ON "Finding"("source", "severity", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "Finding_fileLocation_createdAt_idx" ON "Finding"("fileLocation", "createdAt" DESC);
