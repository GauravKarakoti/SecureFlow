-- AlterTable
ALTER TABLE "AuditLog" ADD COLUMN     "actor" TEXT;

-- CreateIndex
CREATE INDEX "AuditLog_userId_actor_idx" ON "AuditLog"("userId", "actor");

-- CreateIndex
CREATE INDEX "AuditLog_userId_actor_timestamp_id_idx" ON "AuditLog"("userId", "actor", "timestamp" DESC, "id" DESC);
