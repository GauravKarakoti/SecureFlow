-- EXPLAIN benchmark for Findings & AuditLog cursor-based keyset pagination (#2371).
-- Verifies Index Scan usage on 100k+ seeded rows with composite (createdAt DESC, id DESC)
-- and (userId, timestamp DESC, id DESC) indexes from migration 20261202140000.

EXPLAIN (ANALYZE, BUFFERS)
SELECT f.id, f.severity, f.type, f."fileLocation", f."createdAt"
FROM "Finding" f
JOIN "ScanResult" s ON s.id = f."scanResultId"
JOIN "PullRequest" p ON p.id = s."pullRequestId"
JOIN "Repository" r ON r.id = p."repositoryId"
WHERE r."userId" = 'bench-user-1'
  AND f.severity = 'CRITICAL'
  AND (
    f."createdAt" < timestamp '2026-12-01 00:00:00'
    OR (f."createdAt" = timestamp '2026-12-01 00:00:00' AND f.id < 'finding-cursor-1')
  )
ORDER BY f."createdAt" DESC, f.id DESC
LIMIT 26;

EXPLAIN (ANALYZE, BUFFERS)
SELECT id, action, resource, decision, "timestamp"
FROM "AuditLog"
WHERE "userId" = 'bench-user-1'
  AND action = 'SCAN'
  AND (
    "timestamp" < timestamp '2026-12-01 00:00:00'
    OR ("timestamp" = timestamp '2026-12-01 00:00:00' AND id < 'audit-cursor-1')
  )
ORDER BY "timestamp" DESC, id DESC
LIMIT 26;
