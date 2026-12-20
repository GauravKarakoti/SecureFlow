-- Before/after EXPLAIN (ANALYZE, BUFFERS) benchmark for composite indexes (#2495).
-- Run only against a disposable PostgreSQL database with baseline migrations applied.
-- Everything (seed data, indexes, temp functions) is rolled back at the end.
\set ON_ERROR_STOP on
\timing on
BEGIN;

INSERT INTO "User" (id, "updatedAt")
SELECT 'bench-2495-user-' || i, now() FROM generate_series(1, 20) i;
INSERT INTO "Repository" (id, "githubId", "fullName", owner, "userId")
SELECT 'bench-2495-repo-' || i, 9200000000 + i, 'benchmark/repo-' || i,
       'benchmark', 'bench-2495-user-' || ((i - 1) % 20 + 1) FROM generate_series(1, 40) i;
INSERT INTO "PullRequest" (id, "githubId", "prNumber", title, "repositoryId")
SELECT 'bench-2495-pr-' || i, 9200000000 + i, (i - 1) % 25 + 1,
       'Synthetic benchmark PR', 'bench-2495-repo-' || ((i - 1) % 40 + 1)
FROM generate_series(1, 400) i;
INSERT INTO "ScanResult" (id, "pullRequestId", "riskScore")
SELECT 'bench-2495-scan-' || i, 'bench-2495-pr-' || i, 50
FROM generate_series(1, 400) i;

INSERT INTO "Finding" (id, "scanResultId", type, severity, "fileLocation", tag, source, "createdAt")
SELECT 'bench-2495-finding-' || i,
       'bench-2495-scan-' || ((i - 1) % 400 + 1),
       (ARRAY['SECRET','VULNERABILITY','MISCONFIG'])[i % 3 + 1]::"FindingType",
       (ARRAY['CRITICAL','HIGH','MEDIUM','LOW','INFO'])[i % 5 + 1]::"FindingSeverity",
       'src/module-' || (i % 50) || '.ts',
       CASE WHEN i % 10 = 0 THEN 'BASELINE' ELSE NULL END,
       CASE WHEN i % 10 = 0 THEN 'BASELINE'::"FindingSource" ELSE 'PR'::"FindingSource" END,
       timestamp '2026-01-01' + (i % 180) * interval '1 day' + (i % 3600) * interval '1 second'
FROM generate_series(1, 200000) i;

INSERT INTO "AuditLog" (id, "userId", actor, action, resource, decision, "timestamp")
SELECT 'bench-2495-audit-' || i,
       'bench-2495-user-' || ((i - 1) % 20 + 1),
       'actor-' || (i % 15),
       (ARRAY['SCAN','POLICY_UPDATE','FINDING_DISMISS','LOGIN'])[i % 4 + 1],
       'acme/repo-' || (i % 40),
       (ARRAY['ALLOW','BLOCK','WARN'])[i % 3 + 1],
       timestamp '2026-01-01' + (i % 180) * interval '1 day' + (i % 3600) * interval '1 second'
FROM generate_series(1, 200000) i;

ANALYZE "User", "Repository", "PullRequest", "ScanResult", "Finding", "AuditLog";

CREATE TEMP TABLE benchmark_queries (name text, sql text);
INSERT INTO benchmark_queries VALUES
('finding_type_severity_date', $q$
 SELECT id, type, severity, "createdAt" FROM "Finding"
 WHERE type = 'SECRET' AND severity = 'CRITICAL'
   AND "createdAt" >= timestamp '2026-05-01' AND "createdAt" <= timestamp '2026-06-30'
 ORDER BY "createdAt" DESC LIMIT 50
$q$),
('finding_scan_type_date', $q$
 SELECT id, severity, "createdAt" FROM "Finding"
 WHERE "scanResultId" = 'bench-2495-scan-1' AND type = 'SECRET'
 ORDER BY "createdAt" DESC LIMIT 25
$q$),
('finding_tag_severity_date', $q$
 SELECT id, severity, "createdAt" FROM "Finding"
 WHERE tag = 'BASELINE' AND severity = 'CRITICAL'
 ORDER BY "createdAt" DESC LIMIT 50
$q$),
('audit_global_timestamp_id', $q$
 SELECT id, action, "timestamp" FROM "AuditLog"
 WHERE "timestamp" >= timestamp '2026-05-01'
 ORDER BY "timestamp" DESC, id DESC LIMIT 50
$q$),
('audit_user_action_decision_date', $q$
 SELECT id, action, decision, "timestamp" FROM "AuditLog"
 WHERE "userId" = 'bench-2495-user-1' AND action = 'SCAN' AND decision = 'BLOCK'
 ORDER BY "timestamp" DESC LIMIT 25
$q$);

CREATE TEMP TABLE benchmark_results (phase text, name text, plan jsonb);
CREATE TEMP TABLE benchmark_fingerprints (phase text, name text, fingerprint text);

DO $$
DECLARE q record; p jsonb; fp text;
BEGIN
  FOR q IN SELECT * FROM benchmark_queries LOOP
    EXECUTE 'SELECT md5(coalesce(string_agg(id, '','' ORDER BY id), '''')) FROM (' || q.sql || ') res' INTO fp;
    INSERT INTO benchmark_fingerprints VALUES ('before', q.name, fp);
    EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ' || q.sql INTO p;
    INSERT INTO benchmark_results VALUES ('before', q.name, p);
  END LOOP;
END $$;

\ir ../../prisma/migrations/20261220120000/migration.sql
ANALYZE "Finding", "AuditLog";

DO $$
DECLARE q record; p jsonb; fp text;
BEGIN
  FOR q IN SELECT * FROM benchmark_queries LOOP
    EXECUTE 'SELECT md5(coalesce(string_agg(id, '','' ORDER BY id), '''')) FROM (' || q.sql || ') res' INTO fp;
    INSERT INTO benchmark_fingerprints VALUES ('after', q.name, fp);
    EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ' || q.sql INTO p;
    INSERT INTO benchmark_results VALUES ('after', q.name, p);
  END LOOP;
END $$;

DO $$ BEGIN
  IF EXISTS (SELECT name FROM benchmark_fingerprints GROUP BY name HAVING count(DISTINCT fingerprint) <> 1) THEN
    RAISE EXCEPTION 'Query results diverged after adding composite indexes';
  END IF;
END $$;

SELECT phase, name,
       (plan->0->'Plan'->>'Node Type') AS root_node,
       (plan->0->>'Execution Time')::numeric(10,3) AS exec_ms
FROM benchmark_results ORDER BY name, phase;

ROLLBACK;
