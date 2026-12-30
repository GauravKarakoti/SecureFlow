-- =============================================================================
-- Multi-Tenant Installation Row-Level Security (RLS) (#3258)
--
-- Enforces database-level installation isolation across all tenant-scoped tables
-- keyed on transaction-local session variables:
--   app.current_installation_id  (e.g. '12345' or 'default')
--   app.rls_bypass               ('on' only inside audited maintenance/admin jobs)
--
-- Because policies check `current_setting(..., true)` set via `set_config(..., true)`
-- inside transactions, tenant context never leaks across pooled connections.
-- =============================================================================

-- 1. Create non-superuser / NOBYPASSRLS application role when running as a privileged DB owner.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'secureflow_app') THEN
    CREATE ROLE secureflow_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
  ELSE
    ALTER ROLE secureflow_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
  END IF;
EXCEPTION
  WHEN insufficient_privilege THEN
    NULL;
END
$$;

DO $$
BEGIN
  GRANT USAGE ON SCHEMA public TO secureflow_app;
  GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO secureflow_app;
  GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO secureflow_app;
  ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO secureflow_app;
  ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO secureflow_app;
EXCEPTION
  WHEN insufficient_privilege THEN
    NULL;
END
$$;

-- 2. Session-variable helper functions (fail closed when no installation context is set).
CREATE OR REPLACE FUNCTION public.secureflow_current_installation_id()
RETURNS TEXT
LANGUAGE SQL
STABLE
AS $$
  SELECT NULLIF(btrim(current_setting('app.current_installation_id', true)), '');
$$;

CREATE OR REPLACE FUNCTION public.secureflow_rls_bypass_enabled()
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
AS $$
  SELECT lower(COALESCE(current_setting('app.rls_bypass', true), '')) IN ('on', 'true', '1');
$$;

-- 3. Enable RLS and create tenant isolation policies across all tenant-scoped tables.

-- Direct installationId tables
ALTER TABLE "Repository" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'Repository' AND policyname = 'tenant_isolation_repository'
  ) THEN
    CREATE POLICY tenant_isolation_repository ON "Repository"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR ("installationId" IS NOT NULL AND "installationId" = public.secureflow_current_installation_id())
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR ("installationId" IS NOT NULL AND "installationId" = public.secureflow_current_installation_id())
      );
  END IF;
END
$$;

ALTER TABLE "webhook_deliveries" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'webhook_deliveries' AND policyname = 'tenant_isolation_webhook_deliveries'
  ) THEN
    CREATE POLICY tenant_isolation_webhook_deliveries ON "webhook_deliveries"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR ("installationId" IS NOT NULL AND "installationId" = public.secureflow_current_installation_id())
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR ("installationId" IS NOT NULL AND "installationId" = public.secureflow_current_installation_id())
      );
  END IF;
END
$$;

ALTER TABLE "installation_settings" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'installation_settings' AND policyname = 'tenant_isolation_installation_settings'
  ) THEN
    CREATE POLICY tenant_isolation_installation_settings ON "installation_settings"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR "installationId" = public.secureflow_current_installation_id()
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR "installationId" = public.secureflow_current_installation_id()
      );
  END IF;
END
$$;

ALTER TABLE "installation_token_usage" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'installation_token_usage' AND policyname = 'tenant_isolation_installation_token_usage'
  ) THEN
    CREATE POLICY tenant_isolation_installation_token_usage ON "installation_token_usage"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR "installationId" = public.secureflow_current_installation_id()
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR "installationId" = public.secureflow_current_installation_id()
      );
  END IF;
END
$$;

ALTER TABLE "backup_index_records" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'backup_index_records' AND policyname = 'tenant_isolation_backup_index_records'
  ) THEN
    CREATE POLICY tenant_isolation_backup_index_records ON "backup_index_records"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR "installationId" = public.secureflow_current_installation_id()
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR "installationId" = public.secureflow_current_installation_id()
      );
  END IF;
END
$$;

ALTER TABLE "scan_cache" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'scan_cache' AND policyname = 'tenant_isolation_scan_cache'
  ) THEN
    CREATE POLICY tenant_isolation_scan_cache ON "scan_cache"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR "tenantId" = public.secureflow_current_installation_id()
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR "tenantId" = public.secureflow_current_installation_id()
      );
  END IF;
END
$$;

-- Repository-linked tables
ALTER TABLE "PullRequest" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'PullRequest' AND policyname = 'tenant_isolation_pull_request'
  ) THEN
    CREATE POLICY tenant_isolation_pull_request ON "PullRequest"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;

ALTER TABLE "FindingTriage" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'FindingTriage' AND policyname = 'tenant_isolation_finding_triage'
  ) THEN
    CREATE POLICY tenant_isolation_finding_triage ON "FindingTriage"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;

ALTER TABLE "stored_scan_inputs" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'stored_scan_inputs' AND policyname = 'tenant_isolation_stored_scan_inputs'
  ) THEN
    CREATE POLICY tenant_isolation_stored_scan_inputs ON "stored_scan_inputs"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;

ALTER TABLE "dismissal_approval_requests" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'dismissal_approval_requests' AND policyname = 'tenant_isolation_dismissal_approval_requests'
  ) THEN
    CREATE POLICY tenant_isolation_dismissal_approval_requests ON "dismissal_approval_requests"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;

ALTER TABLE "repository_policy_overrides" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'repository_policy_overrides' AND policyname = 'tenant_isolation_repository_policy_overrides'
  ) THEN
    CREATE POLICY tenant_isolation_repository_policy_overrides ON "repository_policy_overrides"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;

ALTER TABLE "repository_policy_rule_overrides" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'repository_policy_rule_overrides' AND policyname = 'tenant_isolation_repository_policy_rule_overrides'
  ) THEN
    CREATE POLICY tenant_isolation_repository_policy_rule_overrides ON "repository_policy_rule_overrides"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;

ALTER TABLE "RepositoryGroupMember" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'RepositoryGroupMember' AND policyname = 'tenant_isolation_repository_group_member'
  ) THEN
    CREATE POLICY tenant_isolation_repository_group_member ON "RepositoryGroupMember"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Repository" r
          WHERE r."id" = "repositoryId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;

ALTER TABLE "WebhookEvent" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'WebhookEvent' AND policyname = 'tenant_isolation_webhook_event'
  ) THEN
    CREATE POLICY tenant_isolation_webhook_event ON "WebhookEvent"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR (
          "repositoryId" IS NOT NULL
          AND EXISTS (
            SELECT 1 FROM "Repository" r
            WHERE r."id" = "repositoryId"
              AND r."installationId" = public.secureflow_current_installation_id()
          )
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR (
          "repositoryId" IS NOT NULL
          AND EXISTS (
            SELECT 1 FROM "Repository" r
            WHERE r."id" = "repositoryId"
              AND r."installationId" = public.secureflow_current_installation_id()
          )
        )
      );
  END IF;
END
$$;

ALTER TABLE "ScanJob" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'ScanJob' AND policyname = 'tenant_isolation_scan_job'
  ) THEN
    CREATE POLICY tenant_isolation_scan_job ON "ScanJob"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR (
          "repositoryId" IS NOT NULL
          AND EXISTS (
            SELECT 1 FROM "Repository" r
            WHERE r."id" = "repositoryId"
              AND r."installationId" = public.secureflow_current_installation_id()
          )
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR (
          "repositoryId" IS NOT NULL
          AND EXISTS (
            SELECT 1 FROM "Repository" r
            WHERE r."id" = "repositoryId"
              AND r."installationId" = public.secureflow_current_installation_id()
          )
        )
      );
  END IF;
END
$$;

-- Transitive PullRequest -> Repository tables
ALTER TABLE "ScanResult" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'ScanResult' AND policyname = 'tenant_isolation_scan_result'
  ) THEN
    CREATE POLICY tenant_isolation_scan_result ON "ScanResult"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "PullRequest" pr
          JOIN "Repository" r ON r."id" = pr."repositoryId"
          WHERE pr."id" = "pullRequestId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "PullRequest" pr
          JOIN "Repository" r ON r."id" = pr."repositoryId"
          WHERE pr."id" = "pullRequestId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;

-- Transitive ScanResult -> PullRequest -> Repository tables
ALTER TABLE "Finding" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'Finding' AND policyname = 'tenant_isolation_finding'
  ) THEN
    CREATE POLICY tenant_isolation_finding ON "Finding"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "ScanResult" sr
          JOIN "PullRequest" pr ON pr."id" = sr."pullRequestId"
          JOIN "Repository" r ON r."id" = pr."repositoryId"
          WHERE sr."id" = "scanResultId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "ScanResult" sr
          JOIN "PullRequest" pr ON pr."id" = sr."pullRequestId"
          JOIN "Repository" r ON r."id" = pr."repositoryId"
          WHERE sr."id" = "scanResultId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;

-- Transitive Finding -> ScanResult -> PullRequest -> Repository tables
ALTER TABLE "FindingNote" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'FindingNote' AND policyname = 'tenant_isolation_finding_note'
  ) THEN
    CREATE POLICY tenant_isolation_finding_note ON "FindingNote"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Finding" f
          JOIN "ScanResult" sr ON sr."id" = f."scanResultId"
          JOIN "PullRequest" pr ON pr."id" = sr."pullRequestId"
          JOIN "Repository" r ON r."id" = pr."repositoryId"
          WHERE f."id" = "findingId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Finding" f
          JOIN "ScanResult" sr ON sr."id" = f."scanResultId"
          JOIN "PullRequest" pr ON pr."id" = sr."pullRequestId"
          JOIN "Repository" r ON r."id" = pr."repositoryId"
          WHERE f."id" = "findingId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;

ALTER TABLE "remediation_patches" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'remediation_patches' AND policyname = 'tenant_isolation_remediation_patches'
  ) THEN
    CREATE POLICY tenant_isolation_remediation_patches ON "remediation_patches"
      USING (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Finding" f
          JOIN "ScanResult" sr ON sr."id" = f."scanResultId"
          JOIN "PullRequest" pr ON pr."id" = sr."pullRequestId"
          JOIN "Repository" r ON r."id" = pr."repositoryId"
          WHERE f."id" = "findingId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      )
      WITH CHECK (
        public.secureflow_rls_bypass_enabled()
        OR EXISTS (
          SELECT 1 FROM "Finding" f
          JOIN "ScanResult" sr ON sr."id" = f."scanResultId"
          JOIN "PullRequest" pr ON pr."id" = sr."pullRequestId"
          JOIN "Repository" r ON r."id" = pr."repositoryId"
          WHERE f."id" = "findingId"
            AND r."installationId" = public.secureflow_current_installation_id()
        )
      );
  END IF;
END
$$;
