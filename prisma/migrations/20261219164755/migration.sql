-- CreateTable
CREATE TABLE "organization_sso_configs" (
    "id" TEXT NOT NULL,
    "organizationSlug" TEXT NOT NULL DEFAULT 'default',
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "providerType" TEXT NOT NULL DEFAULT 'oidc',
    "displayName" TEXT NOT NULL DEFAULT 'Corporate SSO',
    "issuer" TEXT NOT NULL,
    "ssoUrl" TEXT,
    "tokenUrl" TEXT,
    "jwksUri" TEXT,
    "clientId" TEXT,
    "encryptedClientSecret" TEXT,
    "samlCertificatePem" TEXT,
    "audience" TEXT,
    "groupClaimName" TEXT NOT NULL DEFAULT 'groups',
    "groupRoleMappings" JSONB NOT NULL DEFAULT '[]',
    "defaultRole" TEXT NOT NULL DEFAULT 'VIEWER',
    "allowGithubFallback" BOOLEAN NOT NULL DEFAULT true,
    "lastTestedAt" TIMESTAMP(3),
    "lastTestStatus" TEXT,
    "lastTestMessage" TEXT,
    "updatedBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "organization_sso_configs_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "organization_sso_configs_organizationSlug_key" ON "organization_sso_configs"("organizationSlug");

-- CreateIndex
CREATE INDEX "organization_sso_configs_organizationSlug_enabled_idx" ON "organization_sso_configs"("organizationSlug", "enabled");
