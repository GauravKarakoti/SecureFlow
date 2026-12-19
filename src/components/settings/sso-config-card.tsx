"use client";

import { memo, useState } from "react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Building2, CheckCircle2, KeyRound, Plus, Save, Trash2, XCircle } from "lucide-react";
import type { GroupRoleMapping, OrganizationSsoConfigView, SsoProviderType } from "@/lib/auth/sso";
import type { InstallationRole } from "@/lib/auth/permissions";

const ROLES: readonly InstallationRole[] = ["VIEWER", "TRIAGER", "USER", "ADMIN", "OWNER"];

interface SsoConfigCardProps {
  initialConfig?: OrganizationSsoConfigView | null;
  canEdit?: boolean;
}

function SsoConfigCard({ initialConfig = null, canEdit = true }: SsoConfigCardProps) {
  const [enabled, setEnabled] = useState(initialConfig?.enabled ?? false);
  const [providerType, setProviderType] = useState<SsoProviderType>(
    initialConfig?.providerType ?? "oidc",
  );
  const [displayName, setDisplayName] = useState(initialConfig?.displayName ?? "Corporate SSO");
  const [issuer, setIssuer] = useState(initialConfig?.issuer ?? "");
  const [ssoUrl, setSsoUrl] = useState(initialConfig?.ssoUrl ?? "");
  const [tokenUrl, setTokenUrl] = useState(initialConfig?.tokenUrl ?? "");
  const [jwksUri, setJwksUri] = useState(initialConfig?.jwksUri ?? "");
  const [clientId, setClientId] = useState(initialConfig?.clientId ?? "");
  const [clientSecret, setClientSecret] = useState("");
  const [hasClientSecret, setHasClientSecret] = useState(initialConfig?.hasClientSecret ?? false);
  const [samlCertificatePem, setSamlCertificatePem] = useState(
    initialConfig?.samlCertificatePem ?? "",
  );
  const [audience, setAudience] = useState(initialConfig?.audience ?? "");
  const [groupClaimName, setGroupClaimName] = useState(initialConfig?.groupClaimName ?? "groups");
  const [defaultRole, setDefaultRole] = useState<InstallationRole>(
    initialConfig?.defaultRole ?? "VIEWER",
  );
  const [allowGithubFallback, setAllowGithubFallback] = useState(
    initialConfig?.allowGithubFallback ?? true,
  );
  const [mappings, setMappings] = useState<GroupRoleMapping[]>(
    initialConfig?.groupRoleMappings ?? [{ group: "security-admins", role: "ADMIN" }],
  );
  const [testResult, setTestResult] = useState<{ ok: boolean; message: string } | null>(
    initialConfig?.lastTestMessage
      ? {
          ok: initialConfig.lastTestStatus === "ok",
          message: initialConfig.lastTestMessage,
        }
      : null,
  );
  const [isPending, setIsPending] = useState(false);

  const applyTemplate = (template: "okta-oidc" | "entra-oidc" | "saml") => {
    if (template === "okta-oidc") {
      setProviderType("oidc");
      setDisplayName("Okta");
      setGroupClaimName("groups");
      if (!issuer) setIssuer("https://your-org.okta.com/oauth2/default");
    } else if (template === "entra-oidc") {
      setProviderType("oidc");
      setDisplayName("Microsoft Entra ID");
      setGroupClaimName("groups");
      if (!issuer) setIssuer("https://login.microsoftonline.com/<tenant-id>/v2.0");
    } else {
      setProviderType("saml");
      setDisplayName("SAML 2.0 IdP");
      setGroupClaimName("groups");
    }
  };

  const buildPayload = () => ({
    organizationSlug: initialConfig?.organizationSlug || "default",
    enabled,
    providerType,
    displayName,
    issuer,
    ssoUrl: ssoUrl || null,
    tokenUrl: tokenUrl || null,
    jwksUri: jwksUri || null,
    clientId: clientId || null,
    clientSecret: clientSecret || null,
    samlCertificatePem: samlCertificatePem || null,
    audience: audience || null,
    groupClaimName,
    groupRoleMappings: mappings.filter((m) => m.group.trim().length > 0),
    defaultRole,
    allowGithubFallback,
  });

  const persistConfig = async (): Promise<
    { ok: true; config: OrganizationSsoConfigView } | { ok: false; error: string }
  > => {
    const res = await fetch("/api/settings/sso", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(buildPayload()),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok || !body?.config) {
      return { ok: false, error: body?.error || "Failed to save SSO configuration." };
    }
    const config = body.config as OrganizationSsoConfigView;
    setHasClientSecret(config.hasClientSecret);
    setClientSecret("");
    return { ok: true, config };
  };

  const handleSave = async () => {
    setIsPending(true);
    try {
      const saved = await persistConfig();
      if (!saved.ok) {
        toast.error(saved.error);
        return;
      }
      toast.success("Enterprise SSO configuration saved.");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to save SSO configuration.");
    } finally {
      setIsPending(false);
    }
  };

  const handleTest = async () => {
    setIsPending(true);
    try {
      const payload = buildPayload();
      const saved = await persistConfig();
      if (!saved.ok) {
        setTestResult({ ok: false, message: saved.error });
        toast.error(saved.error);
        return;
      }

      const res = await fetch("/api/settings/sso", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ organizationSlug: payload.organizationSlug }),
      });
      const body = await res.json().catch(() => ({}));
      const message =
        typeof body?.message === "string" && body.message
          ? body.message
          : "Failed to test SSO connection.";
      const ok = Boolean(res.ok && body?.ok);
      setTestResult({ ok, message });
      if (ok) {
        toast.success(message);
      } else {
        toast.error(message);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : "Failed to test SSO connection.";
      setTestResult({ ok: false, message });
      toast.error(message);
    } finally {
      setIsPending(false);
    }
  };

  return (
    <Card className="glass-card border-white/10" data-testid="sso-config-card">
      <CardHeader>
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <Building2 className="w-5 h-5 text-primary" />
            <CardTitle>Enterprise SSO (SAML 2.0 / OIDC)</CardTitle>
          </div>
          <div className="flex items-center gap-2">
            <Badge variant={enabled ? "default" : "secondary"}>
              {enabled ? "Enabled" : "Disabled (Default)"}
            </Badge>
            <Switch
              aria-label="Enable Enterprise SSO"
              checked={enabled}
              disabled={!canEdit || isPending}
              onCheckedChange={setEnabled}
            />
          </div>
        </div>
        <CardDescription>
          Connect an organization Identity Provider (Okta, Microsoft Entra ID, or generic SAML 2.0 /
          OIDC) and map IdP groups to SecureFlow roles while keeping GitHub OAuth available as a
          fallback.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted-foreground">Presets:</span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={!canEdit}
            onClick={() => applyTemplate("okta-oidc")}
          >
            Okta (OIDC)
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={!canEdit}
            onClick={() => applyTemplate("entra-oidc")}
          >
            Microsoft Entra ID (OIDC)
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={!canEdit}
            onClick={() => applyTemplate("saml")}
          >
            SAML 2.0
          </Button>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <div className="space-y-1">
            <label className="text-xs font-medium" htmlFor="sso-provider-type">
              Protocol
            </label>
            <select
              id="sso-provider-type"
              aria-label="SSO Protocol"
              className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
              value={providerType}
              disabled={!canEdit}
              onChange={(e) => setProviderType(e.target.value === "saml" ? "saml" : "oidc")}
            >
              <option value="oidc">OIDC (OpenID Connect)</option>
              <option value="saml">SAML 2.0</option>
            </select>
          </div>

          <div className="space-y-1">
            <label className="text-xs font-medium" htmlFor="sso-display-name">
              Display Name
            </label>
            <Input
              id="sso-display-name"
              value={displayName}
              disabled={!canEdit}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="Okta / Microsoft Entra ID"
            />
          </div>

          <div className="space-y-1 md:col-span-2">
            <label className="text-xs font-medium" htmlFor="sso-issuer">
              {providerType === "saml" ? "IdP Entity ID / Issuer" : "OIDC Issuer URL"}
            </label>
            <Input
              id="sso-issuer"
              value={issuer}
              disabled={!canEdit}
              onChange={(e) => setIssuer(e.target.value)}
              placeholder={
                providerType === "saml"
                  ? "https://idp.example.com/saml/metadata"
                  : "https://idp.example.com/oauth2/default"
              }
            />
          </div>

          <div className="space-y-1">
            <label className="text-xs font-medium" htmlFor="sso-url">
              {providerType === "saml" ? "SAML SSO URL" : "Authorization Endpoint URL"}
            </label>
            <Input
              id="sso-url"
              value={ssoUrl}
              disabled={!canEdit}
              onChange={(e) => setSsoUrl(e.target.value)}
              placeholder="https://idp.example.com/sso"
            />
          </div>

          <div className="space-y-1">
            <label className="text-xs font-medium" htmlFor="sso-audience">
              Expected Audience / SP Entity ID
            </label>
            <Input
              id="sso-audience"
              value={audience}
              disabled={!canEdit}
              onChange={(e) => setAudience(e.target.value)}
              placeholder="https://app.secureflow.example.com"
            />
          </div>

          {providerType === "oidc" ? (
            <>
              <div className="space-y-1">
                <label className="text-xs font-medium" htmlFor="sso-client-id">
                  OIDC Client ID
                </label>
                <Input
                  id="sso-client-id"
                  value={clientId}
                  disabled={!canEdit}
                  onChange={(e) => setClientId(e.target.value)}
                  placeholder="0oa1234567890"
                />
              </div>

              <div className="space-y-1">
                <label className="text-xs font-medium" htmlFor="sso-client-secret">
                  OIDC Client Secret {hasClientSecret ? "(Configured — leave blank to keep)" : ""}
                </label>
                <Input
                  id="sso-client-secret"
                  type="password"
                  value={clientSecret}
                  disabled={!canEdit}
                  onChange={(e) => setClientSecret(e.target.value)}
                  placeholder={hasClientSecret ? "••••••••••••" : "Enter client secret"}
                />
              </div>

              <div className="space-y-1">
                <label className="text-xs font-medium" htmlFor="sso-token-url">
                  OIDC Token URL
                </label>
                <Input
                  id="sso-token-url"
                  value={tokenUrl}
                  disabled={!canEdit}
                  onChange={(e) => setTokenUrl(e.target.value)}
                  placeholder="https://idp.example.com/oauth2/v1/token"
                />
              </div>

              <div className="space-y-1">
                <label className="text-xs font-medium" htmlFor="sso-jwks-uri">
                  OIDC JWKS URI
                </label>
                <Input
                  id="sso-jwks-uri"
                  value={jwksUri}
                  disabled={!canEdit}
                  onChange={(e) => setJwksUri(e.target.value)}
                  placeholder="https://idp.example.com/oauth2/v1/keys"
                />
              </div>
            </>
          ) : (
            <div className="space-y-1 md:col-span-2">
              <label className="text-xs font-medium" htmlFor="sso-cert-pem">
                SAML X.509 Public Certificate (PEM)
              </label>
              <textarea
                id="sso-cert-pem"
                rows={4}
                disabled={!canEdit}
                value={samlCertificatePem}
                onChange={(e) => setSamlCertificatePem(e.target.value)}
                placeholder={"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"}
                className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs font-mono"
              />
            </div>
          )}
        </div>

        {/* Role Mappings */}
        <div className="rounded-lg border border-border/60 p-3 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-medium">
              <KeyRound className="w-4 h-4 text-primary" />
              <span>IdP Group to Dashboard Role Mapping</span>
            </div>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={!canEdit}
              onClick={() => setMappings((prev) => [...prev, { group: "", role: "VIEWER" }])}
            >
              <Plus className="w-3.5 h-3.5 mr-1" />
              Add Group Mapping
            </Button>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1">
              <label className="text-xs text-muted-foreground" htmlFor="sso-group-claim">
                IdP Group Claim / Attribute Name
              </label>
              <Input
                id="sso-group-claim"
                value={groupClaimName}
                disabled={!canEdit}
                onChange={(e) => setGroupClaimName(e.target.value)}
              />
            </div>

            <div className="space-y-1">
              <label className="text-xs text-muted-foreground" htmlFor="sso-default-role">
                Default Role (when no group matches)
              </label>
              <select
                id="sso-default-role"
                aria-label="Default SSO Role"
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
                value={defaultRole}
                disabled={!canEdit}
                onChange={(e) => setDefaultRole(e.target.value as InstallationRole)}
              >
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-2">
            {mappings.map((m, idx) => (
              <div key={idx} className="flex items-center gap-2">
                <Input
                  aria-label={`IdP Group ${idx + 1}`}
                  value={m.group}
                  disabled={!canEdit}
                  placeholder="IdP group name (e.g. security-admins)"
                  onChange={(e) =>
                    setMappings((prev) =>
                      prev.map((row, i) => (i === idx ? { ...row, group: e.target.value } : row)),
                    )
                  }
                />
                <select
                  aria-label={`Mapped Role ${idx + 1}`}
                  className="h-9 rounded-md border border-input bg-background px-2 text-sm"
                  value={m.role}
                  disabled={!canEdit}
                  onChange={(e) =>
                    setMappings((prev) =>
                      prev.map((row, i) =>
                        i === idx ? { ...row, role: e.target.value as InstallationRole } : row,
                      ),
                    )
                  }
                >
                  {ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
                <Button
                  type="button"
                  size="icon"
                  variant="ghost"
                  aria-label={`Remove mapping ${idx + 1}`}
                  disabled={!canEdit}
                  onClick={() => setMappings((prev) => prev.filter((_, i) => i !== idx))}
                >
                  <Trash2 className="w-4 h-4" />
                </Button>
              </div>
            ))}
          </div>
        </div>

        <div className="flex items-center justify-between rounded-md border border-border/60 px-3 py-2">
          <div>
            <p className="text-sm font-medium">Keep GitHub OAuth as Fallback</p>
            <p className="text-xs text-muted-foreground">
              Allow administrators and contributors to still sign in with GitHub OAuth on the login
              page.
            </p>
          </div>
          <Switch
            aria-label="Keep GitHub OAuth fallback"
            checked={allowGithubFallback}
            disabled={!canEdit}
            onCheckedChange={setAllowGithubFallback}
          />
        </div>

        {testResult && (
          <div
            role="status"
            className={`flex items-center gap-2 rounded-md border px-3 py-2 text-xs ${
              testResult.ok
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                : "border-destructive/40 bg-destructive/10 text-destructive"
            }`}
          >
            {testResult.ok ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : (
              <XCircle className="w-4 h-4 shrink-0" />
            )}
            <span>{testResult.message}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={!canEdit || isPending}
            onClick={handleTest}
          >
            Test IdP Connection
          </Button>
          <Button type="button" disabled={!canEdit || isPending} onClick={handleSave}>
            <Save className="w-4 h-4 mr-2" />
            Save SSO Settings
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

export default memo(SsoConfigCard);
