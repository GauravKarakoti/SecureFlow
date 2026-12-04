import { Octokit } from "octokit";
import prisma from "@/lib/prisma";
import {
  createGitHubAppClient,
  getGitHubApiUrl,
  getGitHubWebUrl,
  WebhookConfigurationError,
  type getGitHubAppCredentials,
} from "./app-auth";
import { permissionSatisfies } from "./permissions-audit";
import {
  REQUIRED_SETUP_PERMISSIONS,
  REQUIRED_SETUP_EVENTS,
  REQUIRED_SETUP_ENV_VARS,
  type RequirementStatus,
  type RequiredSetupPermissionSpec,
  type RequiredSetupEventSpec,
  type RequiredEnvVarSpec,
  type PermissionCheckResult,
  type EventCheckResult,
  type EnvVarCheckResult,
  type LastWebhookInfo,
  type SetupApiErrorInfo,
  type SetupOverallStatus,
  type SetupCheckReport,
} from "./setup-check-types";

export {
  REQUIRED_SETUP_PERMISSIONS,
  REQUIRED_SETUP_EVENTS,
  REQUIRED_SETUP_ENV_VARS,
  type RequirementStatus,
  type RequiredSetupPermissionSpec,
  type RequiredSetupEventSpec,
  type RequiredEnvVarSpec,
  type PermissionCheckResult,
  type EventCheckResult,
  type EnvVarCheckResult,
  type LastWebhookInfo,
  type SetupApiErrorInfo,
  type SetupOverallStatus,
  type SetupCheckReport,
};

/**
 * Strip PEM private key blocks, URLs with embedded credentials, tokens, and any secret
 * environment variable values from an error string before returning it to clients.
 */
export function sanitizeSetupErrorMessage(
  rawMessage: string,
  env: NodeJS.ProcessEnv | Record<string, string | undefined> = process.env,
): string {
  let msg = rawMessage || "Unknown error";

  // Redact PEM blocks completely
  msg = msg.replace(
    /-----BEGIN [A-Z0-9 _-]+-----[\s\S]*?-----END [A-Z0-9 _-]+-----/g,
    "[REDACTED_PRIVATE_KEY]",
  );

  // Redact GitHub / LLM / Bearer tokens
  msg = msg
    .replace(/\b(gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})\b/g, "[REDACTED_TOKEN]")
    .replace(/\b(gsk_[A-Za-z0-9_]{10,})\b/g, "[REDACTED_KEY]")
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]")
    .replace(/(https?:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, "$1$2:[REDACTED]@");

  // Redact literal configured secret values if they ever appear inside an exception message
  for (const spec of REQUIRED_SETUP_ENV_VARS) {
    if (!spec.secret) continue;
    const val = env[spec.key];
    if (typeof val === "string" && val.trim().length >= 6) {
      const normalizedVal = val.trim();
      if (msg.includes(normalizedVal)) {
        msg = msg.split(normalizedVal).join(`[REDACTED_${spec.key}]`);
      }
      const unescapedPem = normalizedVal.replace(/\\n/g, "\n");
      if (unescapedPem !== normalizedVal && msg.includes(unescapedPem)) {
        msg = msg.split(unescapedPem).join(`[REDACTED_${spec.key}]`);
      }
    }
  }

  return msg.length > 400 ? `${msg.slice(0, 399)}…` : msg;
}

/**
 * Verify required environment variables are present (never returning values).
 */
export function verifySetupEnvironment(
  env: NodeJS.ProcessEnv | Record<string, string | undefined> = process.env,
): EnvVarCheckResult[] {
  return REQUIRED_SETUP_ENV_VARS.map((spec) => {
    const directVal = env[spec.key];
    const hasDirect = typeof directVal === "string" && directVal.trim().length > 0;

    const fallbackKey = spec.fallbackKeys?.find((k) => {
      const v = env[k];
      return typeof v === "string" && v.trim().length > 0;
    });

    const fileKey = spec.supportsFile ? `${spec.key}_FILE` : undefined;
    const hasFile = Boolean(
      fileKey && typeof env[fileKey] === "string" && env[fileKey]!.trim().length > 0,
    );

    const present = hasDirect || Boolean(fallbackKey) || hasFile;
    const source: EnvVarCheckResult["source"] =
      hasDirect || fallbackKey ? "env" : hasFile ? "file" : "missing";

    let validFormat: boolean | undefined = undefined;
    if (spec.validatePem && present) {
      if (hasDirect && directVal) {
        const normalized = directVal.replace(/\\n/g, "\n").trim();
        validFormat =
          /-----BEGIN (?:[A-Z0-9_-]+ )?PRIVATE KEY-----/.test(normalized) &&
          /-----END (?:[A-Z0-9_-]+ )?PRIVATE KEY-----/.test(normalized);
      } else if (hasFile) {
        validFormat = true;
      }
    }

    let detail: string;
    if (!present) {
      detail = `${spec.key} is missing`;
    } else if (validFormat === false) {
      detail = `${spec.key} is set but missing valid PEM BEGIN/END PRIVATE KEY markers`;
    } else if (source === "file") {
      detail = `Configured via ${fileKey} (value hidden)`;
    } else if (fallbackKey) {
      detail = `Configured via ${fallbackKey} (value hidden)`;
    } else {
      detail = "Configured (value hidden)";
    }

    const ok = present && validFormat !== false;

    return {
      key: spec.key,
      label: spec.label,
      secret: spec.secret,
      present,
      status: ok ? "OK" : "Missing",
      source,
      ...(validFormat !== undefined ? { validFormat } : {}),
      detail,
    };
  });
}

function buildSettingsUrls(params: {
  webUrl: string;
  appSlug?: string | null;
  appHtmlUrl?: string | null;
  installationId?: number | null;
  installationHtmlUrl?: string | null;
}): { appSettingsUrl: string; installationSettingsUrl: string } {
  const { webUrl, appSlug, appHtmlUrl, installationId, installationHtmlUrl } = params;

  const cleanAppSlug = appSlug?.trim();
  const appSettingsUrl = cleanAppSlug
    ? `${webUrl}/settings/apps/${encodeURIComponent(cleanAppSlug)}/permissions`
    : appHtmlUrl
      ? `${appHtmlUrl.replace(/\/+$/, "")}/permissions`
      : `${webUrl}/settings/apps`;

  const installationSettingsUrl = installationHtmlUrl
    ? installationHtmlUrl
    : installationId
      ? `${webUrl}/settings/installations/${installationId}`
      : `${webUrl}/settings/installations`;

  return { appSettingsUrl, installationSettingsUrl };
}

function normalizePermissionsMap(
  raw?: Record<string, string | undefined> | null,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw || typeof raw !== "object") return out;
  for (const [key, value] of Object.entries(raw)) {
    if (typeof value === "string" && value.trim()) {
      out[key.trim().toLowerCase()] = value.trim().toLowerCase();
    }
  }
  return out;
}

function normalizeEventsSet(raw?: readonly string[] | null): Set<string> {
  const set = new Set<string>();
  if (!Array.isArray(raw)) return set;
  for (const event of raw) {
    if (typeof event === "string" && event.trim()) {
      set.add(event.trim().toLowerCase());
    }
  }
  return set;
}

function formatPermissionDetail(
  spec: RequiredSetupPermissionSpec,
  granted: string | undefined,
  ok: boolean,
): string {
  if (ok) {
    return `Granted (${granted})`;
  }
  if (spec.key === "checks") {
    if (!granted) {
      return "Checks permission is missing (Read & write required to post scan Check Runs on PRs).";
    }
    return `Checks permission is '${granted}', but Read & write ('write') is required to report scan verdicts.`;
  }
  if (!granted) {
    return `${spec.label} permission is missing (requires ${spec.requiredLabel}).`;
  }
  return `${spec.label} permission is '${granted}', but '${spec.required}' (${spec.requiredLabel}) is required.`;
}

function classifyOctokitError(
  err: unknown,
  env: NodeJS.ProcessEnv | Record<string, string | undefined>,
): SetupApiErrorInfo {
  const anyErr = err as {
    status?: number;
    message?: string;
    response?: { headers?: Record<string, string | undefined>; status?: number };
    headers?: Record<string, string | undefined>;
  };

  const status = anyErr?.status ?? anyErr?.response?.status;
  const headers = anyErr?.response?.headers ?? anyErr?.headers ?? {};
  const remaining = headers["x-ratelimit-remaining"];
  const resetHeader = headers["x-ratelimit-reset"];
  const retryAfterRaw = headers["retry-after"];

  const rawMessage = anyErr?.message || (err instanceof Error ? err.message : String(err));
  const cleanMessage = sanitizeSetupErrorMessage(rawMessage, env);

  const retryAfterSeconds =
    retryAfterRaw && Number.isFinite(Number(retryAfterRaw))
      ? Math.max(1, Math.ceil(Number(retryAfterRaw)))
      : undefined;

  let resetAt: string | undefined;
  if (resetHeader && Number.isFinite(Number(resetHeader))) {
    resetAt = new Date(Number(resetHeader) * 1000).toISOString();
  }

  const isRateLimited =
    status === 429 ||
    remaining === "0" ||
    (status === 403 && /rate limit|secondary rate|abuse/i.test(rawMessage)) ||
    /API rate limit exceeded|secondary rate limit/i.test(rawMessage);

  if (isRateLimited) {
    const retryNote = retryAfterSeconds
      ? ` Retry in ${retryAfterSeconds}s.`
      : resetAt
        ? ` Limit resets at ${resetAt}.`
        : "";
    return {
      code: "RATE_LIMITED",
      message: `GitHub API rate limit exceeded.${retryNote}`,
      httpStatus: status ?? 429,
      rateLimited: true,
      retryAfterSeconds,
      resetAt,
    };
  }

  if (status === 401) {
    return {
      code: "UNAUTHORIZED",
      message:
        "GitHub App authentication failed (HTTP 401). Verify GITHUB_APP_ID and GITHUB_PRIVATE_KEY match your GitHub App.",
      httpStatus: 401,
      rateLimited: false,
    };
  }

  if (status === 403) {
    return {
      code: "FORBIDDEN",
      message: `GitHub API refused access (HTTP 403): ${cleanMessage}`,
      httpStatus: 403,
      rateLimited: false,
    };
  }

  if (status === 404) {
    return {
      code: "NOT_FOUND",
      message: `GitHub App installation not found (HTTP 404): ${cleanMessage}`,
      httpStatus: 404,
      rateLimited: false,
    };
  }

  return {
    code: "API_ERROR",
    message: `GitHub API request failed: ${cleanMessage}`,
    ...(status ? { httpStatus: status } : {}),
    rateLimited: false,
  };
}

/**
 * Look up the most recent non-rejected webhook timestamp received for an installation
 * or its associated repositories without exposing payloads or secrets.
 */
export async function getLastWebhookForInstallation(options: {
  db?: typeof prisma | any;
  installationId?: string | number | null;
  userId?: string | null;
  repoFullNames?: string[];
}): Promise<LastWebhookInfo> {
  const db = options.db ?? prisma;
  const installationIdStr =
    options.installationId !== null && options.installationId !== undefined
      ? String(options.installationId).trim()
      : null;
  const repoFullNames = (options.repoFullNames ?? []).filter(Boolean);

  let bestDelivery: {
    createdAt: Date;
    eventType: string;
    outcome: string;
    repository: string | null;
    deliveryId: string;
  } | null = null;

  try {
    if (db?.webhookDelivery?.findFirst) {
      const orClauses: Record<string, unknown>[] = [];
      if (installationIdStr) {
        orClauses.push({ installationId: installationIdStr });
      }
      if (repoFullNames.length > 0) {
        orClauses.push({ repository: { in: repoFullNames } });
      }

      if (orClauses.length > 0) {
        const delivery = await db.webhookDelivery.findFirst({
          where: {
            OR: orClauses,
            outcome: { not: "rejected" },
          },
          orderBy: { createdAt: "desc" },
          select: {
            createdAt: true,
            eventType: true,
            outcome: true,
            repository: true,
            deliveryId: true,
          },
        });
        if (delivery?.createdAt) {
          bestDelivery = {
            createdAt: new Date(delivery.createdAt),
            eventType: delivery.eventType ?? null,
            outcome: delivery.outcome ?? null,
            repository: delivery.repository ?? null,
            deliveryId: delivery.deliveryId ?? null,
          };
        }
      }
    }
  } catch {
    // Non-fatal: continue to check WebhookEvent fallback
  }

  try {
    if (db?.webhookEvent?.findFirst) {
      const whereClause =
        repoFullNames.length > 0
          ? { repository: { fullName: { in: repoFullNames } } }
          : options.userId
            ? { repository: { userId: options.userId } }
            : null;

      if (whereClause) {
        const eventRow = await db.webhookEvent.findFirst({
          where: whereClause,
          orderBy: { createdAt: "desc" },
          select: {
            createdAt: true,
            deliveryId: true,
            processedAt: true,
            repository: { select: { fullName: true } },
          },
        });

        if (eventRow?.createdAt) {
          const eventTime = new Date(eventRow.createdAt);
          if (!bestDelivery || eventTime.getTime() > bestDelivery.createdAt.getTime()) {
            bestDelivery = {
              createdAt: eventTime,
              eventType: "webhook",
              outcome: eventRow.processedAt ? "scanned" : "queued",
              repository: eventRow.repository?.fullName ?? null,
              deliveryId: eventRow.deliveryId ?? null,
            };
          }
        }
      }
    }
  } catch {
    // Non-fatal
  }

  if (!bestDelivery) {
    return {
      receivedAt: null,
      eventType: null,
      outcome: null,
      repository: null,
      deliveryId: null,
    };
  }

  return {
    receivedAt: bestDelivery.createdAt.toISOString(),
    eventType: bestDelivery.eventType,
    outcome: bestDelivery.outcome,
    repository: bestDelivery.repository,
    deliveryId: bestDelivery.deliveryId,
  };
}

export interface CheckGitHubSetupOptions {
  userId: string;
  githubLogin?: string | null;
  accessToken?: string | null;
  installationId?: number | string | null;
  isAdmin?: boolean;
  skipOwnershipCheck?: boolean;
  env?: NodeJS.ProcessEnv | Record<string, string | undefined>;
  db?: typeof prisma | any;
  appClient?: {
    octokit: {
      rest: {
        apps: {
          getAuthenticated?: () => Promise<{ data: any }>;
          getInstallation?: (params: { installation_id: number }) => Promise<{ data: any }>;
          getUserInstallation?: (params: { username: string }) => Promise<{ data: any }>;
          listInstallations?: (params?: { per_page?: number }) => Promise<{ data: any[] }>;
        };
      };
    };
  };
  createAppClient?: () => any;
  createUserOctokit?: (accessToken: string, apiUrl: string) => any;
  resolveCredentials?: typeof getGitHubAppCredentials;
}

function buildBaselineRequirementResults(params: {
  grantedPermissions?: Record<string, string | undefined> | null;
  appPermissions?: Record<string, string | undefined> | null;
  subscribedEvents?: readonly string[] | null;
  appSettingsUrl: string;
  installationSettingsUrl: string;
  hasInstallation: boolean;
}) {
  const grantedMap = normalizePermissionsMap(params.grantedPermissions);
  const appPermMap = normalizePermissionsMap(params.appPermissions);
  const eventSet = normalizeEventsSet(params.subscribedEvents);

  const permissions: PermissionCheckResult[] = REQUIRED_SETUP_PERMISSIONS.map((spec) => {
    const granted = grantedMap[spec.key];
    const ok = permissionSatisfies(granted, spec.required);
    const appSatisfied = permissionSatisfies(appPermMap[spec.key], spec.required);
    // If App developer config lacks the permission (or no installation yet), fix in App Settings;
    // if App requests it but the installation hasn't approved it, fix in Installation Settings.
    const fixUrl =
      !params.hasInstallation || !appSatisfied
        ? params.appSettingsUrl
        : params.installationSettingsUrl;

    return {
      key: spec.key,
      label: spec.label,
      required: spec.required,
      requiredLabel: spec.requiredLabel,
      granted: granted ?? null,
      status: ok ? "OK" : "Missing",
      description: spec.description,
      detail: formatPermissionDetail(spec, granted, ok),
      fixUrl,
    };
  });

  const events: EventCheckResult[] = REQUIRED_SETUP_EVENTS.map((spec) => {
    const ok = eventSet.has(spec.event);
    return {
      event: spec.event,
      label: spec.label,
      status: ok ? "OK" : "Missing",
      description: spec.description,
      detail: ok
        ? "Subscribed on GitHub App"
        : `Webhook event '${spec.event}' is not enabled in GitHub App subscriptions.`,
      fixUrl: params.appSettingsUrl,
    };
  });

  return { permissions, events };
}

/**
 * Inspect GitHub App installation permissions, subscribed webhook events, required env vars,
 * and last received webhook timestamp for the authenticated user (#2408).
 */
export async function checkGitHubSetup(
  options: CheckGitHubSetupOptions,
): Promise<SetupCheckReport> {
  const checkedAt = new Date().toISOString();
  const env = options.env ?? process.env;
  const db = options.db ?? prisma;

  let webUrl = "https://github.com";
  let apiUrl = "https://api.github.com";
  try {
    webUrl = getGitHubWebUrl(env);
    apiUrl = getGitHubApiUrl(env);
  } catch {
    // Fallback to github.com defaults if GITHUB_WEB_URL/API_URL is malformed
  }

  const envVars = verifySetupEnvironment(env);
  const envOkCount = envVars.filter((item) => item.status === "OK").length;

  // Fetch user's repositories from DB for ownership verification and webhook lookup
  let userRepos: Array<{ fullName: string; owner: string }> = [];
  try {
    if (db?.repository?.findMany) {
      const rows = await db.repository.findMany({
        where: { userId: options.userId, isActive: true },
        select: { fullName: true, owner: true },
      });
      if (Array.isArray(rows)) {
        userRepos = rows;
      }
    }
  } catch {
    // Non-fatal
  }
  const repoFullNames = userRepos.map((r) => r.fullName).filter(Boolean);
  const repoOwners = new Set(userRepos.map((r) => r.owner?.toLowerCase()).filter(Boolean));

  const parsedRequestedInstallationId =
    options.installationId !== undefined &&
    options.installationId !== null &&
    String(options.installationId).trim() !== ""
      ? Number(options.installationId)
      : null;

  const initialSettingsUrls = buildSettingsUrls({
    webUrl,
    installationId:
      parsedRequestedInstallationId && Number.isFinite(parsedRequestedInstallationId)
        ? parsedRequestedInstallationId
        : null,
  });

  const initialWebhook = await getLastWebhookForInstallation({
    db,
    installationId: parsedRequestedInstallationId,
    userId: options.userId,
    repoFullNames,
  });

  // Ensure GitHub App credentials exist (unless an explicit mocked appClient is injected)
  let appClient = options.appClient;
  if (!appClient) {
    const hasAppId = Boolean(env.GITHUB_APP_ID?.trim());
    const hasPrivateKey = Boolean(
      env.GITHUB_PRIVATE_KEY?.trim() || env.GITHUB_PRIVATE_KEY_FILE?.trim(),
    );

    if (!hasAppId || !hasPrivateKey) {
      const baseline = buildBaselineRequirementResults({
        grantedPermissions: null,
        subscribedEvents: null,
        appSettingsUrl: initialSettingsUrls.appSettingsUrl,
        installationSettingsUrl: initialSettingsUrls.installationSettingsUrl,
        hasInstallation: false,
      });
      return {
        checkedAt,
        status: "unconfigured",
        githubApiChecked: false,
        hasInstallation: false,
        installation: null,
        app: null,
        settingsUrls: initialSettingsUrls,
        permissions: baseline.permissions,
        events: baseline.events,
        envVars,
        lastWebhook: initialWebhook,
        error: {
          code: "UNCONFIGURED",
          message:
            "GitHub App credentials (GITHUB_APP_ID and GITHUB_PRIVATE_KEY) are not configured on the server.",
          rateLimited: false,
        },
        summary: {
          permissionsOk: 0,
          permissionsTotal: REQUIRED_SETUP_PERMISSIONS.length,
          eventsOk: 0,
          eventsTotal: REQUIRED_SETUP_EVENTS.length,
          envOk: envOkCount,
          envTotal: envVars.length,
          checksPermissionMissing: true,
        },
      };
    }

    try {
      appClient = options.createAppClient
        ? options.createAppClient()
        : createGitHubAppClient(undefined, env);
    } catch (err) {
      const apiError =
        err instanceof WebhookConfigurationError
          ? {
              code: "UNCONFIGURED" as const,
              message: sanitizeSetupErrorMessage(err.message, env),
              rateLimited: false,
            }
          : classifyOctokitError(err, env);

      const baseline = buildBaselineRequirementResults({
        grantedPermissions: null,
        subscribedEvents: null,
        appSettingsUrl: initialSettingsUrls.appSettingsUrl,
        installationSettingsUrl: initialSettingsUrls.installationSettingsUrl,
        hasInstallation: false,
      });

      return {
        checkedAt,
        status: apiError.rateLimited
          ? "rate_limited"
          : apiError.code === "UNCONFIGURED"
            ? "unconfigured"
            : "failed",
        githubApiChecked: false,
        hasInstallation: false,
        installation: null,
        app: null,
        settingsUrls: initialSettingsUrls,
        permissions: baseline.permissions,
        events: baseline.events,
        envVars,
        lastWebhook: initialWebhook,
        error: apiError,
        summary: {
          permissionsOk: 0,
          permissionsTotal: REQUIRED_SETUP_PERMISSIONS.length,
          eventsOk: 0,
          eventsTotal: REQUIRED_SETUP_EVENTS.length,
          envOk: envOkCount,
          envTotal: envVars.length,
          checksPermissionMissing: true,
        },
      };
    }
  }

  let appData: any = null;
  let installationData: any = null;

  try {
    // 1. Fetch authenticated GitHub App metadata (slug, configured permissions, subscribed events)
    if (typeof appClient?.octokit?.rest?.apps?.getAuthenticated === "function") {
      const appResp = await appClient.octokit.rest.apps.getAuthenticated();
      appData = appResp?.data ?? null;
    }

    // 2. Resolve matching installation for this user / requested ID
    if (parsedRequestedInstallationId && Number.isFinite(parsedRequestedInstallationId)) {
      if (typeof appClient?.octokit?.rest?.apps?.getInstallation === "function") {
        const instResp = await appClient.octokit.rest.apps.getInstallation({
          installation_id: parsedRequestedInstallationId,
        });
        const candidate = instResp?.data ?? null;

        if (candidate) {
          const candidateLogin = candidate.account?.login?.toLowerCase();
          const userLogin = options.githubLogin?.toLowerCase();
          const ownedByUser =
            options.skipOwnershipCheck ||
            options.isAdmin ||
            (!userLogin && repoOwners.size === 0) ||
            (userLogin && candidateLogin === userLogin) ||
            (candidateLogin && repoOwners.has(candidateLogin));

          if (!ownedByUser) {
            return {
              checkedAt,
              status: "failed",
              githubApiChecked: true,
              hasInstallation: false,
              installation: null,
              app: appData
                ? {
                    id: appData.id ?? null,
                    name: appData.name ?? null,
                    slug: appData.slug ?? null,
                    htmlUrl: appData.html_url ?? null,
                  }
                : null,
              settingsUrls: buildSettingsUrls({
                webUrl,
                appSlug: appData?.slug,
                appHtmlUrl: appData?.html_url,
              }),
              ...buildBaselineRequirementResults({
                grantedPermissions: appData?.permissions,
                appPermissions: appData?.permissions,
                subscribedEvents: appData?.events,
                ...buildSettingsUrls({
                  webUrl,
                  appSlug: appData?.slug,
                  appHtmlUrl: appData?.html_url,
                }),
                hasInstallation: false,
              }),
              envVars,
              lastWebhook: initialWebhook,
              error: {
                code: "NOT_FOUND",
                message: "Requested GitHub App installation does not belong to your account.",
                httpStatus: 404,
                rateLimited: false,
              },
              summary: {
                permissionsOk: 0,
                permissionsTotal: REQUIRED_SETUP_PERMISSIONS.length,
                eventsOk: 0,
                eventsTotal: REQUIRED_SETUP_EVENTS.length,
                envOk: envOkCount,
                envTotal: envVars.length,
                checksPermissionMissing: true,
              },
            };
          }

          installationData = candidate;
        }
      }
    } else {
      // Auto-discover user's installation
      if (
        options.githubLogin &&
        typeof appClient?.octokit?.rest?.apps?.getUserInstallation === "function"
      ) {
        try {
          const userInstResp = await appClient.octokit.rest.apps.getUserInstallation({
            username: options.githubLogin,
          });
          installationData = userInstResp?.data ?? null;
        } catch (err: any) {
          // 404 simply means the app isn't installed on the personal account (might be on an org)
          if (err?.status !== 404) {
            throw err;
          }
        }
      }

      if (!installationData && options.accessToken) {
        try {
          const userOctokit = options.createUserOctokit
            ? options.createUserOctokit(options.accessToken, apiUrl)
            : new Octokit({ auth: options.accessToken, baseUrl: apiUrl });
          const targetAppId = Number(env.GITHUB_APP_ID || appData?.id || 0);
          if (userOctokit?.rest?.apps?.listInstallationsForAuthenticatedUser) {
            const resp = await userOctokit.rest.apps.listInstallationsForAuthenticatedUser({
              per_page: 100,
            });
            const list = resp?.data?.installations ?? [];
            const matched = list.find((inst: any) =>
              targetAppId ? inst.app_id === targetAppId : true,
            );
            if (matched?.id && appClient?.octokit?.rest?.apps?.getInstallation) {
              const fullResp = await appClient.octokit.rest.apps.getInstallation({
                installation_id: matched.id,
              });
              installationData = fullResp?.data ?? matched;
            } else if (matched) {
              installationData = matched;
            }
          }
        } catch (err: any) {
          // Re-throw rate limits; ignore invalid user OAuth token so app-level checks still succeed
          const classified = classifyOctokitError(err, env);
          if (classified.rateLimited) {
            throw err;
          }
        }
      }

      if (
        !installationData &&
        typeof appClient?.octokit?.rest?.apps?.listInstallations === "function"
      ) {
        const listResp = await appClient.octokit.rest.apps.listInstallations({ per_page: 100 });
        const installations = Array.isArray(listResp?.data) ? listResp.data : [];
        const userLogin = options.githubLogin?.toLowerCase();

        const matched = installations.find((inst: any) => {
          const acct = inst?.account?.login?.toLowerCase();
          if (!acct) return false;
          if (userLogin && acct === userLogin) return true;
          if (repoOwners.has(acct)) return true;
          return false;
        });

        if (matched) {
          installationData = matched;
        }
      }
    }
  } catch (err) {
    const apiError = classifyOctokitError(err, env);
    const settingsUrls = buildSettingsUrls({
      webUrl,
      appSlug: appData?.slug,
      appHtmlUrl: appData?.html_url,
      installationId: parsedRequestedInstallationId,
    });
    const baseline = buildBaselineRequirementResults({
      grantedPermissions: appData?.permissions ?? null,
      appPermissions: appData?.permissions ?? null,
      subscribedEvents: appData?.events ?? null,
      ...settingsUrls,
      hasInstallation: false,
    });

    return {
      checkedAt,
      status: apiError.rateLimited ? "rate_limited" : "failed",
      githubApiChecked: false,
      hasInstallation: false,
      installation: null,
      app: appData
        ? {
            id: appData.id ?? null,
            name: appData.name ?? null,
            slug: appData.slug ?? null,
            htmlUrl: appData.html_url ?? null,
          }
        : null,
      settingsUrls,
      permissions: baseline.permissions,
      events: baseline.events,
      envVars,
      lastWebhook: initialWebhook,
      error: apiError,
      summary: {
        permissionsOk: 0,
        permissionsTotal: REQUIRED_SETUP_PERMISSIONS.length,
        eventsOk: 0,
        eventsTotal: REQUIRED_SETUP_EVENTS.length,
        envOk: envOkCount,
        envTotal: envVars.length,
        checksPermissionMissing: true,
      },
    };
  }

  const resolvedInstallationId: number | null =
    installationData?.id ?? parsedRequestedInstallationId ?? null;
  const hasInstallation = Boolean(installationData?.id);

  const settingsUrls = buildSettingsUrls({
    webUrl,
    appSlug: installationData?.app_slug ?? appData?.slug,
    appHtmlUrl: appData?.html_url,
    installationId: resolvedInstallationId,
    installationHtmlUrl: installationData?.html_url,
  });

  const effectivePermissions = hasInstallation
    ? (installationData.permissions ?? {})
    : (appData?.permissions ?? {});
  const effectiveEvents = installationData?.events ?? appData?.events ?? [];

  const { permissions, events } = buildBaselineRequirementResults({
    grantedPermissions: effectivePermissions,
    appPermissions: appData?.permissions ?? installationData?.permissions ?? null,
    subscribedEvents: effectiveEvents,
    ...settingsUrls,
    hasInstallation,
  });

  const lastWebhook = await getLastWebhookForInstallation({
    db,
    installationId: resolvedInstallationId,
    userId: options.userId,
    repoFullNames,
  });

  const permissionsOkCount = permissions.filter((p) => p.status === "OK").length;
  const eventsOkCount = events.filter((e) => e.status === "OK").length;
  const checksMissing = permissions.some((p) => p.key === "checks" && p.status === "Missing");

  let status: SetupOverallStatus;
  let error: SetupApiErrorInfo | null = null;

  if (!hasInstallation) {
    status = "partial";
    error = {
      code: "NO_INSTALLATION",
      message:
        "No GitHub App installation was found for your GitHub account or connected repositories.",
      rateLimited: false,
    };
  } else if (
    permissionsOkCount === permissions.length &&
    eventsOkCount === events.length &&
    envOkCount === envVars.length
  ) {
    status = "complete";
  } else {
    status = "partial";
  }

  return {
    checkedAt,
    status,
    githubApiChecked: true,
    hasInstallation,
    installation: installationData
      ? {
          id: installationData.id ?? null,
          accountLogin: installationData.account?.login ?? null,
          accountType: installationData.account?.type ?? null,
          htmlUrl: installationData.html_url ?? null,
          suspended: Boolean(installationData.suspended_at),
        }
      : null,
    app:
      appData || installationData?.app_slug
        ? {
            id: appData?.id ?? installationData?.app_id ?? null,
            name: appData?.name ?? null,
            slug: appData?.slug ?? installationData?.app_slug ?? null,
            htmlUrl: appData?.html_url ?? null,
          }
        : null,
    settingsUrls,
    permissions,
    events,
    envVars,
    lastWebhook,
    error,
    summary: {
      permissionsOk: permissionsOkCount,
      permissionsTotal: permissions.length,
      eventsOk: eventsOkCount,
      eventsTotal: events.length,
      envOk: envOkCount,
      envTotal: envVars.length,
      checksPermissionMissing: checksMissing,
    },
  };
}
