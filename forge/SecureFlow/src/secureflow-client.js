/**
 * Client for loading SecureFlow security findings and configuration inside Forge.
 *
 * Supports configuring the SecureFlow deployment URL (`SECUREFLOW_API_URL`) and
 * API token (`SECUREFLOW_API_TOKEN`) either via environment variables or Forge KVS,
 * handling unconfigured state, 401/403 auth errors, and 429 rate limits cleanly
 * without returning hardcoded mock findings.
 */

import { kvs } from "@forge/kvs";

const KVS_CONFIG_KEY = "secureflow:integration-config";
const KVS_SECRET_TOKEN_KEY = "secureflow:api-token";

/**
 * Trim whitespace and trailing forward slashes in O(n) time (avoids CodeQL polynomial regexes).
 */
export function trimTrailingSlashes(value) {
  const str = String(value || "").trim();
  let end = str.length;
  while (end > 0 && str.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === str.length ? str : str.slice(0, end);
}

export function parseRetryAfterSeconds(headerValue) {
  if (!headerValue || typeof headerValue !== "string") return null;
  const trimmed = headerValue.trim();
  const numeric = Number(trimmed);
  if (Number.isFinite(numeric) && numeric >= 0) {
    return Math.ceil(numeric);
  }
  const timestamp = Date.parse(trimmed);
  if (!Number.isNaN(timestamp)) {
    const diffMs = timestamp - Date.now();
    return diffMs > 0 ? Math.ceil(diffMs / 1000) : 1;
  }
  return null;
}

/**
 * Load persisted SecureFlow configuration from Forge KVS (safe fallback to env vars).
 */
export async function getSecureFlowConfig({
  kvsClient = kvs,
  env = /** @type {Record<string, string | undefined>} */ (process.env),
} = {}) {
  let stored = null;
  let hasStoredToken = false;

  try {
    stored = (await kvsClient.get(KVS_CONFIG_KEY)) || null;
    const token = await kvsClient.getSecret(KVS_SECRET_TOKEN_KEY);
    hasStoredToken = typeof token === "string" && token.trim().length > 0;
  } catch {
    // KVS is unavailable in local unit runs without an injected mock; fall back to env.
  }

  const baseUrl = trimTrailingSlashes(stored?.baseUrl || env.SECUREFLOW_API_URL || "");
  const queryKey = String(stored?.queryKey || env.TEAMWORK_GRAPH_QUERY_KEY || "").trim();
  const connectionId = String(
    stored?.connectionId || env.TEAMWORK_GRAPH_CONNECTION_ID || "",
  ).trim();
  const repositoryId = String(stored?.repositoryId || env.SECUREFLOW_REPOSITORY_ID || "").trim();
  const hasEnvToken =
    typeof env.SECUREFLOW_API_TOKEN === "string" && env.SECUREFLOW_API_TOKEN.trim().length > 0;

  return {
    baseUrl,
    queryKey,
    connectionId,
    repositoryId,
    configured: Boolean(baseUrl),
    hasToken: hasStoredToken || hasEnvToken,
  };
}

/**
 * Persist SecureFlow integration configuration in Forge KVS.
 *
 * @param {{
 *   baseUrl?: string;
 *   apiToken?: string;
 *   queryKey?: string;
 *   connectionId?: string;
 *   repositoryId?: string;
 * }} [params]
 * @param {{ kvsClient?: typeof kvs }} [deps]
 */
export async function saveSecureFlowConfig(
  { baseUrl, apiToken, queryKey, connectionId, repositoryId } = {},
  { kvsClient = kvs } = {},
) {
  const cleanUrl = trimTrailingSlashes(baseUrl || "");

  if (cleanUrl && !/^https:\/\//i.test(cleanUrl)) {
    return {
      ok: false,
      error: "SecureFlow API URL must use HTTPS (e.g. https://secure-flow-six.vercel.app).",
    };
  }

  const existing = (await kvsClient.get(KVS_CONFIG_KEY)) || {};
  await kvsClient.set(KVS_CONFIG_KEY, {
    baseUrl: cleanUrl || existing.baseUrl || "",
    queryKey: queryKey !== undefined ? String(queryKey).trim() : existing.queryKey || "",
    connectionId:
      connectionId !== undefined ? String(connectionId).trim() : existing.connectionId || "",
    repositoryId:
      repositoryId !== undefined ? String(repositoryId).trim() : existing.repositoryId || "",
    updatedAt: new Date().toISOString(),
  });

  if (typeof apiToken === "string" && apiToken.trim().length > 0) {
    await kvsClient.setSecret(KVS_SECRET_TOKEN_KEY, apiToken.trim());
  }

  return { ok: true };
}

async function resolveApiToken({
  kvsClient = kvs,
  env = /** @type {Record<string, string | undefined>} */ (process.env),
} = {}) {
  try {
    const secret = await kvsClient.getSecret(KVS_SECRET_TOKEN_KEY);
    if (typeof secret === "string" && secret.trim()) {
      return secret.trim();
    }
  } catch {
    // Ignore storage read fallback errors.
  }
  return typeof env.SECUREFLOW_API_TOKEN === "string" ? env.SECUREFLOW_API_TOKEN.trim() : "";
}

/**
 * Filter fetched findings by target keyword (repository name, file path, or Jira key link)
 * when a repository filter or entity ref is provided.
 */
function filterFindingsForTarget(findings, target) {
  if (!target || !Array.isArray(findings)) return Array.isArray(findings) ? findings : [];
  const needle = String(target).trim().toLowerCase();
  if (!needle) return findings;

  const matched = findings.filter((item) => {
    const haystack = [
      item.repositoryFullName,
      item.fileLocation,
      item.type,
      item.explanation,
      item.issueUrl,
      item.fingerprint,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    return haystack.includes(needle);
  });

  return matched.length > 0 ? matched : findings;
}

/**
 * Fetch real security findings from the configured SecureFlow platform API.
 * Returns structured status states (`ok`, `unconfigured`, `permission_denied`,
 * `rate_limited`, `error`) without synthesizing fake findings.
 */
export async function fetchSecureFlowFindings(
  { target = "", repositoryId = "", limit = 15 } = {},
  {
    fetchFn = globalThis.fetch,
    kvsClient = kvs,
    env = /** @type {Record<string, string | undefined>} */ (process.env),
  } = {},
) {
  const config = await getSecureFlowConfig({ kvsClient, env });
  if (!config.baseUrl) {
    return {
      status: "unconfigured",
      findings: [],
      total: 0,
      message:
        "SecureFlow API URL is not configured yet. Save an API URL and token in Settings to stream live security findings.",
    };
  }

  const token = await resolveApiToken({ kvsClient, env });
  const effectiveRepoId = repositoryId || config.repositoryId;
  const params = new URLSearchParams({ limit: String(limit) });
  if (effectiveRepoId) {
    params.set("repositoryId", effectiveRepoId);
  }

  const endpoint = `${config.baseUrl}/api/findings?${params.toString()}`;
  const headers = { Accept: "application/json" };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  try {
    const res = await fetchFn(endpoint, { method: "GET", headers });
    if (res.status === 429) {
      return {
        status: "rate_limited",
        findings: [],
        total: 0,
        retryAfterSeconds: parseRetryAfterSeconds(res.headers?.get?.("retry-after")) ?? 30,
        message: "SecureFlow API rate limit exceeded. Retry shortly.",
      };
    }
    if (res.status === 401 || res.status === 403) {
      return {
        status: "permission_denied",
        findings: [],
        total: 0,
        message:
          "SecureFlow API rejected credentials (401/403). Verify a valid Personal API Token with findings:read scope.",
      };
    }
    if (!res.ok) {
      return {
        status: "error",
        findings: [],
        total: 0,
        message: `SecureFlow API returned HTTP ${res.status}.`,
      };
    }

    const payload = await res.json();
    const rawFindings = Array.isArray(payload?.findings) ? payload.findings : [];
    const findings = filterFindingsForTarget(rawFindings, target);

    return {
      status: findings.length > 0 ? "ok" : "empty",
      findings,
      total: typeof payload?.total === "number" ? payload.total : findings.length,
      sourceUrl: config.baseUrl,
    };
  } catch (err) {
    return {
      status: "error",
      findings: [],
      total: 0,
      message:
        err instanceof Error ? err.message : "Failed to connect to SecureFlow findings endpoint.",
    };
  }
}
