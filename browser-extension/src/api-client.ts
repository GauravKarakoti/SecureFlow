import type { ExtensionSettings, FetchSummaryOutcome, PrSummaryResponse } from "./types";

export const DEFAULT_SERVER_URL = "https://secure-flow-six.vercel.app";
export const SETTINGS_STORAGE_KEY = "secureflow_extension_settings";

/**
 * Normalizes and validates stored settings. Explicitly retains ONLY `serverUrl`
 * and `apiToken` so zero repository code or PR contents can ever be persisted.
 */
export function sanitizeExtensionSettings(
  raw: Partial<ExtensionSettings> | null | undefined,
): ExtensionSettings {
  const serverUrl = normalizeServerUrl(raw?.serverUrl || DEFAULT_SERVER_URL);
  const apiToken = typeof raw?.apiToken === "string" ? raw.apiToken.trim() : "";
  return { serverUrl, apiToken };
}

export function normalizeServerUrl(rawUrl: string): string {
  const trimmed = (rawUrl || "").trim();
  if (!trimmed) return DEFAULT_SERVER_URL;
  const parsed = new URL(trimmed);
  if (
    parsed.protocol !== "https:" &&
    !(
      parsed.protocol === "http:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
    )
  ) {
    throw new Error("Server URL must use HTTPS (or http://localhost for local development).");
  }
  return parsed.origin;
}

export interface StorageLike {
  get(key: string): Promise<Record<string, unknown>> | Record<string, unknown>;
  set?(items: Record<string, unknown>): Promise<unknown> | unknown;
  remove?(keys: string | string[]): Promise<unknown> | unknown;
}

export async function loadExtensionSettings(storage: StorageLike): Promise<ExtensionSettings> {
  const res = await storage.get(SETTINGS_STORAGE_KEY);
  const stored = (res?.[SETTINGS_STORAGE_KEY] ?? null) as Partial<ExtensionSettings> | null;
  return sanitizeExtensionSettings(stored);
}

export async function saveExtensionSettings(
  storage: StorageLike,
  input: Partial<ExtensionSettings>,
): Promise<ExtensionSettings> {
  const clean = sanitizeExtensionSettings(input);
  if (typeof storage.set === "function") {
    await storage.set({ [SETTINGS_STORAGE_KEY]: clean });
  }
  return clean;
}

export async function fetchPrScanSummary(params: {
  serverUrl: string;
  apiToken: string;
  repositoryFullName: string;
  prNumber: number;
  fetchImpl?: typeof fetch;
}): Promise<FetchSummaryOutcome> {
  const token = (params.apiToken || "").trim();
  if (!token) {
    return {
      status: "missing_token",
      message: "API token not configured. Add a scoped token (scans:read) in Extension Options.",
    };
  }

  let origin: string;
  try {
    origin = normalizeServerUrl(params.serverUrl);
  } catch (err: unknown) {
    return {
      status: "error",
      message: err instanceof Error ? err.message : "Invalid SecureFlow server URL.",
    };
  }

  const endpoint = `${origin}/api/extension/pr-summary?repository=${encodeURIComponent(params.repositoryFullName)}&pr=${encodeURIComponent(String(params.prNumber))}`;
  const fetcher = params.fetchImpl ?? fetch;

  let res: Response;
  try {
    res = await fetcher(endpoint, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
    });
  } catch {
    return {
      status: "error",
      message: "Unable to reach SecureFlow server.",
    };
  }

  if (res.status === 401 || res.status === 403) {
    const errBody = (await res.json().catch(() => ({}))) as { error?: string };
    return {
      status: "invalid_token",
      message:
        errBody.error ||
        (res.status === 401
          ? "Invalid or expired API token. Update your token in Extension Options."
          : "API token lacks required scans:read scope."),
    };
  }

  if (res.status === 404) {
    return { status: "not_connected" };
  }

  if (!res.ok) {
    return {
      status: "error",
      message: `SecureFlow returned HTTP ${res.status}.`,
    };
  }

  const data = (await res.json()) as PrSummaryResponse & { connected?: boolean };
  if (!data || data.connected !== true) {
    return { status: "not_connected" };
  }

  // Defensive strip: ensure no unexpected code properties ever propagate
  const safeTopFindings = (Array.isArray(data.topFindings) ? data.topFindings : [])
    .slice(0, 3)
    .map((f) => ({
      id: String(f.id),
      type: String(f.type),
      severity: f.severity,
      fileLocation: String(f.fileLocation),
      lineStart: typeof f.lineStart === "number" ? f.lineStart : null,
      lineEnd: typeof f.lineEnd === "number" ? f.lineEnd : null,
    }));

  return {
    status: "ok",
    data: {
      connected: true,
      scanned: Boolean(data.scanned),
      repository: String(data.repository),
      prNumber: Number(data.prNumber),
      verdict: String(data.verdict || "PENDING"),
      status: String(data.status || "REVIEW_REQUIRED"),
      riskScore: Number(data.riskScore || 0),
      scannedAt: data.scannedAt,
      severityCounts: {
        CRITICAL: Number(data.severityCounts?.CRITICAL || 0),
        HIGH: Number(data.severityCounts?.HIGH || 0),
        MEDIUM: Number(data.severityCounts?.MEDIUM || 0),
        LOW: Number(data.severityCounts?.LOW || 0),
        INFO: Number(data.severityCounts?.INFO || 0),
      },
      totalFindings: Number(data.totalFindings || 0),
      topFindings: safeTopFindings,
      missionControlUrl: String(data.missionControlUrl),
    },
  };
}
