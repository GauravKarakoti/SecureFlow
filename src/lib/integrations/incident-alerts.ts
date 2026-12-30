/**
 * On-call Incident Alert Integrations: PagerDuty (Events API v2) & Opsgenie (#2841).
 *
 * - Stores provider credentials AES-256-GCM encrypted at rest in `ChatAlertChannel`.
 * - Triggers deduplicated alerts for configurable severities (never including secret values or snippets).
 * - Resolves/closes open alerts automatically when findings are fixed or dismissed.
 * - Retries transient failures (429 / 5xx / timeouts) with exponential backoff and logs outcomes to AuditLog.
 */

import "server-only";

import { createHash } from "node:crypto";
import prisma from "@/lib/prisma";
import { redis } from "@/lib/queue/redis";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { getGitHubWebUrl } from "@/lib/github/app-auth";
import { sanitizeNotificationMessage } from "@/lib/notifications/format";
import { isAtLeast, parseSeverity, type Severity } from "@/lib/severity";
import {
  dispatchOutboundWebhook,
  OutboundDeliveryError,
  resolveDispatchConfig,
  type DispatchConfig,
} from "@/lib/queue/outbound-dispatch";
import { decryptWebhookUrl, encryptWebhookUrl, delayMs } from "./chat-webhook";

export const INCIDENT_ALERT_PROVIDERS = ["pagerduty", "opsgenie"] as const;
export type IncidentAlertProvider = (typeof INCIDENT_ALERT_PROVIDERS)[number];

export const INCIDENT_REGIONS = ["us", "eu"] as const;
export type IncidentRegion = (typeof INCIDENT_REGIONS)[number];

export const INCIDENT_ALERT_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
export type IncidentAlertSeverity = (typeof INCIDENT_ALERT_SEVERITIES)[number];

export const PAGERDUTY_HOSTS: Record<IncidentRegion, string> = {
  us: "events.pagerduty.com",
  eu: "events.eu.pagerduty.com",
};

export const OPSGENIE_HOSTS: Record<IncidentRegion, string> = {
  us: "api.opsgenie.com",
  eu: "api.eu.opsgenie.com",
};

const PAGERDUTY_KEY_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const OPSGENIE_KEY_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

export const INCIDENT_OPEN_KEY_PREFIX = "incident-alert:open:";
export const INCIDENT_OPEN_TTL_SECONDS = 30 * 86_400; // 30 days
const inMemoryOpenIncidents = new Set<string>();

export function clearInMemoryOpenIncidents(): void {
  inMemoryOpenIncidents.clear();
}

export interface IncidentChannelRecord {
  id: string;
  userId: string;
  organizationLogin?: string | null;
  name: string;
  provider: string;
  encryptedUrl: string;
  maskedUrl: string;
  minSeverity: string;
  enabled: boolean;
}

export interface IncidentFindingInput {
  id?: string | null;
  type?: string | null;
  severity: string;
  fileLocation?: string | null;
  lineStart?: number | null;
  fingerprint?: string | null;
}

export interface IncidentTargetConfig {
  provider: IncidentAlertProvider;
  region: IncidentRegion;
  apiKey: string;
  endpointUrl: URL;
}

export function normalizeIncidentSeverity(
  value: unknown,
  fallback: IncidentAlertSeverity = "CRITICAL",
): IncidentAlertSeverity {
  const parsed = parseSeverity(value);
  if (parsed && parsed !== "NONE") {
    return parsed as IncidentAlertSeverity;
  }
  return fallback;
}

export function normalizeIncidentRegion(value: unknown): IncidentRegion {
  return String(value).trim().toLowerCase() === "eu" ? "eu" : "us";
}

export function validatePagerDutyRoutingKey(rawKey: string): string {
  if (typeof rawKey !== "string" || !rawKey.trim()) {
    throw new Error("PagerDuty Events API v2 routing key is required.");
  }
  const key = rawKey.trim();
  if (!PAGERDUTY_KEY_PATTERN.test(key)) {
    throw new Error(
      "Invalid PagerDuty routing key format. Expected 16-128 alphanumeric characters.",
    );
  }
  return key;
}

export function validateOpsgenieApiKey(rawKey: string): string {
  if (typeof rawKey !== "string" || !rawKey.trim()) {
    throw new Error("Opsgenie API key is required.");
  }
  const key = rawKey.trim();
  if (!OPSGENIE_KEY_PATTERN.test(key)) {
    throw new Error("Invalid Opsgenie API key format. Expected 16-128 characters.");
  }
  return key;
}

export function buildIncidentDestinationUrl(params: {
  provider: IncidentAlertProvider;
  apiKey: string;
  region?: IncidentRegion;
}): string {
  const region = normalizeIncidentRegion(params.region);
  if (params.provider === "pagerduty") {
    const key = validatePagerDutyRoutingKey(params.apiKey);
    const url = new URL(`https://${PAGERDUTY_HOSTS[region]}/v2/enqueue`);
    url.searchParams.set("routing_key", key);
    return url.toString();
  }

  const key = validateOpsgenieApiKey(params.apiKey);
  const url = new URL(`https://${OPSGENIE_HOSTS[region]}/v2/alerts`);
  url.searchParams.set("api_key", key);
  return url.toString();
}

export function assertIncidentDestinationUrl(
  rawUrl: string,
  expectedProvider?: IncidentAlertProvider,
): IncidentTargetConfig {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new Error("Incident destination URL is required.");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("Invalid incident destination URL.");
  }

  if (parsed.protocol !== "https:") {
    throw new Error(`Invalid scheme "${parsed.protocol}" — only https is allowed.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Incident URL must not embed basic-auth credentials.");
  }
  if (parsed.port && parsed.port !== "" && parsed.port !== "443") {
    throw new Error("Incident URL must not specify a custom port.");
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  let resolved: IncidentTargetConfig | null = null;

  if (hostname === PAGERDUTY_HOSTS.us || hostname === PAGERDUTY_HOSTS.eu) {
    if (parsed.pathname !== "/v2/enqueue") {
      throw new Error("Invalid PagerDuty Events API v2 path (expected /v2/enqueue).");
    }
    const region: IncidentRegion = hostname === PAGERDUTY_HOSTS.eu ? "eu" : "us";
    const apiKey = validatePagerDutyRoutingKey(parsed.searchParams.get("routing_key") || "");
    resolved = { provider: "pagerduty", region, apiKey, endpointUrl: parsed };
  } else if (hostname === OPSGENIE_HOSTS.us || hostname === OPSGENIE_HOSTS.eu) {
    if (parsed.pathname !== "/v2/alerts") {
      throw new Error("Invalid Opsgenie Alert API v2 path (expected /v2/alerts).");
    }
    const region: IncidentRegion = hostname === OPSGENIE_HOSTS.eu ? "eu" : "us";
    const apiKey = validateOpsgenieApiKey(parsed.searchParams.get("api_key") || "");
    resolved = { provider: "opsgenie", region, apiKey, endpointUrl: parsed };
  }

  if (!resolved) {
    throw new Error(
      `Invalid incident host "${hostname}" — only official PagerDuty or Opsgenie API hosts are allowed.`,
    );
  }

  if (expectedProvider && resolved.provider !== expectedProvider) {
    throw new Error(
      `Destination belongs to "${resolved.provider}", expected "${expectedProvider}".`,
    );
  }

  return resolved;
}

export function maskIncidentKey(key: string): string {
  const clean = key.trim();
  if (clean.length <= 4) return "••••";
  return `••••••••${clean.slice(-4)}`;
}

export function maskIncidentDestinationUrl(rawUrl: string | null | undefined): string {
  if (!rawUrl || !rawUrl.trim()) return "••••••••••••••••";
  try {
    const parsed = assertIncidentDestinationUrl(rawUrl);
    const label = parsed.provider === "pagerduty" ? "PagerDuty Events v2" : "Opsgenie Alerts v2";
    const host =
      parsed.provider === "pagerduty"
        ? PAGERDUTY_HOSTS[parsed.region]
        : OPSGENIE_HOSTS[parsed.region];
    return `${label} (${host} · ${maskIncidentKey(parsed.apiKey)})`;
  } catch {
    return "••••••••••••••••";
  }
}

export function maskIncidentSecrets(text: string): string {
  if (!text) return "";
  return text
    .replace(/(routing_key|api_key)=[^&\s]+/gi, "$1=[REDACTED]")
    .replace(/GenieKey\s+[A-Za-z0-9_-]+/gi, "GenieKey [REDACTED]");
}

export function encryptIncidentDestinationUrl(rawUrl: string): string {
  return encryptWebhookUrl(rawUrl.trim());
}

export function decryptIncidentDestinationUrl(stored: string): string {
  return decryptWebhookUrl(stored);
}

/**
 * Deterministic incident dedup_key / Opsgenie alias scoped to repository + finding identity.
 */
export function computeIncidentDedupKey(
  repositoryIdentifier: string,
  findingIdentifier: string,
): string {
  const hash = createHash("sha256")
    .update(`${repositoryIdentifier.trim().toLowerCase()}\0${findingIdentifier.trim()}`)
    .digest("hex")
    .slice(0, 32);
  return `secureflow-${hash}`;
}

function mapSeverityToPagerDuty(severity: Severity): "critical" | "error" | "warning" | "info" {
  if (severity === "CRITICAL") return "critical";
  if (severity === "HIGH") return "error";
  if (severity === "MEDIUM") return "warning";
  return "info";
}

function mapSeverityToOpsgeniePriority(severity: Severity): "P1" | "P2" | "P3" | "P4" | "P5" {
  if (severity === "CRITICAL") return "P1";
  if (severity === "HIGH") return "P2";
  if (severity === "MEDIUM") return "P3";
  if (severity === "LOW") return "P4";
  return "P5";
}

function sanitizeField(raw: string | null | undefined, fallback: string, maxLen = 140): string {
  if (!raw || !raw.trim()) return fallback;
  const cleaned = sanitizeNotificationMessage(maskFindingText(raw.trim())).replace(/[\r\n]+/g, " ");
  return cleaned.slice(0, maxLen) || fallback;
}

function buildPrUrl(repositoryFullName: string, prNumber: number, webUrl?: string): string {
  const base = (webUrl ?? getGitHubWebUrl()).replace(/\/+$/, "");
  return `${base}/${encodeURI(repositoryFullName)}/pull/${prNumber}`;
}

function buildFindingUrl(args: {
  findingId?: string | null;
  repositoryId?: string;
  fingerprint?: string | null;
  dashboardUrl?: string;
}): string {
  const appBase = (
    args.dashboardUrl ||
    process.env.NEXT_PUBLIC_APP_URL ||
    "https://app.secureflow.dev"
  ).replace(/\/+$/, "");
  if (args.findingId) {
    return `${appBase}/dashboard/findings/${encodeURIComponent(args.findingId)}`;
  }
  const params = new URLSearchParams();
  if (args.repositoryId) params.set("repo", args.repositoryId);
  if (args.fingerprint) params.set("fingerprint", args.fingerprint);
  const qs = params.toString();
  return qs ? `${appBase}/dashboard/findings?${qs}` : `${appBase}/dashboard/findings`;
}

export function buildIncidentTriggerRequest(params: {
  target: IncidentTargetConfig;
  dedupKey: string;
  repositoryId?: string;
  repositoryFullName: string;
  prNumber: number;
  finding: IncidentFindingInput;
  webUrl?: string;
  dashboardUrl?: string;
  isTest?: boolean;
}): {
  url: string;
  payload: Record<string, unknown>;
  headers?: Record<string, string>;
} {
  const severity: Severity = parseSeverity(params.finding.severity) ?? "HIGH";
  const safeRepo = sanitizeField(params.repositoryFullName, "unknown/repository", 140);
  const safeRule = sanitizeField(params.finding.type, "Security Finding", 120);
  const safeFile = params.finding.fileLocation
    ? sanitizeField(params.finding.fileLocation, "unknown", 140)
    : undefined;
  const prUrl = buildPrUrl(safeRepo, params.prNumber, params.webUrl);
  const findingUrl = buildFindingUrl({
    findingId: params.finding.id,
    repositoryId: params.repositoryId,
    fingerprint: params.finding.fingerprint,
    dashboardUrl: params.dashboardUrl,
  });

  const prefix = params.isTest ? "[TEST] " : "";
  const summary = `${prefix}[${severity}] ${safeRule} in ${safeRepo} (PR #${params.prNumber})`;

  if (params.target.provider === "pagerduty") {
    return {
      url: `https://${PAGERDUTY_HOSTS[params.target.region]}/v2/enqueue`,
      payload: {
        routing_key: params.target.apiKey,
        event_action: "trigger",
        dedup_key: params.dedupKey,
        client: "SecureFlow",
        client_url: findingUrl,
        payload: {
          summary: summary.slice(0, 1024),
          source: safeRepo,
          severity: mapSeverityToPagerDuty(severity),
          group: safeRule,
          class: "security_finding",
          ...(safeFile ? { component: safeFile } : {}),
          custom_details: {
            severity,
            repository: safeRepo,
            rule: safeRule,
            pull_request_number: params.prNumber,
            pull_request_url: prUrl,
            finding_url: findingUrl,
            ...(safeFile ? { file: safeFile } : {}),
            ...(typeof params.finding.lineStart === "number"
              ? { line: params.finding.lineStart }
              : {}),
          },
        },
        links: [
          { href: prUrl, text: `Pull Request #${params.prNumber}` },
          { href: findingUrl, text: "SecureFlow Finding" },
        ],
      },
    };
  }

  return {
    url: `https://${OPSGENIE_HOSTS[params.target.region]}/v2/alerts`,
    headers: {
      Authorization: `GenieKey ${params.target.apiKey}`,
    },
    payload: {
      message: summary.slice(0, 130),
      alias: params.dedupKey,
      description: `Severity: ${severity}\nRepository: ${safeRepo}\nRule: ${safeRule}\nPull Request: ${prUrl}\nFinding: ${findingUrl}`,
      priority: mapSeverityToOpsgeniePriority(severity),
      entity: safeRepo,
      source: "SecureFlow",
      tags: ["secureflow", severity.toLowerCase(), params.isTest ? "test" : "security"],
      details: {
        severity,
        repository: safeRepo,
        rule: safeRule,
        pull_request_number: String(params.prNumber),
        pull_request_url: prUrl,
        finding_url: findingUrl,
        ...(safeFile ? { file: safeFile } : {}),
      },
    },
  };
}

export function buildIncidentResolveRequest(params: {
  target: IncidentTargetConfig;
  dedupKey: string;
  note?: string;
}): {
  url: string;
  payload: Record<string, unknown>;
  headers?: Record<string, string>;
} {
  const safeNote = sanitizeField(params.note, "Finding resolved or dismissed in SecureFlow.", 240);

  if (params.target.provider === "pagerduty") {
    return {
      url: `https://${PAGERDUTY_HOSTS[params.target.region]}/v2/enqueue`,
      payload: {
        routing_key: params.target.apiKey,
        event_action: "resolve",
        dedup_key: params.dedupKey,
      },
    };
  }

  return {
    url: `https://${OPSGENIE_HOSTS[params.target.region]}/v2/alerts/${encodeURIComponent(params.dedupKey)}/close?identifierType=alias`,
    headers: {
      Authorization: `GenieKey ${params.target.apiKey}`,
    },
    payload: {
      user: "SecureFlow",
      source: "SecureFlow",
      note: safeNote,
    },
  };
}

async function claimOpenIncident(
  channelId: string,
  dedupKey: string,
  redisClient: any = redis,
): Promise<boolean> {
  const lockKey = `${INCIDENT_OPEN_KEY_PREFIX}${channelId}:${dedupKey}`;
  if (redisClient && typeof redisClient.set === "function") {
    try {
      const res = await redisClient.set(lockKey, "1", "EX", INCIDENT_OPEN_TTL_SECONDS, "NX");
      return res === "OK";
    } catch {
      // Fallback to in-memory tracking
    }
  }
  if (inMemoryOpenIncidents.has(lockKey)) {
    return false;
  }
  inMemoryOpenIncidents.add(lockKey);
  return true;
}

async function releaseOpenIncident(
  channelId: string,
  dedupKey: string,
  redisClient: any = redis,
): Promise<void> {
  const lockKey = `${INCIDENT_OPEN_KEY_PREFIX}${channelId}:${dedupKey}`;
  inMemoryOpenIncidents.delete(lockKey);
  if (redisClient && typeof redisClient.del === "function") {
    try {
      await redisClient.del(lockKey);
    } catch {
      // Best-effort cleanup
    }
  }
}

export async function deliverIncidentRequest(
  request: {
    url: string;
    payload: Record<string, unknown>;
    headers?: Record<string, string>;
  },
  options: {
    provider: IncidentAlertProvider;
    maxRetries?: number;
    initialBackoffMs?: number;
    maxRetryDelayMs?: number;
    timeoutMs?: number;
    config?: DispatchConfig;
  },
): Promise<{ success: boolean; attempts: number; error?: string }> {
  const parsedUrl = new URL(request.url);
  const maxRetries = options.maxRetries ?? 3;
  const initialBackoffMs = options.initialBackoffMs ?? 150;
  const maxRetryDelayMs = options.maxRetryDelayMs ?? 15_000;
  const baseConfig = options.config ?? resolveDispatchConfig();

  const config: DispatchConfig = {
    ...baseConfig,
    allowedHosts: [parsedUrl.hostname],
    allowInsecureHttp: false,
    allowPrivateNetworks: false,
    timeoutMs: options.timeoutMs ?? 5_000,
  };

  let attempts = 0;
  let lastError: string | undefined;

  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    attempts = attempt;
    try {
      const res = await dispatchOutboundWebhook(
        {
          url: request.url,
          payload: request.payload,
          ...(request.headers ? { headers: request.headers } : {}),
        },
        { config },
      );
      if (res.status >= 200 && res.status < 300) {
        return { success: true, attempts };
      }

      const resAny = res as { status: number; retryAfterSeconds?: number };
      lastError = `${options.provider} API responded with HTTP ${resAny.status}`;
      const isRetryable = resAny.status === 429 || resAny.status >= 500;
      if (!isRetryable || attempt >= maxRetries) {
        break;
      }
      const expDelay = initialBackoffMs * Math.pow(2, attempt - 1);
      const waitMs =
        resAny.status === 429 && typeof resAny.retryAfterSeconds === "number"
          ? Math.max(expDelay, resAny.retryAfterSeconds * 1000)
          : expDelay;
      await delayMs(Math.min(waitMs, maxRetryDelayMs));
    } catch (err) {
      if (err instanceof OutboundDeliveryError) {
        if (err.status === 401 || err.status === 403) {
          lastError = `Invalid or unauthorized ${options.provider} credentials (HTTP ${err.status}).`;
        } else if (err.status === 400 || err.status === 404) {
          lastError = `${options.provider} rejected alert request (HTTP ${err.status}).`;
        } else {
          lastError = maskIncidentSecrets(err.message);
        }
        if (!err.retryable || attempt >= maxRetries) {
          break;
        }
        const expDelay = initialBackoffMs * Math.pow(2, attempt - 1);
        const waitMs =
          err.status === 429 && typeof err.retryAfterSeconds === "number"
            ? Math.max(expDelay, err.retryAfterSeconds * 1000)
            : expDelay;
        await delayMs(Math.min(waitMs, maxRetryDelayMs));
      } else {
        lastError = maskIncidentSecrets(err instanceof Error ? err.message : String(err));
        if (attempt >= maxRetries) {
          break;
        }
        await delayMs(Math.min(initialBackoffMs * Math.pow(2, attempt - 1), maxRetryDelayMs));
      }
    }
  }

  return {
    success: false,
    attempts,
    error: maskIncidentSecrets(lastError || "Incident alert delivery failed"),
  };
}

async function writeIncidentAuditLog(params: {
  userId?: string | null;
  action: string;
  resource: string;
  success: boolean;
  channel: IncidentChannelRecord;
  provider: IncidentAlertProvider;
  dedupKey: string;
  attempts: number;
  error?: string;
}): Promise<void> {
  if (!params.userId) return;
  try {
    await (prisma as any).auditLog?.create?.({
      data: sanitizeAuditLogInput({
        userId: params.userId,
        action: params.action,
        resource: params.resource,
        decision: params.success ? "SUCCESS" : "FAILURE",
        metadata: {
          channelId: params.channel.id,
          channelName: params.channel.name,
          provider: params.provider,
          maskedDestination: params.channel.maskedUrl,
          dedupKey: params.dedupKey,
          attempts: params.attempts,
          ...(params.error ? { error: maskIncidentSecrets(params.error) } : {}),
        },
      }),
    });
  } catch (err) {
    console.warn("[IncidentAlerts] Failed to write audit log:", err);
  }
}

/**
 * Triggers PagerDuty / Opsgenie alerts for findings meeting each configured channel's `minSeverity`.
 * Deduplicates by `(channelId, repository, fingerprint)` so repeated scans never create duplicates.
 */
export async function dispatchIncidentAlerts(params: {
  userId?: string | null;
  repositoryId?: string;
  repositoryFullName: string;
  prNumber: number;
  findings: readonly IncidentFindingInput[];
  webUrl?: string;
  dashboardUrl?: string;
  maxRetries?: number;
  initialBackoffMs?: number;
  dispatchConfig?: DispatchConfig;
}): Promise<{ attempted: number; sent: number; failed: number; deduplicated: number }> {
  const summary = { attempted: 0, sent: 0, failed: 0, deduplicated: 0 };
  if (!params.userId || !Array.isArray(params.findings) || params.findings.length === 0) {
    return summary;
  }

  try {
    const repoOwner = params.repositoryFullName.split("/")[0]?.trim() || "";
    const channels: IncidentChannelRecord[] =
      (await (prisma as any).chatAlertChannel?.findMany?.({
        where: {
          userId: params.userId,
          enabled: true,
          provider: { in: [...INCIDENT_ALERT_PROVIDERS] },
          ...(repoOwner
            ? { OR: [{ organizationLogin: null }, { organizationLogin: repoOwner }] }
            : {}),
        },
        orderBy: { createdAt: "asc" },
      })) ?? [];

    if (channels.length === 0) {
      return summary;
    }

    const repoKey = params.repositoryId || params.repositoryFullName;

    for (const channel of channels) {
      const minSeverity = normalizeIncidentSeverity(channel.minSeverity, "CRITICAL");
      const matching = params.findings.filter((f) => isAtLeast(f.severity, minSeverity));
      if (matching.length === 0) continue;

      const rawUrl = decryptIncidentDestinationUrl(channel.encryptedUrl);
      let target: IncidentTargetConfig;
      try {
        target = assertIncidentDestinationUrl(
          rawUrl,
          (INCIDENT_ALERT_PROVIDERS as readonly string[]).includes(channel.provider)
            ? (channel.provider as IncidentAlertProvider)
            : undefined,
        );
      } catch (err) {
        summary.attempted += 1;
        summary.failed += 1;
        const message = maskIncidentSecrets(err instanceof Error ? err.message : String(err));
        await writeIncidentAuditLog({
          userId: params.userId,
          action: "INCIDENT_ALERT_FAILED",
          resource: `${params.repositoryFullName}#${params.prNumber}`,
          success: false,
          channel,
          provider: (channel.provider as IncidentAlertProvider) || "pagerduty",
          dedupKey: "invalid-target",
          attempts: 0,
          error: message,
        });
        continue;
      }

      for (const finding of matching) {
        const findingKey =
          finding.fingerprint ||
          finding.id ||
          `${finding.type || "finding"}:${finding.fileLocation || "unknown"}:${finding.lineStart ?? 0}`;
        const dedupKey = computeIncidentDedupKey(repoKey, findingKey);

        const isNew = await claimOpenIncident(channel.id, dedupKey);
        if (!isNew) {
          summary.deduplicated += 1;
          continue;
        }

        summary.attempted += 1;
        const req = buildIncidentTriggerRequest({
          target,
          dedupKey,
          repositoryId: params.repositoryId,
          repositoryFullName: params.repositoryFullName,
          prNumber: params.prNumber,
          finding,
          webUrl: params.webUrl,
          dashboardUrl: params.dashboardUrl,
        });

        const delivery = await deliverIncidentRequest(req, {
          provider: target.provider,
          maxRetries: params.maxRetries ?? 3,
          initialBackoffMs: params.initialBackoffMs ?? 150,
          config: params.dispatchConfig,
        });

        if (delivery.success) {
          summary.sent += 1;
        } else {
          summary.failed += 1;
          await releaseOpenIncident(channel.id, dedupKey);
        }

        try {
          await (prisma as any).chatAlertChannel?.update?.({
            where: { id: channel.id },
            data: {
              lastStatus: delivery.success ? "SUCCESS" : "FAILURE",
              lastError: delivery.success ? null : delivery.error || "Delivery failed",
              lastSentAt: new Date(),
            },
          });
        } catch {
          // Non-blocking status update
        }

        await writeIncidentAuditLog({
          userId: params.userId,
          action: delivery.success ? "INCIDENT_ALERT_TRIGGERED" : "INCIDENT_ALERT_FAILED",
          resource: `${params.repositoryFullName}#${params.prNumber}`,
          success: delivery.success,
          channel,
          provider: target.provider,
          dedupKey,
          attempts: delivery.attempts,
          error: delivery.error,
        });
      }
    }
  } catch (err) {
    console.error("[IncidentAlerts] Failed dispatching incident alerts:", err);
  }

  return summary;
}

/**
 * Resolves / closes active PagerDuty or Opsgenie alerts when findings are fixed or dismissed.
 */
export async function resolveIncidentAlerts(params: {
  userId?: string | null;
  repositoryId?: string;
  repositoryFullName?: string;
  fingerprints: readonly string[];
  note?: string;
  maxRetries?: number;
  initialBackoffMs?: number;
  dispatchConfig?: DispatchConfig;
}): Promise<{ attempted: number; resolved: number; failed: number }> {
  const summary = { attempted: 0, resolved: 0, failed: 0 };
  if (!params.userId || !Array.isArray(params.fingerprints) || params.fingerprints.length === 0) {
    return summary;
  }

  try {
    const repoOwner = params.repositoryFullName?.split("/")[0]?.trim() || "";
    const channels: IncidentChannelRecord[] =
      (await (prisma as any).chatAlertChannel?.findMany?.({
        where: {
          userId: params.userId,
          enabled: true,
          provider: { in: [...INCIDENT_ALERT_PROVIDERS] },
          ...(repoOwner
            ? { OR: [{ organizationLogin: null }, { organizationLogin: repoOwner }] }
            : {}),
        },
        orderBy: { createdAt: "asc" },
      })) ?? [];

    if (channels.length === 0) {
      return summary;
    }

    const repoKeys = Array.from(
      new Set(
        [params.repositoryId, params.repositoryFullName].filter((v): v is string => Boolean(v)),
      ),
    );
    const primaryRepoKey = repoKeys[0] || "unknown";
    const uniqueFingerprints = Array.from(new Set(params.fingerprints.filter(Boolean)));

    for (const channel of channels) {
      const rawUrl = decryptIncidentDestinationUrl(channel.encryptedUrl);
      let target: IncidentTargetConfig;
      try {
        target = assertIncidentDestinationUrl(rawUrl);
      } catch {
        continue;
      }

      for (const fingerprint of uniqueFingerprints) {
        const dedupKey = computeIncidentDedupKey(primaryRepoKey, fingerprint);
        await releaseOpenIncident(channel.id, dedupKey);
        for (const altRepoKey of repoKeys) {
          if (altRepoKey !== primaryRepoKey) {
            await releaseOpenIncident(channel.id, computeIncidentDedupKey(altRepoKey, fingerprint));
          }
        }

        summary.attempted += 1;
        const req = buildIncidentResolveRequest({
          target,
          dedupKey,
          note: params.note,
        });

        const delivery = await deliverIncidentRequest(req, {
          provider: target.provider,
          maxRetries: params.maxRetries ?? 3,
          initialBackoffMs: params.initialBackoffMs ?? 150,
          config: params.dispatchConfig,
        });

        if (delivery.success) {
          summary.resolved += 1;
        } else {
          summary.failed += 1;
        }

        await writeIncidentAuditLog({
          userId: params.userId,
          action: delivery.success ? "INCIDENT_ALERT_RESOLVED" : "INCIDENT_ALERT_RESOLVE_FAILED",
          resource: `${params.repositoryFullName || primaryRepoKey}:${fingerprint.slice(0, 12)}`,
          success: delivery.success,
          channel,
          provider: target.provider,
          dedupKey,
          attempts: delivery.attempts,
          error: delivery.error,
        });
      }
    }
  } catch (err) {
    console.error("[IncidentAlerts] Failed resolving incident alerts:", err);
  }

  return summary;
}
