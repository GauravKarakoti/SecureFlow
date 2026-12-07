import http from "k6/http";
import { check, sleep } from "k6";
import { Counter, Trend } from "k6/metrics";
import { computeHmacSignature } from "./helpers/signature.js";
import { buildK6Options, resolveClientIp, resolveLoadMode } from "./helpers/config.js";
import { buildPullRequestPayload, generateDeliveryId } from "./helpers/payload.js";

// Custom metrics for granular throughput, latency, and error/rate-limit analysis
const successfulDeliveries = new Counter("webhook_successful_deliveries");
const failedDeliveries = new Counter("webhook_failed_deliveries");
const deliveryDuration = new Trend("webhook_delivery_duration", true);
const rateLimitedCount = new Counter("webhook_rate_limited");

const LOAD_MODE = resolveLoadMode(__ENV);

/**
 * Execution options & SLA thresholds (#1810, #2548):
 *  - Default (`LOAD_MODE=rate`): configurable `constant-arrival-rate` via `RATE` (req/s) & `DURATION`.
 *  - Optional `LOAD_MODE=ramping` (4-stage VU burst) or `LOAD_MODE=smoke` (2 VUs, 10s).
 *  - Thresholds: `http_req_duration` p(95) < P95_THRESHOLD_MS (500ms) & `http_req_failed` < 1%.
 */
export const options = buildK6Options(__ENV);

// Target configuration with defaults for local Docker Compose environment
const TARGET_URL = __ENV.TARGET_URL || "http://localhost:9002";
// Dedicated synthetic secret: NEVER use production or real secrets
const WEBHOOK_SECRET = __ENV.GITHUB_WEBHOOK_SECRET || "test-webhook-secret-load-testing-only";
const PR_ACTION = __ENV.PR_ACTION || "opened";
const WEBHOOK_PATH = "/api/webhooks/github";

const webhookEndpoint = TARGET_URL.endsWith(WEBHOOK_PATH)
  ? TARGET_URL
  : `${TARGET_URL.replace(/\/+$/, "")}${WEBHOOK_PATH}`;

export default function webhookLoadTest() {
  const deliveryId = generateDeliveryId();
  const payload = buildPullRequestPayload(__VU, __ITER, { action: PR_ACTION });
  const signature = computeHmacSignature(payload, WEBHOOK_SECRET);
  const clientIp = resolveClientIp(__VU, __ITER, __ENV);

  const headers = {
    "Content-Type": "application/json",
    "User-Agent": "GitHub-Hookshot/k6-load-test",
    "X-GitHub-Event": "pull_request",
    "X-GitHub-Delivery": deliveryId,
    "X-Hub-Signature-256": signature,
    "X-Forwarded-For": clientIp,
  };

  const startTime = Date.now();
  const res = http.post(webhookEndpoint, payload, { headers });
  deliveryDuration.add(Date.now() - startTime);

  const passed = check(res, {
    "status is 202 (queued) or 200": (r) => r.status === 202 || r.status === 200,
    "signature accepted (not 401)": (r) => r.status !== 401,
    "not rate limited (not 429)": (r) => r.status !== 429,
    "server error avoided (not 5xx)": (r) => r.status < 500,
  });

  if (passed) {
    successfulDeliveries.add(1);
  } else {
    failedDeliveries.add(1);
    if (res.status === 429) {
      rateLimitedCount.add(1);
    }
  }

  // Only pause in VU-driven modes; `constant-arrival-rate` schedules exact iteration pacing.
  if (LOAD_MODE !== "rate") {
    sleep(0.1);
  }
}
