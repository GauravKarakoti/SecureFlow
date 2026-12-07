/**
 * Configurable rate and execution scenario helpers for `load-tests/webhook.k6.js` (#2548).
 * Pure JS (no k6 runtime imports) so both k6 and Vitest can execute and verify it.
 */

const VALID_MODES = new Set(["rate", "ramping", "stages", "smoke"]);

/**
 * Parse a positive integer string or fall back cleanly.
 */
export function parsePositiveInt(value, fallback) {
  if (value === undefined || value === null || String(value).trim() === "") {
    return fallback;
  }
  const parsed = Number(String(value).trim());
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return fallback;
  }
  return Math.floor(parsed);
}

/**
 * Parse a positive floating-point number string or fall back cleanly.
 */
export function parsePositiveNumber(value, fallback) {
  if (value === undefined || value === null || String(value).trim() === "") {
    return fallback;
  }
  const parsed = Number(String(value).trim());
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return fallback;
  }
  return parsed;
}

/**
 * Resolve normalized load mode (`"rate"`, `"ramping"`, or `"smoke"`).
 */
export function resolveLoadMode(env = {}) {
  const raw = String(env.LOAD_MODE || "rate")
    .trim()
    .toLowerCase();
  if (!VALID_MODES.has(raw)) {
    return "rate";
  }
  return raw === "stages" ? "ramping" : raw;
}

/**
 * Build k6 `options` object for configurable arrival-rate, ramping, or smoke execution.
 *
 * Supported env vars:
 * - `LOAD_MODE`: `"rate"` (default), `"ramping"`/`"stages"`, or `"smoke"`
 * - `RATE` / `WEBHOOK_RATE`: requests per `TIME_UNIT` in `"rate"` mode (default: `20`)
 * - `TIME_UNIT`: k6 rate timeUnit (default: `"1s"`)
 * - `DURATION`: run duration in `"rate"` or `"smoke"` mode (default: `"30s"` / `"10s"`)
 * - `PRE_ALLOCATED_VUS`: initial VU pool in `"rate"` mode
 * - `MAX_VUS`: maximum VU ceiling in `"rate"` mode
 * - `P95_THRESHOLD_MS`: p95 latency SLA in ms (default: `500`)
 * - `ERROR_RATE_THRESHOLD`: max allowed HTTP failure rate (default: `0.01`)
 */
export function buildK6Options(env = {}) {
  const mode = resolveLoadMode(env);
  const p95ThresholdMs = parsePositiveInt(env.P95_THRESHOLD_MS, 500);
  const errorRateThreshold = parsePositiveNumber(env.ERROR_RATE_THRESHOLD, 0.01);

  const thresholds = {
    http_req_duration: [`p(95)<${p95ThresholdMs}`],
    http_req_failed: [`rate<${errorRateThreshold}`],
    checks: ["rate>0.99"],
  };

  if (mode === "smoke") {
    return {
      vus: parsePositiveInt(env.VUS, 2),
      duration: String(env.DURATION || "10s").trim() || "10s",
      thresholds,
    };
  }

  if (mode === "ramping") {
    return {
      stages: [
        { duration: "10s", target: 5 },
        { duration: "20s", target: 15 },
        { duration: "20s", target: 25 },
        { duration: "10s", target: 0 },
      ],
      thresholds,
    };
  }

  const rate = parsePositiveInt(env.RATE ?? env.WEBHOOK_RATE, 20);
  const timeUnit = String(env.TIME_UNIT || "1s").trim() || "1s";
  const duration = String(env.DURATION || "30s").trim() || "30s";
  const defaultPreAllocatedVUs = Math.max(10, Math.min(200, rate));
  const preAllocatedVUs = parsePositiveInt(env.PRE_ALLOCATED_VUS, defaultPreAllocatedVUs);
  const maxVUs = Math.max(preAllocatedVUs, parsePositiveInt(env.MAX_VUS, Math.max(100, rate * 4)));

  return {
    scenarios: {
      pull_request_webhooks: {
        executor: "constant-arrival-rate",
        rate,
        timeUnit,
        duration,
        preAllocatedVUs,
        maxVUs,
      },
    },
    thresholds,
  };
}

/**
 * Derive a synthetic GitHub webhook source IP for `X-Forwarded-For` distribution.
 * Rotates across 750 addresses inside `192.30.252.0/22` by default so high-rate
 * arrival benchmarks measure endpoint capacity unless `ROTATE_CLIENT_IP=false`.
 */
export function resolveClientIp(vu, iter, env = {}) {
  const rotate = String(env.ROTATE_CLIENT_IP ?? "true")
    .trim()
    .toLowerCase();
  if (rotate === "false" || rotate === "0") {
    return "192.30.252.1";
  }

  const slot = Math.abs((Math.max(1, vu) - 1) * 997 + Math.max(0, iter)) % 750;
  const thirdOctet = 252 + Math.floor(slot / 250);
  const fourthOctet = (slot % 250) + 1;
  return `192.30.${thirdOctet}.${fourthOctet}`;
}
