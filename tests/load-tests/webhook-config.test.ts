import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildK6Options,
  resolveClientIp,
  resolveLoadMode,
} from "../../load-tests/helpers/config.js";
import { buildPullRequestPayload, generateDeliveryId } from "../../load-tests/helpers/payload.js";
import { computeHmacSignature } from "../../load-tests/helpers/signature.js";
import { parseGithubSignature, verifySignature } from "@/lib/github/webhook-verification";

describe("load-tests/helpers/config.js & payload.js (#2548)", () => {
  it("defaults to constant-arrival-rate at 20 req/s with SLA thresholds", () => {
    const opts = buildK6Options({});
    expect(opts.scenarios?.pull_request_webhooks).toMatchObject({
      executor: "constant-arrival-rate",
      rate: 20,
      timeUnit: "1s",
      duration: "30s",
    });
    expect(opts.thresholds.http_req_duration).toEqual(["p(95)<500"]);
    expect(opts.thresholds.http_req_failed).toEqual(["rate<0.01"]);
    expect(opts.thresholds.checks).toEqual(["rate>0.99"]);
  });

  it("supports configurable arrival rate, duration, VUs, and thresholds via env", () => {
    const opts = buildK6Options({
      RATE: "75",
      DURATION: "60s",
      PRE_ALLOCATED_VUS: "50",
      MAX_VUS: "250",
      P95_THRESHOLD_MS: "350",
      ERROR_RATE_THRESHOLD: "0.005",
    });

    expect(opts.scenarios?.pull_request_webhooks).toEqual({
      executor: "constant-arrival-rate",
      rate: 75,
      timeUnit: "1s",
      duration: "60s",
      preAllocatedVUs: 50,
      maxVUs: 250,
    });
    expect(opts.thresholds.http_req_duration).toEqual(["p(95)<350"]);
    expect(opts.thresholds.http_req_failed).toEqual(["rate<0.005"]);
  });

  it("supports ramping and smoke execution modes", () => {
    expect(resolveLoadMode({ LOAD_MODE: "stages" })).toBe("ramping");
    const ramping = buildK6Options({ LOAD_MODE: "ramping" });
    expect(Array.isArray(ramping.stages)).toBe(true);
    expect(ramping.stages).toHaveLength(4);

    const smoke = buildK6Options({ LOAD_MODE: "smoke", DURATION: "15s" });
    expect(smoke.vus).toBe(2);
    expect(smoke.duration).toBe("15s");
  });

  it("rotates synthetic GitHub client IPs unless disabled", () => {
    const first = resolveClientIp(1, 0, {});
    const second = resolveClientIp(1, 1, {});
    expect(first).toMatch(/^192\.30\.25[2-4]\.\d{1,3}$/);
    expect(second).toMatch(/^192\.30\.25[2-4]\.\d{1,3}$/);
    expect(first).not.toBe(second);

    expect(resolveClientIp(4, 9, { ROTATE_CLIENT_IP: "false" })).toBe("192.30.252.1");
  });

  it("generates synthetic pull_request payloads with valid HMAC-SHA256 signatures and no real secrets", () => {
    const secret = "test-webhook-secret-load-testing-only";
    const id1 = generateDeliveryId();
    const id2 = generateDeliveryId();
    expect(id1).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(id1).not.toBe(id2);

    const payloadJson = buildPullRequestPayload(2, 5, { action: "synchronize" });
    const parsed = JSON.parse(payloadJson);
    expect(parsed.action).toBe("synchronize");
    expect(parsed.repository.full_name).toBe("loadtest-org/sample-repo");
    expect(parsed.pull_request.number).toBe(200005);

    const sig = computeHmacSignature(payloadJson, secret);
    const hex = parseGithubSignature(sig);
    expect(hex).not.toBeNull();
    expect(verifySignature(payloadJson, secret, hex!)).toBe(true);
  });

  it("keeps k6 webhook load tests excluded from default CI and opt-in only", () => {
    const root = process.cwd();
    const defaultCi = fs.readFileSync(path.join(root, ".github/workflows/ci.yml"), "utf8");
    const manualWorkflow = fs.readFileSync(
      path.join(root, ".github/workflows/webhook-load-test.yml"),
      "utf8",
    );

    expect(defaultCi).not.toContain("webhook.k6.js");
    expect(defaultCi).not.toContain("k6 run");
    expect(manualWorkflow).toContain("workflow_dispatch:");
    expect(manualWorkflow).not.toMatch(/^\s*(push|pull_request):/m);
    expect(manualWorkflow).toContain("MOCK_LLM=true");
  });
});
