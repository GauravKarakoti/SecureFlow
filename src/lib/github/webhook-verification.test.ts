import { describe, it, expect } from "vitest";
import { createHmac } from "crypto";
import {
  DEFAULT_MAX_WEBHOOK_BYTES,
  TRACKED_EVENTS,
  admitWebhook,
  isPayloadTooLarge,
  isTrackedEvent,
  isSecureFlowCheckRun,
  isSecureFlowCheckSuite,
  normalizeDeliveryId,
  parseGithubSignature,
  parseMaxWebhookBytes,
  parseWebhookPayload,
  payloadByteLength,
  verifySignature,
  verifyWebhookSignatureWithRotation,
  webhookJobId,
} from "./webhook-verification";

const SECRET = "test-webhook-secret";
const BODY = JSON.stringify({ action: "opened", repository: { full_name: "org/repo" } });

function sign(body: string, secret = SECRET): string {
  return `sha256=${createHmac("sha256", secret).update(body, "utf8").digest("hex")}`;
}

describe("parseGithubSignature", () => {
  it("extracts the digest from a well-formed header", () => {
    const header = sign(BODY);
    expect(parseGithubSignature(header)).toBe(header.slice("sha256=".length));
  });

  it("lowercases the digest so casing cannot produce a mismatch", () => {
    const hex = "A".repeat(64);
    expect(parseGithubSignature(`sha256=${hex}`)).toBe("a".repeat(64));
  });

  it.each([
    ["missing header", null],
    ["undefined header", undefined],
    ["empty string", ""],
    ["wrong algorithm prefix", `md5=${"a".repeat(64)}`],
    ["no prefix at all", "a".repeat(64)],
    ["digest too short", `sha256=${"a".repeat(63)}`],
    ["digest too long", `sha256=${"a".repeat(65)}`],
  ])("rejects %s", (_label, header) => {
    expect(parseGithubSignature(header as string | null)).toBeNull();
  });

  it("rejects a non-hex digest instead of letting Buffer.from truncate it", () => {
    // Buffer.from('zz…', 'hex') silently returns a zero-length buffer. Relying
    // on a downstream length check to compensate for an unvalidated parse is
    // the kind of thing that breaks when the downstream check moves.
    expect(parseGithubSignature(`sha256=${"z".repeat(64)}`)).toBeNull();
    expect(parseGithubSignature(`sha256=${"a".repeat(63)}g`)).toBeNull();
  });

  it("rejects a non-string header", () => {
    expect(parseGithubSignature(42 as unknown as string)).toBeNull();
  });
});

describe("verifySignature", () => {
  it("accepts a signature produced with the same secret", () => {
    const hex = parseGithubSignature(sign(BODY))!;
    expect(verifySignature(BODY, SECRET, hex)).toBe(true);
  });

  it("rejects a signature produced with a different secret", () => {
    const hex = parseGithubSignature(sign(BODY, "other-secret"))!;
    expect(verifySignature(BODY, SECRET, hex)).toBe(false);
  });

  it("rejects when a single byte of the body changed", () => {
    const hex = parseGithubSignature(sign(BODY))!;
    expect(verifySignature(`${BODY} `, SECRET, hex)).toBe(false);
  });

  it("handles multi-byte characters, which byte length and string length disagree on", () => {
    const body = JSON.stringify({ repo: "café-☕-repo" });
    const hex = parseGithubSignature(sign(body))!;
    expect(verifySignature(body, SECRET, hex)).toBe(true);
  });

  it("returns false rather than throwing on a length mismatch", () => {
    // timingSafeEqual throws when the buffers differ in length.
    expect(() => verifySignature(BODY, SECRET, "abcd")).not.toThrow();
    expect(verifySignature(BODY, SECRET, "abcd")).toBe(false);
  });
});

describe("verifyWebhookSignatureWithRotation", () => {
  const PREVIOUS_SECRET = "test-webhook-secret-previous";

  it("returns 'current' when signed with the active secret", () => {
    const hex = parseGithubSignature(sign(BODY, SECRET))!;
    expect(verifyWebhookSignatureWithRotation(BODY, SECRET, PREVIOUS_SECRET, hex)).toBe("current");
  });

  it("returns 'previous' when current secret does not match but previous secret does", () => {
    const hex = parseGithubSignature(sign(BODY, PREVIOUS_SECRET))!;
    expect(verifyWebhookSignatureWithRotation(BODY, SECRET, PREVIOUS_SECRET, hex)).toBe("previous");
  });

  it("returns null when neither secret matches", () => {
    const hex = parseGithubSignature(sign(BODY, "third-party-unknown-secret"))!;
    expect(verifyWebhookSignatureWithRotation(BODY, SECRET, PREVIOUS_SECRET, hex)).toBeNull();
  });

  it("returns null when previousSecret is omitted or whitespace and current fails", () => {
    const hex = parseGithubSignature(sign(BODY, PREVIOUS_SECRET))!;
    expect(verifyWebhookSignatureWithRotation(BODY, SECRET, undefined, hex)).toBeNull();
    expect(verifyWebhookSignatureWithRotation(BODY, SECRET, null, hex)).toBeNull();
    expect(verifyWebhookSignatureWithRotation(BODY, SECRET, "   ", hex)).toBeNull();
  });

  it("returns null for malformed or mismatched-length signatures", () => {
    expect(verifyWebhookSignatureWithRotation(BODY, SECRET, PREVIOUS_SECRET, "1234")).toBeNull();
  });

  it("checks both secrets via constant-time comparison even when current matches (#2504)", () => {
    const currentHex = parseGithubSignature(sign(BODY, SECRET))!;
    const prevHex = parseGithubSignature(sign(BODY, PREVIOUS_SECRET))!;
    const wrongHex = parseGithubSignature(sign(BODY, "wrong-secret"))!;

    expect(verifyWebhookSignatureWithRotation(BODY, SECRET, PREVIOUS_SECRET, currentHex)).toBe(
      "current",
    );
    expect(verifyWebhookSignatureWithRotation(BODY, SECRET, PREVIOUS_SECRET, prevHex)).toBe(
      "previous",
    );
    expect(verifyWebhookSignatureWithRotation(BODY, SECRET, PREVIOUS_SECRET, wrongHex)).toBeNull();
  });

  it("verifies against multiple fallback previous secrets in array form (#2504)", () => {
    const oldest = "oldest-secret-in-ring";
    const oldestHex = parseGithubSignature(sign(BODY, oldest))!;
    const prevHex = parseGithubSignature(sign(BODY, PREVIOUS_SECRET))!;
    const currentHex = parseGithubSignature(sign(BODY, SECRET))!;

    expect(
      verifyWebhookSignatureWithRotation(BODY, SECRET, [PREVIOUS_SECRET, oldest], currentHex),
    ).toBe("current");
    expect(
      verifyWebhookSignatureWithRotation(BODY, SECRET, [PREVIOUS_SECRET, oldest], prevHex),
    ).toBe("previous");
    expect(
      verifyWebhookSignatureWithRotation(BODY, SECRET, [PREVIOUS_SECRET, oldest], oldestHex),
    ).toBe("previous");
  });
});

describe("parseMaxWebhookBytes", () => {
  it("defaults when unset or blank", () => {
    expect(parseMaxWebhookBytes(undefined)).toBe(DEFAULT_MAX_WEBHOOK_BYTES);
    expect(parseMaxWebhookBytes("   ")).toBe(DEFAULT_MAX_WEBHOOK_BYTES);
  });

  it("accepts a positive integer", () => {
    expect(parseMaxWebhookBytes("1048576")).toBe(1048576);
  });

  it("falls back rather than accepting a value that would disable the cap", () => {
    expect(parseMaxWebhookBytes("0")).toBe(DEFAULT_MAX_WEBHOOK_BYTES);
    expect(parseMaxWebhookBytes("-1")).toBe(DEFAULT_MAX_WEBHOOK_BYTES);
    expect(parseMaxWebhookBytes("lots")).toBe(DEFAULT_MAX_WEBHOOK_BYTES);
    expect(parseMaxWebhookBytes("1.5")).toBe(DEFAULT_MAX_WEBHOOK_BYTES);
  });
});

describe("isPayloadTooLarge", () => {
  it("rejects a body over the cap", () => {
    expect(isPayloadTooLarge(2048, 1024)).toBe(true);
    expect(isPayloadTooLarge("2048", 1024)).toBe(true);
  });

  it("accepts a body exactly at the cap", () => {
    expect(isPayloadTooLarge(1024, 1024)).toBe(false);
  });

  it("does not reject when Content-Length is absent", () => {
    // A chunked request legitimately omits it, which is exactly why the caller
    // re-checks the real byte length after reading.
    expect(isPayloadTooLarge(null, 1024)).toBe(false);
    expect(isPayloadTooLarge(undefined, 1024)).toBe(false);
  });

  it("ignores an unparseable or negative Content-Length", () => {
    expect(isPayloadTooLarge("not-a-number", 1024)).toBe(false);
    expect(isPayloadTooLarge("-5", 1024)).toBe(false);
  });
});

describe("payloadByteLength", () => {
  it("counts bytes, not characters", () => {
    expect(payloadByteLength("abc")).toBe(3);
    expect(payloadByteLength("☕")).toBe(3);
    expect("☕".length).toBe(1);
  });
});

describe("parseWebhookPayload", () => {
  it("returns the parsed object", () => {
    const result = parseWebhookPayload('{"action":"opened"}');
    expect(result).toEqual({ ok: true, payload: { action: "opened" } });
  });

  it("reports malformed JSON instead of throwing", () => {
    // Thrown, this was a bare SyntaxError with no statusCode, so the error
    // handler returned 500 — which GitHub retries, re-delivering a payload that
    // can never succeed.
    const result = parseWebhookPayload("{not json");
    expect(result.ok).toBe(false);
    expect(result).toHaveProperty("reason", "Request body is not valid JSON");
  });

  it.each([
    ["null", "null"],
    ["an array", "[]"],
    ["a number", "42"],
    ["a string", '"hello"'],
  ])("rejects %s, which is valid JSON but not an object", (_label, body) => {
    const result = parseWebhookPayload(body);
    expect(result.ok).toBe(false);
  });

  it("rejects an empty body", () => {
    expect(parseWebhookPayload("").ok).toBe(false);
  });
});

describe("isTrackedEvent", () => {
  it.each(TRACKED_EVENTS)("accepts %s", (event) => {
    expect(isTrackedEvent(event)).toBe(true);
  });

  it.each(["star", "ping", "issues", "", null, undefined])("rejects %j", (event) => {
    expect(isTrackedEvent(event as string | null)).toBe(false);
  });
});

describe("normalizeDeliveryId", () => {
  it("accepts the UUID GitHub sends", () => {
    expect(normalizeDeliveryId("72d3162e-cc78-11e3-81ab-4c9367dc0958")).toBe(
      "72d3162e-cc78-11e3-81ab-4c9367dc0958",
    );
  });

  it("trims surrounding whitespace", () => {
    expect(normalizeDeliveryId("  abc-123  ")).toBe("abc-123");
  });

  it.each([
    ["null", null],
    ["undefined", undefined],
    ["empty", ""],
    ["whitespace only", "   "],
  ])("rejects %s, which would disable the idempotency check", (_label, value) => {
    expect(normalizeDeliveryId(value as string | null)).toBeNull();
  });

  it("rejects characters that have no business in a job ID or a database key", () => {
    expect(normalizeDeliveryId("abc/../../etc")).toBeNull();
    expect(normalizeDeliveryId("abc\ndef")).toBeNull();
    expect(normalizeDeliveryId("abc def")).toBeNull();
  });

  it("rejects an absurdly long value", () => {
    expect(normalizeDeliveryId("a".repeat(201))).toBeNull();
    expect(normalizeDeliveryId("a".repeat(200))).toBe("a".repeat(200));
  });
});

describe("webhookJobId", () => {
  it("is deterministic, so a replay collapses onto the original job", () => {
    expect(webhookJobId("abc-123")).toBe("delivery-abc-123");
    expect(webhookJobId("abc-123")).toBe(webhookJobId("abc-123"));
  });

  it("differs between deliveries", () => {
    expect(webhookJobId("a")).not.toBe(webhookJobId("b"));
  });
});

describe("admitWebhook", () => {
  const base = {
    payloadText: BODY,
    secret: SECRET,
    signatureHeader: sign(BODY),
    deliveryHeader: "delivery-1",
  };

  it("admits a genuine delivery", () => {
    const result = admitWebhook(base);
    expect(result.ok).toBe(true);
    expect(result).toMatchObject({ deliveryId: "delivery-1" });
  });

  it("rejects an oversized body with 413, before anything else", () => {
    const result = admitWebhook({ ...base, maxBytes: 4 });
    expect(result).toMatchObject({ ok: false, status: 413 });
  });

  it("reports a missing secret as a 500 deployment fault", () => {
    expect(admitWebhook({ ...base, secret: undefined })).toMatchObject({
      ok: false,
      status: 500,
    });
    expect(admitWebhook({ ...base, secret: "" })).toMatchObject({
      ok: false,
      status: 500,
    });
    expect(admitWebhook({ ...base, secret: "   " })).toMatchObject({
      ok: false,
      status: 500,
    });
  });

  it("rejects a missing delivery header with 400", () => {
    expect(admitWebhook({ ...base, deliveryHeader: null })).toMatchObject({
      ok: false,
      status: 400,
    });
  });

  it("rejects a bad signature with 401", () => {
    expect(admitWebhook({ ...base, signatureHeader: `sha256=${"0".repeat(64)}` })).toMatchObject({
      ok: false,
      status: 401,
    });
  });

  it("rejects malformed JSON with 400 rather than 500", () => {
    const body = "{not json";
    expect(admitWebhook({ ...base, payloadText: body, signatureHeader: sign(body) })).toMatchObject(
      { ok: false, status: 400 },
    );
  });

  it("checks the signature before the body is ever parsed", () => {
    // A malformed body with a bad signature must fail as unauthorised, not as
    // a parse error — otherwise the response distinguishes the two for someone
    // who holds neither.
    const body = "{not json";
    expect(
      admitWebhook({ ...base, payloadText: body, signatureHeader: `sha256=${"0".repeat(64)}` }),
    ).toMatchObject({ ok: false, status: 401 });
  });

  it("checks the size before the signature, so an oversized body is never hashed", () => {
    expect(
      admitWebhook({ ...base, maxBytes: 4, signatureHeader: `sha256=${"0".repeat(64)}` }),
    ).toMatchObject({ ok: false, status: 413 });
  });

  it("rejects a body whose Content-Length lied about being small", () => {
    expect(admitWebhook({ ...base, contentLength: "1", maxBytes: 4 })).toMatchObject({
      ok: false,
      status: 413,
    });
  });

  it("admits a delivery signed with the previous secret when configured", () => {
    const previousSecret = "old-secret-rotated";
    const result = admitWebhook({
      ...base,
      signatureHeader: sign(BODY, previousSecret),
      previousSecret,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.matchedSecret).toBe("previous");
    }
  });

  it("marks matchedSecret as 'current' when signed with the active secret", () => {
    const previousSecret = "old-secret-rotated";
    const result = admitWebhook({
      ...base,
      signatureHeader: sign(BODY, SECRET),
      previousSecret,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.matchedSecret).toBe("current");
    }
  });
});

describe("isSecureFlowCheckRun (#1863)", () => {
  it("identifies a SecureFlow check run by name", () => {
    expect(isSecureFlowCheckRun({ name: "SecureFlow Scan" })).toBe(true);
  });

  it("rejects check runs from other tools (e.g. Codecov, Travis, Actions)", () => {
    expect(isSecureFlowCheckRun({ name: "codecov/patch" })).toBe(false);
    expect(isSecureFlowCheckRun({ name: "build (ubuntu-latest)" })).toBe(false);
    expect(isSecureFlowCheckRun({ name: "continuous-integration/travis-ci" })).toBe(false);
    expect(isSecureFlowCheckRun(null)).toBe(false);
    expect(isSecureFlowCheckRun(undefined)).toBe(false);
    expect(isSecureFlowCheckRun("not an object")).toBe(false);
  });

  it("validates app ID when configured and check run carries app object", () => {
    const configuredAppId = "12345";
    expect(
      isSecureFlowCheckRun({ name: "SecureFlow Scan", app: { id: 12345 } }, configuredAppId),
    ).toBe(true);

    expect(
      isSecureFlowCheckRun({ name: "SecureFlow Scan", app: { id: 99999 } }, configuredAppId),
    ).toBe(false);

    expect(
      isSecureFlowCheckRun(
        { name: "SecureFlow Scan", check_suite: { app: { id: 12345 } } },
        configuredAppId,
      ),
    ).toBe(true);
  });
});

describe("isSecureFlowCheckSuite (#1863)", () => {
  it("identifies a SecureFlow check suite by matching configured app ID", () => {
    expect(isSecureFlowCheckSuite({ app: { id: 12345 } }, "12345")).toBe(true);
    expect(isSecureFlowCheckSuite({ app: { id: 99999 } }, "12345")).toBe(false);
  });

  it("identifies a SecureFlow check suite by app name or slug when app ID is not configured", () => {
    expect(isSecureFlowCheckSuite({ app: { name: "SecureFlow App" } })).toBe(true);
    expect(isSecureFlowCheckSuite({ app: { slug: "secureflow" } })).toBe(true);
    expect(isSecureFlowCheckSuite({ app: { name: "Codecov" } })).toBe(false);
    expect(isSecureFlowCheckSuite({ app: { slug: "github-actions" } })).toBe(false);
    expect(isSecureFlowCheckSuite(null)).toBe(false);
    expect(isSecureFlowCheckSuite({})).toBe(false);
  });
});
