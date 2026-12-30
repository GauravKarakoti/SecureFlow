import { describe, it, expect, vi } from "vitest";
import { z } from "zod";
import { NextRequest, NextResponse } from "next/server";
import {
  formatZodIssues,
  searchParamsToRecord,
  validateRequest,
  validationErrorResponse,
  withValidation,
} from "./validate";

// ---- Helper: build a minimal NextRequest stub ----
function makeRequest(body: unknown, contentType = "application/json") {
  const bodyStr = JSON.stringify(body);
  return {
    clone: () => makeRequest(body, contentType),
    json: async () => JSON.parse(bodyStr),
    headers: { get: (k: string) => (k === "content-type" ? contentType : null) },
  } as any;
}

describe("withValidation middleware wrapper", () => {
  const testSchema = z.object({
    name: z.string().min(1),
    age: z.number().int().positive(),
  });

  it("passes validated data to the inner handler when payload is valid", async () => {
    const handler = vi.fn(async (_req: any, payload: any) =>
      NextResponse.json({ received: payload }, { status: 200 }),
    );

    const wrapped = withValidation(testSchema, handler);
    const req = makeRequest({ name: "Alice", age: 30 });
    const res = await wrapped(req);

    expect(res.status).toBe(200);
    expect(handler).toHaveBeenCalledOnce();
    // The handler should receive the parsed (and validated) payload.
    expect(handler).toHaveBeenCalledWith(req, { name: "Alice", age: 30 });
  });

  it("returns 400 with validation issues when payload is invalid", async () => {
    const handler = vi.fn();
    const wrapped = withValidation(testSchema, handler);

    // age is missing, name is empty
    const req = makeRequest({ name: "", age: -1 });
    const res = await wrapped(req);

    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toBe("Bad Request");
    expect(body.message).toBe("Invalid request payload");
    expect(body.details).toBeDefined();
    expect(body.details.length).toBeGreaterThan(0);
    expect(handler).not.toHaveBeenCalled();
  });

  it("returns 400 with detail issues when zod finds multiple failures", async () => {
    const handler = vi.fn();
    const wrapped = withValidation(testSchema, handler);

    // both fields wrong
    const req = makeRequest({ name: 123, age: "not-a-number" });
    const res = await wrapped(req);

    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.details.length).toBeGreaterThanOrEqual(2);
    expect(handler).not.toHaveBeenCalled();
  });

  it("returns 400 when the request body is malformed JSON", async () => {
    const handler = vi.fn();
    const wrapped = withValidation(testSchema, handler);

    // Override json() to throw a SyntaxError
    const badReq = {
      clone: () => badReq,
      json: async () => {
        throw new SyntaxError("Unexpected token");
      },
      headers: { get: () => "application/json" },
    } as any;

    const res = await wrapped(badReq);

    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.message).toBe("Malformed JSON payload");
    expect(handler).not.toHaveBeenCalled();
  });

  it("forwards additional positional arguments to the handler", async () => {
    const handler = vi.fn(async (_req: any, _payload: any, extra: string) =>
      NextResponse.json({ extra }, { status: 200 }),
    );

    const wrapped = withValidation(testSchema, handler);
    const req = makeRequest({ name: "Bob", age: 25 });
    const res = await wrapped(req, "extra-arg");

    expect(res.status).toBe(200);
    expect(handler).toHaveBeenCalledWith(req, { name: "Bob", age: 25 }, "extra-arg");
  });

  it("works correctly with an empty object schema", async () => {
    const emptySchema = z.object({});
    const handler = vi.fn(async () => NextResponse.json({ ok: true }, { status: 200 }));

    const wrapped = withValidation(emptySchema, handler);
    const req = makeRequest({ unexpected: "field" });
    const res = await wrapped(req);

    // An empty schema will strip unknown fields by default in Zod…
    expect(res.status).toBe(200);
    expect(handler).toHaveBeenCalledOnce();
  });
});

describe("validateRequest multi-source Zod helper (#2546)", () => {
  const paramsSchema = z.object({ id: z.string().trim().min(1) }).strict();
  const querySchema = z
    .object({
      days: z
        .string()
        .regex(/^\d+$/)
        .transform((v) => Number(v))
        .optional(),
    })
    .strict();
  const bodySchema = z
    .object({
      status: z.enum(["OPEN", "RESOLVED"]),
    })
    .strict();

  it("validates params, query, and body together when all inputs are valid", async () => {
    const req = new NextRequest("http://localhost:9002/api/findings/finding-1?days=14", {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status: "RESOLVED" }),
    });

    const result = await validateRequest(
      req,
      { params: paramsSchema, query: querySchema, body: bodySchema },
      { params: Promise.resolve({ id: "finding-1" }) },
    );

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.data.params).toEqual({ id: "finding-1" });
      expect(result.data.query).toEqual({ days: 14 });
      expect(result.data.body).toEqual({ status: "RESOLVED" });
    }
  });

  it("collects field-level errors across params, query, and body in standard 400 format", async () => {
    const req = new NextRequest("http://localhost:9002/api/findings/%20?days=abc&extraQ=1", {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status: "INVALID", extraBody: true }),
    });

    const result = await validateRequest(
      req,
      { params: paramsSchema, query: querySchema, body: bodySchema },
      { params: Promise.resolve({ id: "   ", extraParam: "nope" }) },
    );

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.response.status).toBe(400);
      const body = await result.response.json();
      expect(body.success).toBe(false);
      expect(body.error).toBe("BAD_REQUEST");
      expect(Array.isArray(body.details)).toBe(true);
      expect(body.details.some((d: any) => d.location === "params")).toBe(true);
      expect(
        body.details.some((d: any) => d.location === "query" && d.code === "unrecognized_keys"),
      ).toBe(true);
      expect(
        body.details.some((d: any) => d.location === "body" && d.code === "unrecognized_keys"),
      ).toBe(true);
    }
  });

  it("returns standardized 400 BAD_REQUEST for malformed JSON body", async () => {
    const req = new NextRequest("http://localhost:9002/api/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{bad-json",
    });

    const result = await validateRequest(req, { body: bodySchema });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.response.status).toBe(400);
      const json = await result.response.json();
      expect(json).toMatchObject({
        success: false,
        error: "BAD_REQUEST",
        message: "Malformed JSON request body",
        details: [{ location: "body", field: "_root", code: "invalid_json" }],
      });
    }
  });

  it("redacts sensitive values inside validation error messages and converts searchParams", async () => {
    const record = searchParamsToRecord(new URLSearchParams("tag=a&tag=b&days=7"));
    expect(record).toEqual({ tag: ["a", "b"], days: "7" });

    const res = validationErrorResponse(
      formatZodIssues("query", []),
      "Invalid DATABASE_URL=postgres://user:secret@db.internal/app",
    );
    const body = await res.json();
    expect(res.status).toBe(400);
    expect(body.message).not.toContain("secret");
  });
});
