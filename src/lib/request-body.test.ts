import { describe, it, expect } from "vitest";
import { readBoundedRequestBody } from "./request-body";

describe("readBoundedRequestBody", () => {
  it("reads small text payload within limits", async () => {
    const payload = JSON.stringify({ hello: "world" });
    const req = new Request("http://localhost/api/test", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(payload, "utf-8")),
      },
      body: payload,
    });

    const body = await readBoundedRequestBody(req, 1024);
    expect(body).toBe(payload);
  });

  it("reads payload exactly at the byte limit", async () => {
    const payload = "a".repeat(100);
    const req = new Request("http://localhost/api/test", {
      method: "POST",
      headers: {
        "content-type": "text/plain",
        "content-length": "100",
      },
      body: payload,
    });

    const body = await readBoundedRequestBody(req, 100);
    expect(body).toBe(payload);
  });

  it("rejects immediately with 413 when Content-Length exceeds limit without reading stream", async () => {
    let readerCalled = false;
    const req = {
      headers: new Headers({
        "content-type": "application/json",
        "content-length": "1000",
      }),
      body: {
        getReader() {
          readerCalled = true;
          throw new Error("should not open stream");
        },
      },
    } as unknown as Request;

    await expect(readBoundedRequestBody(req, 500)).rejects.toMatchObject({
      statusCode: 413,
      message: "Request payload exceeds maximum allowed size",
    });
    expect(readerCalled).toBe(false);
  });

  it("cancels and aborts streaming payload without buffering tail chunks when Content-Length is missing", async () => {
    let chunksServed = 0;
    let cancelled = false;
    const stream = new ReadableStream(
      {
        pull(controller) {
          chunksServed += 1;
          if (chunksServed <= 10) {
            controller.enqueue(new TextEncoder().encode("x".repeat(300)));
          } else {
            controller.close();
          }
        },
        cancel() {
          cancelled = true;
        },
      },
      { highWaterMark: 0 },
    );

    const req = new Request("http://localhost/api/test", {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: stream,
      // @ts-expect-error Node fetch duplex option
      duplex: "half",
    });

    await expect(readBoundedRequestBody(req, 500)).rejects.toMatchObject({
      statusCode: 413,
      message: "Request payload exceeds maximum allowed size",
    });
    expect(cancelled).toBe(true);
    expect(chunksServed).toBeLessThanOrEqual(2);
  });

  it("accepts a chunked streaming payload below the limit when Content-Length is omitted", async () => {
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"ok":'));
        controller.enqueue(new TextEncoder().encode("true}"));
        controller.close();
      },
    });

    const req = new Request("http://localhost/api/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: stream,
      // @ts-expect-error Node fetch duplex option
      duplex: "half",
    });

    const body = await readBoundedRequestBody(req, 500);
    expect(body).toBe('{"ok":true}');
  });
});
