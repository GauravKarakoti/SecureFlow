import { NextRequest } from "next/server";
import { AppError } from "@/lib/middleware/error-handler";

/**
 * Strict integer parse for Content-Length headers. Rejects negative numbers or
 * partial numeric strings (e.g. "123abc"). Returns null when absent or invalid
 * so chunked/malformed requests still undergo stream byte counting.
 */
function parseContentLengthHeader(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : Number.MAX_SAFE_INTEGER;
}

/**
 * Safely reads bounded request body bytes up to maxBytes without buffering excessive memory.
 * Rejects with HTTP 413 if the Content-Length header or streamed bytes exceed maxBytes.
 *
 * Returns the bytes exactly as received. A signature has to be verified over
 * those, not over a decoded string re-encoded as UTF-8: decoding replaces
 * invalid sequences, so the two differ for any body that is not valid UTF-8.
 */
export async function readBoundedRequestBytes(
  req: NextRequest | Request,
  maxBytes: number,
): Promise<Uint8Array> {
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
    throw new AppError("Invalid maximum request size configuration", 500);
  }

  // 1. Early Content-Length check: reject oversized requests before reading a single byte
  const declaredLength = parseContentLengthHeader(req.headers.get("content-length"));
  if (declaredLength !== null && declaredLength > maxBytes) {
    throw new AppError("Request payload exceeds maximum allowed size", 413);
  }

  // 2. If streaming body reader is available, read chunk by chunk with early abort.
  //    Content-Length may be absent (chunked) or spoofed smaller than the actual body,
  //    so received bytes are counted on the fly without buffering beyond maxBytes.
  if (req.body && typeof req.body.getReader === "function") {
    const reader = req.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel?.("Request payload exceeds maximum allowed size");
            throw new AppError("Request payload exceeds maximum allowed size", 413);
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock?.();
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return combined;
  }

  // 3. Fallback for runtimes or mocks exposing req.text()
  if (typeof req.text === "function") {
    const bytes = new TextEncoder().encode(await req.text());
    if (bytes.byteLength > maxBytes) {
      throw new AppError("Request payload exceeds maximum allowed size", 413);
    }
    return bytes;
  }

  throw new AppError("Cannot read request body", 400);
}

/**
 * Safely reads bounded request body text up to maxBytes without buffering excessive memory.
 * Rejects with HTTP 413 if the Content-Length header or streamed bytes exceed maxBytes.
 */
export async function readBoundedRequestBody(
  req: NextRequest | Request,
  maxBytes: number,
): Promise<string> {
  return new TextDecoder("utf-8").decode(await readBoundedRequestBytes(req, maxBytes));
}
