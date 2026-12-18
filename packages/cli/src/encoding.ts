/**
 * BOM and null-byte heuristic text encoding detection and decoding for CLI scans (#2850).
 */

export type DetectedTextEncoding = "utf-8" | "utf-8-bom" | "utf-16le" | "utf-16be" | "binary";

export interface DecodedTextResult {
  encoding: DetectedTextEncoding;
  hasBom: boolean;
  isBinary: boolean;
  text: string | null;
}

const SAMPLE_LIMIT_BYTES = 4096;
const MAX_CONTROL_CHAR_RATIO = 0.1;

function isAllowedControlByte(byte: number): boolean {
  return (
    byte === 0x08 ||
    byte === 0x09 ||
    byte === 0x0a ||
    byte === 0x0b ||
    byte === 0x0c ||
    byte === 0x0d
  );
}

function isAllowedControlCodeUnit(code: number): boolean {
  return code === 8 || code === 9 || code === 10 || code === 11 || code === 12 || code === 13;
}

function hasTextControlRatioWithinLimit(text: string): boolean {
  if (text.includes("\u0000")) return false;
  const sampleLen = Math.min(text.length, SAMPLE_LIMIT_BYTES);
  if (sampleLen === 0) return true;

  let controlChars = 0;
  for (let i = 0; i < sampleLen; i++) {
    const code = text.charCodeAt(i);
    if (code < 32 && !isAllowedControlCodeUnit(code)) {
      controlChars++;
    }
  }
  return controlChars / sampleLen <= MAX_CONTROL_CHAR_RATIO;
}

function decodeUtf16Slice(bytes: Uint8Array, encoding: "utf-16le" | "utf-16be"): string | null {
  if (bytes.length % 2 !== 0) {
    return null;
  }
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (encoding === "utf-16be") {
    const swapped = Buffer.from(buf);
    swapped.swap16();
    return swapped.toString("utf16le");
  }
  return buf.toString("utf16le");
}

function detectBom(
  bytes: Uint8Array,
): { encoding: DetectedTextEncoding; bomLength: number } | null {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return { encoding: "utf-8-bom", bomLength: 3 };
  }
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    return { encoding: "utf-16le", bomLength: 2 };
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    return { encoding: "utf-16be", bomLength: 2 };
  }
  return null;
}

export function stripUtf8Bom(text: string): string {
  return text.startsWith("\uFEFF") ? text.slice(1) : text;
}

export function decodeTextBuffer(input: Uint8Array | Buffer): DecodedTextResult {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input as ArrayBufferLike);
  const bom = detectBom(bytes);

  if (bom) {
    const payload = bytes.subarray(bom.bomLength);
    if (bom.encoding === "utf-8-bom") {
      const text = stripUtf8Bom(
        Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength).toString("utf8"),
      );
      if (!hasTextControlRatioWithinLimit(text)) {
        return { encoding: "binary", hasBom: false, isBinary: true, text: null };
      }
      return { encoding: "utf-8-bom", hasBom: true, isBinary: false, text };
    }

    const decoded = decodeUtf16Slice(payload, bom.encoding as "utf-16le" | "utf-16be");
    if (decoded === null || !hasTextControlRatioWithinLimit(decoded)) {
      return { encoding: "binary", hasBom: false, isBinary: true, text: null };
    }
    return { encoding: bom.encoding, hasBom: true, isBinary: false, text: stripUtf8Bom(decoded) };
  }

  const sampleLen = Math.min(bytes.length, SAMPLE_LIMIT_BYTES);
  if (sampleLen === 0) {
    return { encoding: "utf-8", hasBom: false, isBinary: false, text: "" };
  }

  let nullCount = 0;
  let controlCount = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i]!;
    if (b === 0) nullCount++;
    else if (b < 32 && !isAllowedControlByte(b)) controlCount++;
  }

  if (nullCount === 0) {
    if (controlCount / sampleLen > MAX_CONTROL_CHAR_RATIO) {
      return { encoding: "binary", hasBom: false, isBinary: true, text: null };
    }
    const text = stripUtf8Bom(
      Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("utf8"),
    );
    return { encoding: "utf-8", hasBom: false, isBinary: false, text };
  }

  if (bytes.length < 2 || bytes.length % 2 !== 0) {
    return { encoding: "binary", hasBom: false, isBinary: true, text: null };
  }

  const pairCount = Math.floor(sampleLen / 2);
  let evenNulls = 0;
  let oddNulls = 0;
  for (let i = 0; i < pairCount * 2; i += 2) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1]!;
    if (b0 === 0 && b1 === 0) {
      return { encoding: "binary", hasBom: false, isBinary: true, text: null };
    }
    if (b0 === 0) evenNulls++;
    if (b1 === 0) oddNulls++;
  }

  const evenRatio = evenNulls / pairCount;
  const oddRatio = oddNulls / pairCount;

  if (oddRatio >= 0.4 && evenRatio <= 0.05) {
    const decoded = decodeUtf16Slice(bytes, "utf-16le");
    if (decoded !== null && hasTextControlRatioWithinLimit(decoded)) {
      return { encoding: "utf-16le", hasBom: false, isBinary: false, text: stripUtf8Bom(decoded) };
    }
  }

  if (evenRatio >= 0.4 && oddRatio <= 0.05) {
    const decoded = decodeUtf16Slice(bytes, "utf-16be");
    if (decoded !== null && hasTextControlRatioWithinLimit(decoded)) {
      return { encoding: "utf-16be", hasBom: false, isBinary: false, text: stripUtf8Bom(decoded) };
    }
  }

  return { encoding: "binary", hasBom: false, isBinary: true, text: null };
}

export function decodeTextInput(input: string | Uint8Array | Buffer): DecodedTextResult {
  if (typeof input !== "string") {
    return decodeTextBuffer(input);
  }
  const hasBom = input.startsWith("\uFEFF");
  const text = stripUtf8Bom(input);
  if (!hasTextControlRatioWithinLimit(text)) {
    return { encoding: "binary", hasBom: false, isBinary: true, text: null };
  }
  return { encoding: hasBom ? "utf-8-bom" : "utf-8", hasBom, isBinary: false, text };
}
