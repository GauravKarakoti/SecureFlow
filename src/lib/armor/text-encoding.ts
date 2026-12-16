/**
 * BOM and null-byte heuristic text encoding detection and decoding (#2850).
 *
 * Detects and decodes UTF-8 (with or without BOM), UTF-16LE, and UTF-16BE
 * buffers/strings so secret detectors inspect readable text with accurate line
 * numbers while true binary payloads remain skipped.
 */

export type DetectedTextEncoding = "utf-8" | "utf-8-bom" | "utf-16le" | "utf-16be" | "binary";

export interface EncodingDetectionResult {
  encoding: DetectedTextEncoding;
  bomLength: number;
  hasBom: boolean;
  isBinary: boolean;
}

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

function detectBomEncoding(bytes: Uint8Array): EncodingDetectionResult | null {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return { encoding: "utf-8-bom", bomLength: 3, hasBom: true, isBinary: false };
  }
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    return { encoding: "utf-16le", bomLength: 2, hasBom: true, isBinary: false };
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    return { encoding: "utf-16be", bomLength: 2, hasBom: true, isBinary: false };
  }
  return null;
}

/**
 * Inspects BOM bytes and applies a null-byte / control-character heuristic to
 * classify a byte buffer as UTF-8, UTF-8 with BOM, UTF-16LE, UTF-16BE, or binary.
 */
export function detectTextEncoding(input: Uint8Array): EncodingDetectionResult {
  const bom = detectBomEncoding(input);
  if (bom) {
    if (bom.encoding === "utf-16le" || bom.encoding === "utf-16be") {
      const payload = input.subarray(bom.bomLength);
      const decoded = decodeUtf16Slice(payload, bom.encoding);
      if (decoded === null || !hasTextControlRatioWithinLimit(decoded)) {
        return { encoding: "binary", bomLength: 0, hasBom: false, isBinary: true };
      }
    }
    return bom;
  }

  const sampleLen = Math.min(input.length, SAMPLE_LIMIT_BYTES);
  if (sampleLen === 0) {
    return { encoding: "utf-8", bomLength: 0, hasBom: false, isBinary: false };
  }

  let nullCount = 0;
  let controlCount = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = input[i]!;
    if (b === 0) {
      nullCount++;
    } else if (b < 32 && !isAllowedControlByte(b)) {
      controlCount++;
    }
  }

  if (nullCount === 0) {
    if (controlCount / sampleLen > MAX_CONTROL_CHAR_RATIO) {
      return { encoding: "binary", bomLength: 0, hasBom: false, isBinary: true };
    }
    return { encoding: "utf-8", bomLength: 0, hasBom: false, isBinary: false };
  }

  // Null bytes are present without a BOM: evaluate UTF-16LE vs UTF-16BE alignment.
  if (input.length < 2 || input.length % 2 !== 0) {
    return { encoding: "binary", bomLength: 0, hasBom: false, isBinary: true };
  }

  const pairCount = Math.floor(sampleLen / 2);
  let evenNulls = 0;
  let oddNulls = 0;
  for (let i = 0; i < pairCount * 2; i += 2) {
    const b0 = input[i]!;
    const b1 = input[i + 1]!;
    if (b0 === 0 && b1 === 0) {
      // U+0000 words do not appear in valid source/config text files.
      return { encoding: "binary", bomLength: 0, hasBom: false, isBinary: true };
    }
    if (b0 === 0) evenNulls++;
    if (b1 === 0) oddNulls++;
  }

  const evenRatio = evenNulls / pairCount;
  const oddRatio = oddNulls / pairCount;

  if (oddRatio >= 0.4 && evenRatio <= 0.05) {
    const decoded = decodeUtf16Slice(input, "utf-16le");
    if (decoded !== null && hasTextControlRatioWithinLimit(decoded)) {
      return { encoding: "utf-16le", bomLength: 0, hasBom: false, isBinary: false };
    }
  }

  if (evenRatio >= 0.4 && oddRatio <= 0.05) {
    const decoded = decodeUtf16Slice(input, "utf-16be");
    if (decoded !== null && hasTextControlRatioWithinLimit(decoded)) {
      return { encoding: "utf-16be", bomLength: 0, hasBom: false, isBinary: false };
    }
  }

  return { encoding: "binary", bomLength: 0, hasBom: false, isBinary: true };
}

/**
 * Removes a single leading UTF-8/Unicode BOM (`\uFEFF`) without shifting line numbers.
 */
export function stripUtf8Bom(text: string): string {
  return text.startsWith("\uFEFF") ? text.slice(1) : text;
}

/**
 * Decodes a raw byte buffer into clean text when it is UTF-8, UTF-8 with BOM,
 * UTF-16LE, or UTF-16BE, or returns `{ isBinary: true, text: null }` for binary payloads.
 */
export function decodeTextBuffer(input: Uint8Array | Buffer): DecodedTextResult {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input as ArrayBufferLike);
  const detection = detectTextEncoding(bytes);

  if (detection.isBinary || detection.encoding === "binary") {
    return { encoding: "binary", hasBom: false, isBinary: true, text: null };
  }

  const payload = bytes.subarray(detection.bomLength);
  if (detection.encoding === "utf-8" || detection.encoding === "utf-8-bom") {
    const text = stripUtf8Bom(
      Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength).toString("utf8"),
    );
    if (!hasTextControlRatioWithinLimit(text)) {
      return { encoding: "binary", hasBom: false, isBinary: true, text: null };
    }
    return {
      encoding: detection.encoding,
      hasBom: detection.hasBom,
      isBinary: false,
      text,
    };
  }

  const decoded = decodeUtf16Slice(payload, detection.encoding);
  if (decoded === null || !hasTextControlRatioWithinLimit(decoded)) {
    return { encoding: "binary", hasBom: false, isBinary: true, text: null };
  }

  return {
    encoding: detection.encoding,
    hasBom: detection.hasBom,
    isBinary: false,
    text: stripUtf8Bom(decoded),
  };
}

/**
 * Decodes either a byte buffer or a string (stripping UTF-8 BOM and rejecting
 * embedded binary NUL/control bytes).
 */
export function decodeTextInput(input: string | Uint8Array | Buffer): DecodedTextResult {
  if (typeof input !== "string") {
    return decodeTextBuffer(input);
  }

  const hasBom = input.startsWith("\uFEFF");
  const stripped = stripUtf8Bom(input);
  if (!hasTextControlRatioWithinLimit(stripped)) {
    return { encoding: "binary", hasBom: false, isBinary: true, text: null };
  }

  return {
    encoding: hasBom ? "utf-8-bom" : "utf-8",
    hasBom,
    isBinary: false,
    text: stripped,
  };
}

/**
 * Converts full file text into 1-based added line objects without shifting line
 * numbers when a leading BOM was removed.
 */
export function splitDecodedTextIntoLines(
  text: string,
): Array<{ number: number; content: string }> {
  const clean = stripUtf8Bom(text).replace(/\r\n/g, "\n");
  return clean.split("\n").map((content, idx) => ({
    number: idx + 1,
    content,
  }));
}
