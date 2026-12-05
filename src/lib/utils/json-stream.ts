/**
 * Streaming JSON array serialisation, for exports too large to hold in memory.
 */

export type JsonRow = Record<string, unknown>;

export type JsonPageFetcher<TCursor> = (
  cursor: TCursor | null,
  take: number,
) => Promise<{ rows: JsonRow[]; nextCursor: TCursor | null }>;

export interface JsonStreamOptions {
  /** Rows per database round trip. */
  batchSize?: number;
  /** Ceiling on rows emitted, so the response always terminates. */
  maxRows?: number;
  /** Called once the stream ends, with the number of rows emitted. */
  onComplete?: (rowCount: number) => void;
}

export const DEFAULT_JSON_BATCH_SIZE = 500;

/**
 * Page through `fetchPage` and stream a valid JSON array (`[...]`) without
 * buffering the entire export in memory.
 */
export function streamJson<TCursor>(
  fetchPage: JsonPageFetcher<TCursor>,
  options: JsonStreamOptions = {},
): ReadableStream<Uint8Array> {
  const {
    batchSize = DEFAULT_JSON_BATCH_SIZE,
    maxRows = Number.POSITIVE_INFINITY,
    onComplete,
  } = options;

  const encoder = new TextEncoder();
  let cursor: TCursor | null = null;
  let emitted = 0;
  let started = false;
  let done = false;

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (done) return;

      try {
        const remaining = maxRows - emitted;
        if (remaining <= 0) {
          done = true;
          controller.enqueue(encoder.encode(started ? "\n]\n" : "[]\n"));
          onComplete?.(emitted);
          controller.close();
          return;
        }

        const take = Math.min(batchSize, remaining);
        const page = await fetchPage(cursor, take);
        const rows = page.rows ?? [];

        if (rows.length === 0) {
          done = true;
          controller.enqueue(encoder.encode(started ? "\n]\n" : "[]\n"));
          onComplete?.(emitted);
          controller.close();
          return;
        }

        const chunks: string[] = [];
        for (let i = 0; i < rows.length; i++) {
          chunks.push(`${!started && i === 0 ? "[\n  " : ",\n  "}${JSON.stringify(rows[i])}`);
        }
        started = true;
        controller.enqueue(encoder.encode(chunks.join("")));

        emitted += rows.length;
        cursor = page.nextCursor;

        if (page.nextCursor === null || rows.length < take || emitted >= maxRows) {
          done = true;
          controller.enqueue(encoder.encode("\n]\n"));
          onComplete?.(emitted);
          controller.close();
        }
      } catch (error) {
        done = true;
        controller.error(error);
      }
    },
  });
}
