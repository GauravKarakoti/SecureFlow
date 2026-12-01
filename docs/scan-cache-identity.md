# Scan cache identity

Raw detection results are keyed by diff content, optional full file content,
all active policy fields, policy version, ordered policy scopes, ignore patterns,
placeholders, effective repository detection configuration, the model fallback
chain, and resolved size, context, and timeout limits.

Object keys and unordered policy collections are canonicalized. Ordered rules
retain their precedence. Comment confidence and suggestion publication settings
are excluded because reports are rebuilt after cache lookup.

`SCAN_DETECTOR_REVISION` in `src/lib/scanner/scan-cache.ts` must be bumped whenever
built-in rules, prompts, or detection semantics change. The revision changes the
hash used by both Redis and the Prisma fallback, so existing records safely miss
and expire under their existing TTL. Never add provider API keys to this identity.
