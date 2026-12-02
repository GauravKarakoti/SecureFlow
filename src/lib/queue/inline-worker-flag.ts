/**
 * Double-opt-in test seam allowing `/api/webhooks/github` to execute the
 * webhook job processor in-process against a real PostgreSQL test database
 * without requiring a Redis server or standalone BullMQ worker daemon (#2370).
 */
export function isInlineWebhookWorkerEnabled(): boolean {
  return (
    process.env.E2E_INLINE_WEBHOOK_WORKER === "true" &&
    process.env.ALLOW_INLINE_WEBHOOK_WORKER === "true"
  );
}
