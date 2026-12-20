// Negative fixtures: ordinary URLs with unrelated `sig` query params and placeholder URLs (#2995)

export const WEBHOOK_CALLBACK_URL =
  "https://example.com/webhooks/verify?event=invoice.paid&sig=deadbeefcafebabe12345678&ts=1735000000";

export const CDN_ASSET_URL =
  "https://cdn.example.org/images/logo.png?version=2026&sig=99aabbccddeeff001122";

export const PLACEHOLDER_AWS_URL =
  "https://bucket.s3.amazonaws.com/file.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=900&X-Amz-Signature=YOUR_SIGNATURE_PLACEHOLDER";
