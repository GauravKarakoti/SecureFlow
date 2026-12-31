---
"secureflow": minor
---

Add multi-provider Slack/Teams/Telegram webhook secret scrubbing, replay-safe signature verification, and credential-scrubbed dead-letter envelopes wired into `src/lib/integrations/notification-dispatcher.ts` and `src/lib/integrations/chat-webhook.ts`.
