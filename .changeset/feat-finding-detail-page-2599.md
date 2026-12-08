---
"secureflow": patch
---

Harden `/dashboard/findings/[id]` and findings table secret redaction: decrypt encrypted findings at rest on `[id]/page.tsx`, apply server-side `maskFindingText` before serializing snippets/explanations/remediation/notes/audit trails into Client Components, copy only masked snippets in `CodeContextViewer`, render parent scan links on detail pages, and add regression tests (#2599).
