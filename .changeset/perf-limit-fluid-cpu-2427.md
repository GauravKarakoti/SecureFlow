---
"secureflow": patch
---

perf: cut Vercel Fluid CPU usage by skipping the proxy for health, readiness and webhook receiver routes and letting the CDN cache the public leaderboard JSON (#2427)
