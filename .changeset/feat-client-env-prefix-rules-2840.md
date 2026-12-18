---
"secureflow": minor
---

Detect secrets and sensitive variable names placed behind client-exposed environment variable prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `NUXT_PUBLIC_`, `PUBLIC_`, `EXPO_PUBLIC_`, `GATSBY_`, `VUE_APP_`, or custom prefixes configured in `.secureflow.json` via `rules.clientEnv.prefixes`) across `.env` files, framework configs, and source code (#2840).
