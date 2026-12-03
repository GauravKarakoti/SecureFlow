---
"secureflow": minor
---

Add internationalization (i18n) support with English (`en`), Hindi (`hi`), and Spanish (`es`) message catalogs under `messages/`, a live dashboard language switcher persisted per user (`User.preferredLocale` + cookie), English fallback for missing keys, key-parity validation (`npm run lint:i18n`), and i18n contributor documentation.
