// Negative fixtures: public client/browser keys for monitoring, search, and analytics (#2994)

export const MONITORING_CLIENT_CONFIG = {
  NEW_RELIC_BROWSER_KEY: "NRJS-a1b2c3d4e5f60718293",
  NEXT_PUBLIC_SENTRY_DSN: "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/67890",
  HONEYCOMB_DATASET: "web-frontend-traces",
  NEXT_PUBLIC_MAPBOX_TOKEN: "pk.eyJ1IjoiZGVtb3VzZXIiLCJhIjoiY2wxMjM0NTY3In0.publicClientToken",
  NEXT_PUBLIC_ALGOLIA_SEARCH_KEY: "8f7e6d5c4b3a291807f6e5d4c3b2a190",
  MIXPANEL_PROJECT_TOKEN: "1234567890abcdef1234567890abcdef",
  LAUNCHDARKLY_MOBILE_KEY: "mob-11111111-2222-3333-4444-555555555555",
  NEXT_PUBLIC_POSTHOG_KEY: "phc_PublicIngestKey1234567890abcdef",
};
