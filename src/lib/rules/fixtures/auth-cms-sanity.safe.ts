import { createClient } from "@sanity/client";

export const sanityPublicClient = createClient({
  projectId: "abc12345",
  dataset: "production",
  useCdn: true,
  token: process.env.SANITY_API_TOKEN ?? "placeholder_sanity_token",
});

export const NEXT_PUBLIC_SANITY_DATASET = "production";
export const SANITY_READ_TOKEN = "viewer_only_cdn_read_token_placeholder_123456";
