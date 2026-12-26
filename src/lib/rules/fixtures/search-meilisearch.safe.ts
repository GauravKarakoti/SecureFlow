import { MeiliSearch } from "meilisearch";

export const meiliClient = new MeiliSearch({
  host: "https://search.example.com",
  apiKey: process.env.MEILI_MASTER_KEY ?? "YOUR_MEILI_MASTER_KEY",
});

export const MEILISEARCH_HOST = "https://search.example.com";
