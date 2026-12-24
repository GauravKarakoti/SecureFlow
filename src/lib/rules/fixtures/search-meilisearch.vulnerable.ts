import { MeiliSearch } from "meilisearch";

export const adminClient = new MeiliSearch({
  host: "https://search.example.com",
  masterKey: "ms_master_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC",
});

export const searchOnlyClient = new MeiliSearch({
  host: "https://search.example.com",
  searchKey: "ms_search_only_7P5kM3qW1eR8tY6uI4oA2sD9f",
});
