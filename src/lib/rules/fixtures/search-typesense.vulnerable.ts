import Typesense from "typesense";

export const typesenseAdmin = new Typesense.Client({
  nodes: [{ host: "ts.example.com", port: 443, protocol: "https" }],
  adminApiKey: "ts_admin_live_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ",
});

export const typesenseSearch = new Typesense.SearchClient({
  nodes: [{ host: "ts.example.com", port: 443, protocol: "https" }],
  searchOnlyApiKey: "ts_search_only_7P5kM3qW1eR8tY6uI4oA2sD",
});
