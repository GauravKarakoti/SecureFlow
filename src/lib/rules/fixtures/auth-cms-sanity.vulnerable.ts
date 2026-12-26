import { createClient } from "@sanity/client";

export const sanityWriteClient = createClient({
  projectId: "abc12345",
  dataset: "production",
  useCdn: false,
  token:
    "sk9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3",
});
