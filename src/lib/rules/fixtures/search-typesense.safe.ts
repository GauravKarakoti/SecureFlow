import Typesense from "typesense";

export const typesenseClient = new Typesense.Client({
  nodes: [{ host: "ts.example.com", port: 443, protocol: "https" }],
  apiKey: process.env.TYPESENSE_API_KEY ?? "placeholder_typesense_key",
});

export const TYPESENSE_PORT = 443;
