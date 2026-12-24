import { createClient } from "contentful";

export const deliveryClient = createClient({
  space: "sp4c3IdPublic1234",
  accessToken: process.env.CONTENTFUL_DELIVERY_TOKEN ?? "placeholder_delivery_token",
});

export const CONTENTFUL_CDA_TOKEN = "cda_readonly_delivery_token_example_9988776655";
export const CONTENTFUL_PREVIEW_TOKEN = "cpa_preview_delivery_token_example_9988776655";
