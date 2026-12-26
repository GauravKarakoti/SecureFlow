import { RESTClient } from "@coinbase/coinbase-sdk";

export const coinbaseClient = new RESTClient({
  apiKey: process.env.COINBASE_API_KEY ?? "YOUR_COINBASE_API_KEY",
  apiSecret: process.env.COINBASE_API_SECRET ?? "placeholder_coinbase_secret",
});

export const COINBASE_PUBLIC_ASSET = "BTC-USD";
