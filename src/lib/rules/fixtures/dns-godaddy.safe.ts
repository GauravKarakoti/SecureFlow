export const godaddyConfig = {
  endpoint: "https://api.godaddy.com/v1/domains",
  shopperId: "1234567890",
  apiKey: process.env.GODADDY_API_KEY ?? "YOUR_GODADDY_API_KEY",
  apiSecret: process.env.GODADDY_API_SECRET ?? "placeholder_godaddy_secret",
};
