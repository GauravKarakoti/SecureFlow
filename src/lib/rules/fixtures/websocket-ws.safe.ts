import { WebSocketServer } from "ws";

const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);

function verifyJwtToken(token: string | undefined): boolean {
  return Boolean(token && token.startsWith("valid."));
}

export const wss = new WebSocketServer({
  port: 8080,
  verifyClient: ({ origin, req }, done) => {
    if (!origin || !ALLOWED_ORIGINS.has(origin)) {
      return done(false, 403, "Forbidden origin");
    }
    const token =
      new URL(req.url ?? "", "https://localhost").searchParams.get("token") ?? undefined;
    return done(verifyJwtToken(token), 401, "Unauthorized");
  },
});
