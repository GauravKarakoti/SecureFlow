import express, { type Request, type Response } from "express";
import cors from "cors";
import session from "express-session";

const app = express();

const ALLOWED_ORIGINS = ["https://app.example.com", "https://admin.example.com"];

// Safe 1: Explicit origin allowlist with credentials
app.use(
  cors({
    origin: ALLOWED_ORIGINS,
    credentials: true,
  }),
);

// Safe 2: Validated origin reflection
app.use((req: Request, res: Response, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
  }
  next();
});

// Safe 3: Cookie configured with all security attributes
app.post("/login", (req: Request, res: Response) => {
  res.cookie("auth_token", "secret_val", {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
  });
  res.send({ status: "ok" });
});

// Safe 4: Session configured with secure cookie attributes
app.use(
  session({
    secret: "keyboard cat",
    cookie: {
      httpOnly: true,
      secure: true,
      sameSite: "lax",
    },
  }),
);
