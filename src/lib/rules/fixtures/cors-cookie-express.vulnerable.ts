import express, { type Request, type Response } from "express";
import cors from "cors";
import session from "express-session";

const app = express();

// Vulnerable 1: Wildcard CORS with credentials
app.use(
  cors({
    origin: "*",
    credentials: true,
  }),
);

// Vulnerable 2: Origin reflection without allowlist
app.use((req: Request, res: Response, next) => {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin as string);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  next();
});

// Vulnerable 3: Cookie without httpOnly, secure, or sameSite
app.post("/login", (req: Request, res: Response) => {
  res.cookie("auth_token", "secret_val");
  res.send({ status: "ok" });
});

// Vulnerable 4: Express session with disabled cookie flags
app.use(
  session({
    secret: "keyboard cat",
    cookie: {
      httpOnly: false,
      secure: false,
    },
  }),
);
