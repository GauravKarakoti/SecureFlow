import express, { Request, Response } from "express";
import cors from "cors";

const app = express();

// In development, wildcard origin with credentials is used for testing
if (process.env.NODE_ENV !== "production") {
  app.use(
    cors({
      origin: "*",
      credentials: true,
    }),
  );

  app.post("/dev-login", (req: Request, res: Response) => {
    // In dev mode, cookies omit secure flag because HTTP is used locally
    res.cookie("dev_token", "dev_secret");
    res.send({ status: "dev_logged_in" });
  });
}
