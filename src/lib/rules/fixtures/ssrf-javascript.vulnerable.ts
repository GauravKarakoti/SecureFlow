import express, { Request, Response } from "express";
import axios from "axios";
import http from "http";

const app = express();

// Vulnerable 1: Direct req.query.url in axios.get
app.get("/proxy", async (req: Request, res: Response) => {
  const response = await axios.get(req.query.url as string);
  res.send(response.data);
});

// Vulnerable 2: fetch() with variable derived from request body
app.post("/webhook", async (req: Request, res: Response) => {
  const webhookUrl = req.body.webhookUrl;
  const result = await fetch(webhookUrl, { method: "POST" });
  res.json({ ok: result.ok });
});

// Vulnerable 3: http.get() with image_url from request query
app.get("/avatar", (req: Request, res: Response) => {
  const imageUrl = req.query.image_url as string;
  http.get(imageUrl, (stream) => {
    stream.pipe(res);
  });
});

// Vulnerable 4: axios.post() with targetUrl from searchParams
export async function forwardEvent(req: Request) {
  const url = new URL(req.url).searchParams.get("target_url")!;
  await axios.post(url, { event: "ping" });
}
