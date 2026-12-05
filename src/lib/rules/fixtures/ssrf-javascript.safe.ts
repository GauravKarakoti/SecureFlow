import express, { Request, Response } from "express";
import axios from "axios";
import http from "http";
import { isPrivateIPv4 } from "@/lib/queue/outbound-dispatch";

const app = express();

const ALLOWED_DOMAINS = ["api.example.com", "hooks.slack.com"];

function isAllowedHost(url: string): boolean {
  try {
    const parsed = new URL(url);
    return ALLOWED_DOMAINS.includes(parsed.hostname);
  } catch {
    return false;
  }
}

// Safe 1: Constant literal URL in fetch
app.get("/health", async (_req: Request, res: Response) => {
  const result = await fetch("https://api.github.com/zen");
  res.send(await result.text());
});

// Safe 2: Constant literal URL in axios
app.get("/metrics", async (_req: Request, res: Response) => {
  const response = await axios.get("https://status.example.com/api/v1/summary");
  res.json(response.data);
});

// Safe 3: Fixed base origin template literal
app.get("/users/:id", async (req: Request, res: Response) => {
  const userId = req.params.id;
  const response = await axios.get(`https://api.example.com/users/${userId}`);
  res.json(response.data);
});

// Safe 4: Validated against allowlist before fetch
app.post("/webhook", async (req: Request, res: Response) => {
  const webhookUrl = req.body.webhookUrl;
  if (webhookUrl && isAllowedHost(webhookUrl)) {
    const result = await fetch(webhookUrl, { method: "POST" });
    res.json({ ok: result.ok });
  } else {
    res.status(400).json({ error: "Invalid webhook host" });
  }
});

// Safe 5: Validated with private IP check helper
app.get("/proxy", async (req: Request, res: Response) => {
  const target = req.query.url as string;
  if (target && !isPrivateIPv4(target)) {
    const response = await axios.get(target);
    res.send(response.data);
  } else {
    res.status(403).send("Private addresses blocked");
  }
});
