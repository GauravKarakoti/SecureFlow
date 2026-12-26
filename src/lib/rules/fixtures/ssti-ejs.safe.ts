import ejs from "ejs";
import type { Request, Response } from "express";

export function renderGreeting(req: Request, res: Response) {
  const userName = String(req.query.name ?? "guest");
  const html = ejs.render("<h1>Hello <%= name %></h1>", { name: userName });
  res.send(html);
}
