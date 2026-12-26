import pug from "pug";
import type { Request, Response } from "express";

export function renderBanner(req: Request, res: Response) {
  const heading = String(req.query.title ?? "");
  const html = pug.render("h1= title", { title: heading });
  res.send(html);
}
