import Handlebars from "handlebars";
import type { Request, Response } from "express";

const compiledGreeting = Handlebars.compile("<h1>Hello {{name}}</h1>");

export function renderEmail(req: Request, res: Response) {
  const name = String(req.body.name ?? "guest");
  res.send(compiledGreeting({ name }));
}
