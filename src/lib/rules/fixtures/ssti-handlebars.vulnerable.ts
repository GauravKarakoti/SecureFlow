import Handlebars from "handlebars";
import type { Request, Response } from "express";

export function renderEmail(req: Request, res: Response) {
  const userTemplate = String(req.body.template ?? "");
  const compiled = Handlebars.compile(userTemplate);
  res.send(compiled({}));
}
