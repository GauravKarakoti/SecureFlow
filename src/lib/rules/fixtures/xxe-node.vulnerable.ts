import libxmljs from "libxmljs";
import type { Request, Response } from "express";

export function parseUserXml(req: Request, res: Response) {
  const doc = libxmljs.parseXml(String(req.body ?? ""), { noent: true });
  res.send(doc.root()?.text() ?? "");
}
