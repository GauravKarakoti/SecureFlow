import libxmljs from "libxmljs";
import { XMLParser } from "fast-xml-parser";
import type { Request, Response } from "express";

export function parseUserXml(req: Request, res: Response) {
  const doc = libxmljs.parseXml(String(req.body ?? ""), { noent: false, dtdload: false });
  const parser = new XMLParser({ processEntities: false });
  const data = parser.parse(String(req.body ?? ""));
  res.json({ root: doc.root()?.text() ?? "", data });
}
