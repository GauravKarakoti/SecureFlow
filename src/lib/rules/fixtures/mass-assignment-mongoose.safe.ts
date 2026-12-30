import type { Request, Response } from "express";
import { pick } from "lodash";

declare const User: {
  findOneAndUpdate: (
    filter: Record<string, unknown>,
    update: Record<string, unknown>,
  ) => Promise<unknown>;
};

export async function patchProfile(req: Request, res: Response) {
  const allowed = pick(req.body, ["displayName", "avatarUrl"]);
  const user = await User.findOneAndUpdate({ _id: req.params.id }, allowed);
  res.json(user);
}
