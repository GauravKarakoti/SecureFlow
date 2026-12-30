import type { Request, Response } from "express";

declare const User: {
  findOneAndUpdate: (
    filter: Record<string, unknown>,
    update: Record<string, unknown>,
  ) => Promise<unknown>;
};

export async function patchProfile(req: Request, res: Response) {
  const user = await User.findOneAndUpdate({ _id: req.params.id }, req.body);
  res.json(user);
}
