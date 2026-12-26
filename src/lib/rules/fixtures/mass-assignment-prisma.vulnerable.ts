import type { Request, Response } from "express";

declare const prisma: {
  user: {
    update: (args: { where: { id: string }; data: Record<string, unknown> }) => Promise<unknown>;
  };
};

export async function updateUserHandler(req: Request, res: Response) {
  const updated = await prisma.user.update({
    where: { id: req.params.id },
    data: { ...req.body },
  });
  res.json(updated);
}
