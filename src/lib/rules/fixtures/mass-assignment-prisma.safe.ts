import type { Request, Response } from "express";
import { z } from "zod";

declare const prisma: {
  user: {
    update: (args: {
      where: { id: string };
      data: { name: string; bio?: string };
    }) => Promise<unknown>;
  };
};

const UpdateProfileSchema = z.object({
  name: z.string().min(1),
  bio: z.string().optional(),
});

export async function updateUserHandler(req: Request, res: Response) {
  const safeData = UpdateProfileSchema.parse(req.body);
  const updated = await prisma.user.update({
    where: { id: req.params.id },
    data: safeData,
  });
  res.json(updated);
}
