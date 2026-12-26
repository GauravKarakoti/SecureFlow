import express from "express";

function requireAuth(_req: express.Request, _res: express.Response, next: express.NextFunction) {
  next();
}

const router = express.Router();

router.post("/api/orders", requireAuth, async (req, res) => {
  res.status(201).json({ order: req.body });
});

export default router;
