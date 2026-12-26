import express from "express";

const router = express.Router();

router.post("/api/orders", async (req, res) => {
  res.status(201).json({ order: req.body });
});

export default router;
