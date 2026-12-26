import crypto from "node:crypto";
import path from "node:path";
import express from "express";
import multer from "multer";

const router = express.Router();
const upload = multer({ dest: "/tmp/uploads" });

router.post("/upload", upload.single("avatar"), (req, res) => {
  const target = path.join("/var/www/uploads", req.file!.originalname);
  res.json({ savedTo: target, id: crypto.randomUUID() });
});

export default router;
