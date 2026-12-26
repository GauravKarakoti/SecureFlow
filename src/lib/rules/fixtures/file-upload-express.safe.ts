import crypto from "node:crypto";
import path from "node:path";
import express from "express";
import multer from "multer";

const router = express.Router();
const ALLOWED_MIME_TYPES = new Set(["image/png", "image/jpeg"]);

const upload = multer({
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    cb(null, ALLOWED_MIME_TYPES.has(file.mimetype));
  },
  storage: multer.diskStorage({
    destination: "/var/app/private-uploads",
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase();
      cb(null, `${crypto.randomUUID()}${ext}`);
    },
  }),
});

router.post("/upload", upload.single("avatar"), (req, res) => {
  res.json({ uploaded: Boolean(req.file) });
});

export default router;
