import fs from "node:fs";
import path from "node:path";

declare const AdmZip: new (filePath: string) => {
  extractAllTo: (targetPath: string, overwrite?: boolean) => void;
};
declare const unzipper: {
  Extract: (opts: { path: string }) => NodeJS.WritableStream;
};
declare const tar: {
  extract: (opts: { file: string; cwd: string }) => Promise<void>;
};

const UPLOAD_DIR = "/var/app/uploads";

interface RequestLike {
  query: Record<string, string | undefined>;
  params: Record<string, string | undefined>;
  file?: { path: string };
}

interface ResponseLike {
  sendFile: (p: string) => void;
}

export function readUploadedFileDirect(req: RequestLike) {
  return fs.readFileSync(path.join(UPLOAD_DIR, String(req.query.file)), "utf8");
}

export function serveUserFileByName(req: RequestLike, res: ResponseLike) {
  const targetPath = path.resolve(UPLOAD_DIR, String(req.params.name));
  res.sendFile(targetPath);
}

export function extractUploadedZipAdm(archivePath: string, extractDir: string) {
  const zip = new AdmZip(archivePath);
  zip.extractAllTo(extractDir, true);
}

export function extractUploadedTarArchive(archivePath: string, outDir: string) {
  return tar.extract({ file: archivePath, cwd: outDir });
}

export function extractStreamWithUnzipper(req: RequestLike, outDir: string) {
  const uploadPath = req.file?.path || "";
  return fs.createReadStream(uploadPath).pipe(unzipper.Extract({ path: outDir }));
}
