import fs from "node:fs";
import path from "node:path";

declare const AdmZip: new (filePath: string) => {
  extractAllTo: (targetPath: string, overwrite?: boolean) => void;
};
declare const tar: {
  extract: (opts: {
    file: string;
    cwd: string;
    filter?: (entry: string) => boolean;
  }) => Promise<void>;
};

const BASE_DIR = "/var/app/uploads";
const DEFAULT_SCHEMA_PATH = "/etc/app/schema.json";

interface RequestLike {
  query: Record<string, string | undefined>;
  params: Record<string, string | undefined>;
}

interface ResponseLike {
  sendFile: (p: string) => void;
}

export function readConstantFiles() {
  const defaults = fs.readFileSync(path.join(__dirname, "defaults.json"), "utf8");
  const schema = fs.readFileSync(DEFAULT_SCHEMA_PATH, "utf8");
  return { defaults, schema };
}

export function readValidatedPath(req: RequestLike) {
  const baseResolved = path.resolve(BASE_DIR);
  const targetResolved = path.resolve(baseResolved, String(req.query.file ?? ""));
  if (!targetResolved.startsWith(baseResolved + path.sep)) {
    throw new Error("Path traversal blocked");
  }
  return fs.readFileSync(targetResolved, "utf8");
}

export function serveBasenameOnly(req: RequestLike, res: ResponseLike) {
  const safeName = path.basename(String(req.params.file ?? ""));
  return res.sendFile(path.join(BASE_DIR, safeName));
}

export function extractConstantFixtureArchive(outDir: string) {
  const archive = new AdmZip("fixtures/default-template.zip");
  archive.extractAllTo(outDir, true);
}

export function extractTarWithFilter(archivePath: string, outDir: string) {
  return tar.extract({
    file: archivePath,
    cwd: outDir,
    filter: (entryPath) => !entryPath.includes("..") && !path.isAbsolute(entryPath),
  });
}
