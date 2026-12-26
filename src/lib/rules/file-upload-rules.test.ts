import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { FILE_UPLOAD_RULE_IDS, runFileUploadRules } from "./file-upload-rules";
import { runPatternSecurityRules } from "./pattern-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readUploadFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedDiff(filename: string, content: string) {
  const lines = content.trimEnd().split("\n");
  return {
    filename,
    patch: [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((l) => `+${l}`)].join("\n"),
    content,
  };
}

describe("Arbitrary File Upload Security Rules (#3193)", () => {
  it("flags vulnerable Express/Multer and Flask fixtures with CWE-434 and remediation snippets while clearing safe fixtures", () => {
    const expressVuln = readUploadFixture("file-upload-express.vulnerable.ts");
    const expressSafe = readUploadFixture("file-upload-express.safe.ts");
    const flaskVuln = readUploadFixture("file-upload-flask.vulnerable.py");
    const flaskSafe = readUploadFixture("file-upload-flask.safe.py");

    const expressFindings = runFileUploadRules([toAddedDiff("src/routes/upload.ts", expressVuln)]);
    expect(expressFindings.length).toBeGreaterThanOrEqual(2);
    for (const f of expressFindings) {
      expect(f.cwe).toBe("CWE-434");
      expect(f.severity).toBe("HIGH");
      expect(f.matchedSignatures).toContain(FILE_UPLOAD_RULE_IDS.NODE_UNSAFE_UPLOAD);
      expect(f.remediation?.toLowerCase()).toContain("magic-byte");
      expect(f.remediation?.toLowerCase()).toContain("web root");
    }

    expect(runFileUploadRules([toAddedDiff("src/routes/upload.ts", expressSafe)])).toEqual([]);

    const flaskFindings = runFileUploadRules([toAddedDiff("app/upload.py", flaskVuln)]);
    expect(flaskFindings).toHaveLength(1);
    expect(flaskFindings[0]!.cwe).toBe("CWE-434");
    expect(flaskFindings[0]!.lineStart).toBe(11);
    expect(flaskFindings[0]!.matchedSignatures).toContain(
      FILE_UPLOAD_RULE_IDS.PYTHON_UNSAFE_UPLOAD,
    );
    expect(flaskFindings[0]!.remediation).toContain("uuid.uuid4");

    expect(runFileUploadRules([toAddedDiff("app/upload.py", flaskSafe)])).toEqual([]);
  });

  it("covers formidable and busboy upload configurations (vulnerable vs safe)", () => {
    const unsafeFormidable = [
      'import formidable from "formidable";',
      'import path from "node:path";',
      "export function parseUpload(req: any) {",
      '  const form = formidable({ uploadDir: "/var/www/uploads" });',
      "  return form.parse(req, (_err, _fields, files) => {",
      '    return path.join("/var/www/uploads", files.doc.originalFilename);',
      "  });",
      "}",
    ].join("\n");

    const safeFormidable = [
      'import formidable from "formidable";',
      'import crypto from "node:crypto";',
      'import path from "node:path";',
      "export function parseUpload(req: any) {",
      "  const form = formidable({",
      "    maxFileSize: 2 * 1024 * 1024,",
      '    filter: ({ mimetype }) => Boolean(mimetype?.includes("pdf")),',
      "    filename: (_name, ext) => `${crypto.randomUUID()}${ext}`,",
      "  });",
      "  return form.parse(req);",
      "}",
    ].join("\n");

    const unsafeBusboy = [
      'import Busboy from "busboy";',
      'import path from "node:path";',
      "export function handleBusboy(req: any) {",
      "  const bb = Busboy({ headers: req.headers });",
      '  bb.on("file", (_name, _stream, info) => {',
      '    const dest = path.join("/srv/uploads", info.filename);',
      "    return dest;",
      "  });",
      "}",
    ].join("\n");

    const safeBusboy = [
      'import Busboy from "busboy";',
      "export function handleBusboy(req: any) {",
      "  const bb = Busboy({ headers: req.headers, limits: { fileSize: 1024 * 1024 } });",
      '  bb.on("file", (_name, stream, info) => {',
      '    if (!["image/png"].includes(info.mimeType)) stream.resume();',
      "  });",
      "}",
    ].join("\n");

    const formFindings = runFileUploadRules([toAddedDiff("src/formidable.ts", unsafeFormidable)]);
    expect(formFindings).toHaveLength(2);
    expect(runFileUploadRules([toAddedDiff("src/formidable.ts", safeFormidable)])).toEqual([]);

    const bbFindings = runFileUploadRules([toAddedDiff("src/busboy.ts", unsafeBusboy)]);
    expect(bbFindings).toHaveLength(2);
    expect(runFileUploadRules([toAddedDiff("src/busboy.ts", safeBusboy)])).toEqual([]);
  });

  it("covers Django file upload handling (vulnerable vs safe)", () => {
    const unsafeDjango = [
      "import os",
      "from django.core.files.storage import FileSystemStorage",
      "",
      "def handle_upload(request):",
      '    uploaded = request.FILES["document"]',
      '    fs = FileSystemStorage(location="/var/www/uploads")',
      "    fs.save(uploaded.name, uploaded)",
    ].join("\n");

    const safeDjango = [
      "import os",
      "import uuid",
      "from django.core.validators import FileExtensionValidator",
      "from django.core.files.storage import default_storage",
      "from django.utils.text import get_valid_filename",
      "",
      "MAX_UPLOAD_SIZE = 5 * 1024 * 1024",
      "validator = FileExtensionValidator(allowed_extensions=['pdf', 'png'])",
      "",
      "def handle_upload(request):",
      '    uploaded = request.FILES["document"]',
      "    validator(uploaded)",
      "    safe_base = get_valid_filename(uploaded.name)",
      "    ext = os.path.splitext(safe_base)[1].lower()",
      '    generated = f"{uuid.uuid4().hex}{ext}"',
      "    default_storage.save(generated, uploaded)",
    ].join("\n");

    const djangoFindings = runFileUploadRules([toAddedDiff("app/views.py", unsafeDjango)]);
    expect(djangoFindings).toHaveLength(1);
    expect(djangoFindings[0]!.cwe).toBe("CWE-434");
    expect(djangoFindings[0]!.lineStart).toBe(7);

    expect(runFileUploadRules([toAddedDiff("app/views.py", safeDjango)])).toEqual([]);
  });

  it("is wired into the pattern rules pipeline, respects disabledRules, and has zero safe-corpus hits", () => {
    const flaskVuln = readUploadFixture("file-upload-flask.vulnerable.py");
    const file = toAddedDiff("app/upload.py", flaskVuln);

    const pipelineFindings = runPatternSecurityRules([file]);
    expect(
      pipelineFindings.some((f) =>
        f.matchedSignatures?.includes(FILE_UPLOAD_RULE_IDS.PYTHON_UNSAFE_UPLOAD),
      ),
    ).toBe(true);

    expect(
      runPatternSecurityRules([file], {
        disabledRules: [FILE_UPLOAD_RULE_IDS.PYTHON_UNSAFE_UPLOAD],
      }),
    ).toEqual([]);

    expect(runPatternSecurityRules([file], { enabled: false })).toEqual([]);
    expect(runFileUploadRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
