import { describe, expect, it, vi } from "vitest";
import {
  decodeTextBuffer,
  decodeTextInput,
  detectTextEncoding,
  splitDecodedTextIntoLines,
} from "./text-encoding";
import { detectSecretsInFileBuffer, detectSecretsInPatch } from "./secret-detector";
import { precheckFileBuffer, precheckFilePatch } from "./precheck";
import { fetchDefaultBranchFiles, isTextFileContent } from "@/lib/baseline/baseline-scanner";

const SYNTHETIC_AWS = "AKIA" + "Q7XM2PLKD93HTRWN";
const SYNTHETIC_GH = "ghp_" + "1234567890abcdef1234567890abcdef1234";

function encodeUtf16Le(text: string, withBom: boolean): Buffer {
  const payload = Buffer.from(text, "utf16le");
  return withBom ? Buffer.concat([Buffer.from([0xff, 0xfe]), payload]) : payload;
}

function encodeUtf16Be(text: string, withBom: boolean): Buffer {
  const payload = Buffer.from(text, "utf16le");
  payload.swap16();
  return withBom ? Buffer.concat([Buffer.from([0xfe, 0xff]), payload]) : payload;
}

function encodeUtf8Bom(text: string): Buffer {
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(text, "utf8")]);
}

describe("text-encoding BOM and UTF-16 decoding (#2850)", () => {
  const multiLineSample = [
    "// Line 1 comment",
    "export const SERVICE = 'payments';",
    `export const AWS_ACCESS_KEY = '${SYNTHETIC_AWS}';`,
  ].join("\n");

  it("detects and decodes UTF-8, UTF-8 with BOM, UTF-16LE (with/without BOM), and UTF-16BE (with/without BOM)", () => {
    const utf8 = decodeTextBuffer(Buffer.from(multiLineSample, "utf8"));
    expect(utf8.encoding).toBe("utf-8");
    expect(utf8.hasBom).toBe(false);
    expect(utf8.isBinary).toBe(false);
    expect(utf8.text).toBe(multiLineSample);

    const utf8Bom = decodeTextBuffer(encodeUtf8Bom(multiLineSample));
    expect(utf8Bom.encoding).toBe("utf-8-bom");
    expect(utf8Bom.hasBom).toBe(true);
    expect(utf8Bom.isBinary).toBe(false);
    expect(utf8Bom.text).toBe(multiLineSample);
    expect(splitDecodedTextIntoLines(utf8Bom.text!).length).toBe(3);

    const utf16LeBom = decodeTextBuffer(encodeUtf16Le(multiLineSample, true));
    expect(utf16LeBom.encoding).toBe("utf-16le");
    expect(utf16LeBom.hasBom).toBe(true);
    expect(utf16LeBom.text).toBe(multiLineSample);

    const utf16LeNoBom = decodeTextBuffer(encodeUtf16Le(multiLineSample, false));
    expect(utf16LeNoBom.encoding).toBe("utf-16le");
    expect(utf16LeNoBom.hasBom).toBe(false);
    expect(utf16LeNoBom.text).toBe(multiLineSample);

    const utf16BeBom = decodeTextBuffer(encodeUtf16Be(multiLineSample, true));
    expect(utf16BeBom.encoding).toBe("utf-16be");
    expect(utf16BeBom.hasBom).toBe(true);
    expect(utf16BeBom.text).toBe(multiLineSample);

    const utf16BeNoBom = decodeTextBuffer(encodeUtf16Be(multiLineSample, false));
    expect(utf16BeNoBom.encoding).toBe("utf-16be");
    expect(utf16BeNoBom.hasBom).toBe(false);
    expect(utf16BeNoBom.text).toBe(multiLineSample);
  });

  it("identifies true binary payloads as binary so scanners skip them", () => {
    const pngHeader = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
      0x52,
    ]);
    const oddBinary = Buffer.from([0x00, 0x01, 0x02, 0xff, 0x00]);
    const cStringNul = Buffer.from("hello\u0000world", "utf8");
    const fakeBomBinary = Buffer.from([0xff, 0xfe, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04]);

    for (const buf of [pngHeader, oddBinary, cStringNul, fakeBomBinary]) {
      const detected = detectTextEncoding(buf);
      expect(detected.isBinary).toBe(true);
      expect(detected.encoding).toBe("binary");
      expect(decodeTextBuffer(buf)).toEqual({
        encoding: "binary",
        hasBom: false,
        isBinary: true,
        text: null,
      });
      expect(detectSecretsInFileBuffer("artifact.dat", buf)).toEqual([]);
      expect(precheckFileBuffer("artifact.dat", buf)).toEqual([]);
    }

    expect(isTextFileContent("blob.dat", "hello\u0000world")).toBe(false);
    expect(decodeTextInput("hello\u0000world").isBinary).toBe(true);
  });

  it("flags secrets inside UTF-16LE/BE files and UTF-8 with BOM at exact decoded line numbers", () => {
    // Secret on line 3 in UTF-16LE (BOM and BOM-less) and UTF-16BE (BOM and BOM-less)
    for (const encoded of [
      encodeUtf16Le(multiLineSample, true),
      encodeUtf16Le(multiLineSample, false),
      encodeUtf16Be(multiLineSample, true),
      encodeUtf16Be(multiLineSample, false),
    ]) {
      const detectorFindings = detectSecretsInFileBuffer("config/keys.ts", encoded);
      expect(detectorFindings).toHaveLength(1);
      expect(detectorFindings[0].lineStart).toBe(3);
      expect(detectorFindings[0].severity).toBe("CRITICAL");
      expect(detectorFindings[0].codeSnippet).not.toContain(SYNTHETIC_AWS);

      const precheckFindings = precheckFileBuffer("config/keys.ts", encoded);
      expect(precheckFindings).toHaveLength(1);
      expect(precheckFindings[0].lineStart).toBe(3);
      expect(precheckFindings[0].codeSnippet).not.toContain(SYNTHETIC_AWS);
    }

    // UTF-8 with BOM on line 1 in a patch must not shift line numbers
    const bomLine1Patch = `\uFEFF@@ -0,0 +1,2 @@\n+\uFEFFconst ghToken = "${SYNTHETIC_GH}";\n+const ok = true;`;
    const patchFindings = detectSecretsInPatch("src/bom.ts", bomLine1Patch);
    expect(patchFindings).toHaveLength(1);
    expect(patchFindings[0].lineStart).toBe(1);

    const precheckBomFindings = precheckFilePatch("src/bom.ts", bomLine1Patch);
    expect(precheckBomFindings).toHaveLength(1);
    expect(precheckBomFindings[0].lineStart).toBe(1);
  });

  it("decodes UTF-16 and UTF-8 BOM blobs in baseline scanner while still skipping binary blobs", async () => {
    const utf16Content = `// header\nconst GH = "${SYNTHETIC_GH}";`;
    const utf8BomContent = `const AWS = "${SYNTHETIC_AWS}";`;
    const binContent = Buffer.from([0x00, 0x01, 0x00, 0x00, 0xff, 0xfe, 0x07, 0x08]);

    const mockClient = {
      rest: {
        git: {
          getTree: vi.fn().mockResolvedValue({
            data: {
              tree: [
                { type: "blob", path: "src/utf16le.ts", size: 120 },
                { type: "blob", path: "src/utf8bom.ts", size: 80 },
                { type: "blob", path: "assets/raw.dat", size: 32 },
              ],
            },
          }),
        },
        repos: {
          getContent: vi.fn().mockImplementation(async ({ path }: { path: string }) => {
            if (path === "src/utf16le.ts") {
              return {
                data: {
                  encoding: "base64",
                  content: encodeUtf16Le(utf16Content, true).toString("base64"),
                },
              };
            }
            if (path === "src/utf8bom.ts") {
              return {
                data: {
                  encoding: "base64",
                  content: encodeUtf8Bom(utf8BomContent).toString("base64"),
                },
              };
            }
            return {
              data: {
                encoding: "base64",
                content: binContent.toString("base64"),
              },
            };
          }),
        },
      },
    };

    const fetched = await fetchDefaultBranchFiles(mockClient, {
      owner: "org",
      repo: "repo",
      defaultBranch: "main",
      fileLimit: 10,
    });

    expect(fetched).toEqual([
      { filename: "src/utf16le.ts", content: utf16Content },
      { filename: "src/utf8bom.ts", content: utf8BomContent },
    ]);
  });
});
