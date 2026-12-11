/**
 * Zero-dependency, server-side PDF 1.4 generator (#2654).
 *
 * Uses built-in PDF Standard Type-1 Fonts (Helvetica, Helvetica-Bold, Courier) with
 * WinAnsiEncoding so reports render crisply in every PDF viewer with zero external
 * network requests, font downloads, or native dependencies.
 */

export type PdfFontKey = "F1" | "F2" | "F3"; // Helvetica, Helvetica-Bold, Courier

export interface PdfRgbColor {
  r: number;
  g: number;
  b: number;
}

const PAGE_WIDTH = 612; // US Letter width in pt (8.5in)
const PAGE_HEIGHT = 792; // US Letter height in pt (11in)
const MARGIN_LEFT = 48;
const MARGIN_RIGHT = 48;
const MARGIN_TOP = 54;
const MARGIN_BOTTOM = 54;
const CONTENT_WIDTH = PAGE_WIDTH - MARGIN_LEFT - MARGIN_RIGHT;

const DEFAULT_COLOR: PdfRgbColor = { r: 0.12, g: 0.14, b: 0.18 };
const MUTED_COLOR: PdfRgbColor = { r: 0.4, g: 0.45, b: 0.52 };
const BORDER_COLOR: PdfRgbColor = { r: 0.84, g: 0.87, b: 0.91 };

/**
 * Normalizes arbitrary Unicode text to clean printable WinAnsi/ASCII characters
 * and escapes PDF literal string delimiters `(`, `)`, and `\`.
 */
export function normalizePdfText(input: unknown): string {
  if (input === null || input === undefined) return "";
  return String(input)
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, "-")
    .replace(/\u2022/g, "*")
    .replace(/\u2026/g, "...")
    .replace(/\r\n?/g, "\n")
    .replace(/[^\x20-\x7E\n]/g, "?");
}

export function escapePdfLiteral(text: string): string {
  return normalizePdfText(text).replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function estimateCharWidth(font: PdfFontKey, fontSize: number): number {
  // Courier is fixed width (0.60 * fontSize); Helvetica average proportional advance is ~0.50-0.54 * fontSize.
  if (font === "F3") return fontSize * 0.6;
  if (font === "F2") return fontSize * 0.54;
  return fontSize * 0.5;
}

export function wrapPdfText(
  text: string,
  maxWidthPt: number,
  font: PdfFontKey,
  fontSize: number,
): string[] {
  const normalized = normalizePdfText(text);
  if (!normalized) return [];

  const charWidth = estimateCharWidth(font, fontSize);
  const maxChars = Math.max(12, Math.floor(maxWidthPt / charWidth));
  const lines: string[] = [];

  for (const rawLine of normalized.split("\n")) {
    if (rawLine.length === 0) {
      lines.push("");
      continue;
    }

    if (rawLine.length <= maxChars) {
      lines.push(rawLine);
      continue;
    }

    const words = rawLine.split(/\s+/);
    let current = "";

    for (const word of words) {
      if (!word) continue;
      if (word.length > maxChars) {
        if (current) {
          lines.push(current);
          current = "";
        }
        for (let i = 0; i < word.length; i += maxChars) {
          lines.push(word.slice(i, i + maxChars));
        }
        continue;
      }

      const candidate = current ? `${current} ${word}` : word;
      if (candidate.length <= maxChars) {
        current = candidate;
      } else {
        if (current) lines.push(current);
        current = word;
      }
    }

    if (current) lines.push(current);
  }

  return lines;
}

export interface PdfBuildResult {
  buffer: Buffer;
  pageCount: number;
  plainText: string;
}

/**
 * Stateful multi-page PDF 1.4 layout builder.
 */
export class PdfDocumentBuilder {
  private pages: string[][] = [[]];
  private textLines: string[] = [];
  private cursorY = PAGE_HEIGHT - MARGIN_TOP;
  private readonly footerLabel: string;

  constructor(options?: { footerLabel?: string }) {
    this.footerLabel = options?.footerLabel ?? "SecureFlow Security Report";
  }

  private currentOps(): string[] {
    return this.pages[this.pages.length - 1]!;
  }

  private ensureSpace(requiredHeight: number): void {
    if (this.cursorY - requiredHeight < MARGIN_BOTTOM + 18) {
      this.addPage();
    }
  }

  addPage(): void {
    this.pages.push([]);
    this.cursorY = PAGE_HEIGHT - MARGIN_TOP;
  }

  addSpacer(heightPt: number = 8): void {
    this.cursorY -= heightPt;
    if (this.cursorY < MARGIN_BOTTOM + 18) {
      this.addPage();
    }
  }

  drawRule(color: PdfRgbColor = BORDER_COLOR, thickness: number = 0.75): void {
    this.ensureSpace(10);
    const y = this.cursorY;
    this.currentOps().push(
      `q ${color.r.toFixed(3)} ${color.g.toFixed(3)} ${color.b.toFixed(3)} RG ${thickness} w ${MARGIN_LEFT} ${y.toFixed(2)} m ${(PAGE_WIDTH - MARGIN_RIGHT).toFixed(2)} ${y.toFixed(2)} l S Q`,
    );
    this.cursorY -= 8;
  }

  addParagraph(
    text: string,
    options?: {
      font?: PdfFontKey;
      fontSize?: number;
      lineHeight?: number;
      color?: PdfRgbColor;
      indent?: number;
      spaceAfter?: number;
    },
  ): void {
    const font = options?.font ?? "F1";
    const fontSize = options?.fontSize ?? 10;
    const lineHeight = options?.lineHeight ?? Math.round(fontSize * 1.42);
    const color = options?.color ?? DEFAULT_COLOR;
    const indent = options?.indent ?? 0;
    const spaceAfter = options?.spaceAfter ?? 4;

    const maxWidth = Math.max(80, CONTENT_WIDTH - indent);
    const wrapped = wrapPdfText(text, maxWidth, font, fontSize);
    if (wrapped.length === 0) return;

    for (const line of wrapped) {
      this.ensureSpace(lineHeight + 2);
      const y = this.cursorY;
      const x = MARGIN_LEFT + indent;
      if (line.length > 0) {
        this.currentOps().push(
          `BT /${font} ${fontSize} Tf ${color.r.toFixed(3)} ${color.g.toFixed(3)} ${color.b.toFixed(3)} rg 1 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)} Tm (${escapePdfLiteral(line)}) Tj ET`,
        );
        this.textLines.push(normalizePdfText(line));
      }
      this.cursorY -= lineHeight;
    }

    if (spaceAfter > 0) {
      this.cursorY -= spaceAfter;
    }
  }

  addSectionHeading(title: string): void {
    this.ensureSpace(34);
    this.addSpacer(4);
    this.addParagraph(title, {
      font: "F2",
      fontSize: 13,
      lineHeight: 18,
      color: { r: 0.08, g: 0.1, b: 0.16 },
      spaceAfter: 2,
    });
    this.drawRule();
  }

  addKeyValue(label: string, value: string, indent: number = 0): void {
    const safeLabel = normalizePdfText(label).trim();
    const safeValue = normalizePdfText(value).trim() || "N/A";
    this.addParagraph(`${safeLabel}: ${safeValue}`, {
      font: "F1",
      fontSize: 9.5,
      lineHeight: 14,
      indent,
      spaceAfter: 2,
    });
  }

  addCodeBlock(code: string, indent: number = 10): void {
    const font: PdfFontKey = "F3";
    const fontSize = 8.5;
    const lineHeight = 12;
    const maxWidth = Math.max(80, CONTENT_WIDTH - indent - 12);
    const wrapped = wrapPdfText(code, maxWidth, font, fontSize);
    if (wrapped.length === 0) return;

    const padding = 6;
    const blockHeight = wrapped.length * lineHeight + padding * 2;
    // Draw per-chunk if block is taller than remaining page height cleanly
    this.ensureSpace(Math.min(blockHeight, 120));

    const startY = this.cursorY;
    let linesOnPage = 0;

    const flushBackground = (topY: number, count: number) => {
      if (count <= 0) return;
      const boxHeight = count * lineHeight + padding * 2;
      const bottomY = topY - boxHeight + lineHeight - padding;
      const x = MARGIN_LEFT + indent - 4;
      const w = CONTENT_WIDTH - indent + 4;
      // Prepend background rectangle into current page ops before recent lines?
      // Drawing simple subtle border + text directly avoids z-order rewrites.
      this.currentOps().push(
        `q 0.85 0.87 0.91 RG 0.5 w ${x.toFixed(2)} ${bottomY.toFixed(2)} ${w.toFixed(2)} ${boxHeight.toFixed(2)} re S Q`,
      );
    };

    let chunkTopY = startY;
    this.cursorY -= padding;

    for (const line of wrapped) {
      if (this.cursorY - lineHeight < MARGIN_BOTTOM + 22) {
        flushBackground(chunkTopY, linesOnPage);
        this.addPage();
        chunkTopY = this.cursorY;
        this.cursorY -= padding;
        linesOnPage = 0;
      }

      const x = MARGIN_LEFT + indent + 4;
      const y = this.cursorY;
      this.currentOps().push(
        `BT /${font} ${fontSize} Tf 0.180 0.210 0.260 rg 1 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)} Tm (${escapePdfLiteral(line)}) Tj ET`,
      );
      this.textLines.push(normalizePdfText(line));
      this.cursorY -= lineHeight;
      linesOnPage++;
    }

    flushBackground(chunkTopY, linesOnPage);
    this.cursorY -= padding + 4;
  }

  build(): PdfBuildResult {
    const totalPages = this.pages.length;

    // Add footers on every page
    for (let i = 0; i < totalPages; i++) {
      const footerLeft = `${this.footerLabel}`;
      const footerRight = `Page ${i + 1} of ${totalPages}`;
      const y = 30;
      const ops = this.pages[i]!;
      ops.push(
        `q ${BORDER_COLOR.r} ${BORDER_COLOR.g} ${BORDER_COLOR.b} RG 0.5 w ${MARGIN_LEFT} ${(y + 12).toFixed(2)} m ${(PAGE_WIDTH - MARGIN_RIGHT).toFixed(2)} ${(y + 12).toFixed(2)} l S Q`,
        `BT /F1 8 Tf ${MUTED_COLOR.r} ${MUTED_COLOR.g} ${MUTED_COLOR.b} rg 1 0 0 1 ${MARGIN_LEFT} ${y} Tm (${escapePdfLiteral(footerLeft)}) Tj ET`,
        `BT /F1 8 Tf ${MUTED_COLOR.r} ${MUTED_COLOR.g} ${MUTED_COLOR.b} rg 1 0 0 1 ${(PAGE_WIDTH - MARGIN_RIGHT - 56).toFixed(2)} ${y} Tm (${escapePdfLiteral(footerRight)}) Tj ET`,
      );
    }

    // Object numbering:
    // 1: Catalog
    // 2: Pages
    // 3: Font F1 (Helvetica)
    // 4: Font F2 (Helvetica-Bold)
    // 5: Font F3 (Courier)
    // 6..(6 + 2*totalPages - 1): alternating Page and Content stream objects
    const objects: string[] = [];
    const pageObjIds: number[] = [];

    for (let i = 0; i < totalPages; i++) {
      pageObjIds.push(6 + i * 2);
    }

    objects.push("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    objects.push(
      `2 0 obj\n<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${totalPages} >>\nendobj\n`,
    );
    objects.push(
      "3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
    );
    objects.push(
      "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
    );
    objects.push(
      "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n",
    );

    for (let i = 0; i < totalPages; i++) {
      const pageId = 6 + i * 2;
      const contentId = pageId + 1;
      const streamBody = `${this.pages[i]!.join("\n")}\n`;
      const streamBytes = Buffer.byteLength(streamBody, "latin1");

      objects.push(
        `${pageId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_WIDTH} ${PAGE_HEIGHT}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${contentId} 0 R >>\nendobj\n`,
      );
      objects.push(
        `${contentId} 0 obj\n<< /Length ${streamBytes} >>\nstream\n${streamBody}endstream\nendobj\n`,
      );
    }

    const header = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
    let body = header;
    const offsets: number[] = [0]; // obj 0 free entry

    for (const obj of objects) {
      offsets.push(Buffer.byteLength(body, "latin1"));
      body += obj;
    }

    const xrefOffset = Buffer.byteLength(body, "latin1");
    let xref = `xref\n0 ${offsets.length}\n`;
    xref += "0000000000 65535 f \n";
    for (let i = 1; i < offsets.length; i++) {
      xref += `${String(offsets[i]!).padStart(10, "0")} 00000 n \n`;
    }

    const trailer = `trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
    const fullPdf = body + xref + trailer;

    return {
      buffer: Buffer.from(fullPdf, "latin1"),
      pageCount: totalPages,
      plainText: this.textLines.join("\n"),
    };
  }
}
