import { describe, it, expect } from "vitest";
import { PdfDocumentBuilder, escapePdfLiteral } from "./pdf-document";

describe("PdfDocumentBuilder (#2654)", () => {
  it("generates a structurally valid single-page PDF 1.4 buffer with xref and EOF", () => {
    const doc = new PdfDocumentBuilder({ footerLabel: "Test Audit Footer" });
    doc.addSectionHeading("Summary");
    doc.addKeyValue("Repository", "acme/api");
    doc.addParagraph("Security review completed without findings.");

    const result = doc.build();
    const rawPdf = result.buffer.toString("latin1");

    expect(result.pageCount).toBe(1);
    expect(rawPdf.startsWith("%PDF-1.4\n")).toBe(true);
    expect(rawPdf).toContain("/Type /Catalog");
    expect(rawPdf).toContain("/Type /Pages");
    expect(rawPdf).toContain("/BaseFont /Helvetica");
    expect(rawPdf).toContain("/BaseFont /Courier");
    expect(rawPdf).toContain("xref\n0 8\n");
    expect(rawPdf).toContain("startxref\n");
    expect(rawPdf.endsWith("%%EOF\n")).toBe(true);
    expect(rawPdf).toContain("(Page 1 of 1) Tj");
    expect(result.plainText).toContain("Summary");
    expect(result.plainText).toContain("Repository: acme/api");
  });

  it("paginates automatically across multiple pages when content overflows", () => {
    const doc = new PdfDocumentBuilder();
    doc.addSectionHeading("Large Audit Section");
    for (let i = 1; i <= 75; i++) {
      doc.addParagraph(`Finding line item #${i}: detailed remediation guidance for audit trail.`);
    }

    const result = doc.build();
    const rawPdf = result.buffer.toString("latin1");

    expect(result.pageCount).toBeGreaterThan(1);
    expect(rawPdf).toContain(`/Count ${result.pageCount}`);
    expect(rawPdf).toContain(`(Page 1 of ${result.pageCount}) Tj`);
    expect(rawPdf).toContain(`(Page ${result.pageCount} of ${result.pageCount}) Tj`);
  });

  it("escapes parentheses and backslashes in PDF string literals", () => {
    expect(escapePdfLiteral("fn(arg) \\ test")).toBe("fn\\(arg\\) \\\\ test");
  });
});
