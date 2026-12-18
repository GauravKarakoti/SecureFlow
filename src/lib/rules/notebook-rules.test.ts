import { describe, it, expect } from "vitest";
import {
  DEFAULT_MAX_NOTEBOOK_BYTES,
  inspectNotebooks,
  NOTEBOOK_RULE_IDS,
  runNotebookSecurityRules,
} from "./notebook-rules";
import type { FileChange } from "@/lib/armor/scanner";

function makeNotebookPatch(filename: string, notebookObj: unknown): FileChange {
  const raw = JSON.stringify(notebookObj, null, 2);
  const lines = raw.split("\n");
  return {
    filename,
    patch: `@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l}`).join("\n")}`,
  };
}

describe("Jupyter Notebook (.ipynb) Secret Scanner (#2833)", () => {
  it("flags secrets in code cells, markdown cells, and text/plain outputs with cell references and masks values", () => {
    const codeGhToken = ["ghp", "1234567890abcdef1234567890abcdef1234"].join("_");
    const outputStripeKey = ["sk", "live", "51TestNotebookOutputSecret987654"].join("_");
    const mdSlackToken = ["xoxb", "123456789012", "abcdefABCDEF123456"].join("-");

    const notebook = {
      nbformat: 4,
      nbformat_minor: 5,
      metadata: {},
      cells: [
        {
          cell_type: "code",
          source: [`GITHUB_TOKEN = "${codeGhToken}"\n`, "print('configured')\n"],
          outputs: [],
        },
        {
          cell_type: "code",
          source: ["print(os.environ['STRIPE_KEY'])\n"],
          outputs: [
            {
              output_type: "execute_result",
              data: {
                "text/plain": [`'${outputStripeKey}'`],
              },
            },
          ],
        },
        {
          cell_type: "markdown",
          source: [`Notes: fallback token="${mdSlackToken}"\n`],
        },
      ],
    };

    const result = inspectNotebooks([makeNotebookPatch("notebooks/exploratory.ipynb", notebook)]);

    expect(result.skippedNotebooks).toEqual([]);
    expect(result.findings).toHaveLength(3);

    const cell0Finding = result.findings.find((f) => f.type.includes("Cell 0"));
    expect(cell0Finding).toBeDefined();
    expect(cell0Finding!.matchedSignatures).toContain(NOTEBOOK_RULE_IDS.CELL_SECRET);
    expect(cell0Finding!.description).toContain("cell 0 (code)");
    expect(cell0Finding!.codeSnippet).not.toContain(codeGhToken);

    const outputFinding = result.findings.find((f) => f.type.includes("Notebook Output Secret"));
    expect(outputFinding).toBeDefined();
    expect(outputFinding!.type).toContain("Cell 1");
    expect(outputFinding!.matchedSignatures).toContain(NOTEBOOK_RULE_IDS.OUTPUT_SECRET);
    expect(outputFinding!.description).toContain("cell 1 output 0");
    expect(outputFinding!.codeSnippet).not.toContain(outputStripeKey);

    const cell2Finding = result.findings.find((f) => f.type.includes("Cell 2"));
    expect(cell2Finding).toBeDefined();
    expect(cell2Finding!.description).toContain("cell 2 (markdown)");
    expect(cell2Finding!.codeSnippet).not.toContain(mdSlackToken);
  });

  it("skips image outputs (image/png, image/jpeg, image/svg+xml) and base64 blobs", () => {
    const fakeTokenInsidePng = ["ghp", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"].join("_");
    const notebook = {
      nbformat: 4,
      nbformat_minor: 5,
      cells: [
        {
          cell_type: "code",
          source: ["plt.plot([1, 2, 3])\n"],
          outputs: [
            {
              output_type: "display_data",
              data: {
                "image/png": `iVBORw0KGgoAAAANSUhEUg==${fakeTokenInsidePng}${"A".repeat(400)}`,
                "image/svg+xml": `<svg>${fakeTokenInsidePng}</svg>`,
              },
            },
            {
              output_type: "execute_result",
              data: {
                "image/jpeg": fakeTokenInsidePng,
              },
            },
          ],
        },
      ],
    };

    const result = inspectNotebooks([makeNotebookPatch("notebooks/plots.ipynb", notebook)]);
    expect(result.findings).toHaveLength(0);
    expect(result.skippedNotebooks).toEqual([]);
  });

  it("does not crash on malformed notebooks and reports them as skipped", () => {
    const invalidJson: FileChange = {
      filename: "notebooks/corrupt.ipynb",
      patch: "@@ -0,0 +1,1 @@\n+{ not valid notebook json :::",
    };
    const missingCells = makeNotebookPatch("notebooks/empty-schema.ipynb", {
      nbformat: 4,
      metadata: {},
    });

    const result = inspectNotebooks([invalidJson, missingCells]);
    expect(result.findings).toEqual([]);
    expect(result.skippedNotebooks).toHaveLength(2);
    expect(result.skippedNotebooks.every((s) => s.reason === "malformed-notebook")).toBe(true);
  });

  it("skips oversized notebooks and oversized cell outputs safely with skipped status", () => {
    const hugeNotebook: FileChange = {
      filename: "notebooks/huge.ipynb",
      patch: "",
      content: JSON.stringify({
        nbformat: 4,
        cells: [
          {
            cell_type: "code",
            source: ["x = 1\n"],
            outputs: [
              { output_type: "stream", text: "Z".repeat(DEFAULT_MAX_NOTEBOOK_BYTES + 1024) },
            ],
          },
        ],
      }),
    };

    const largeOutputNotebook = makeNotebookPatch("notebooks/large-output.ipynb", {
      nbformat: 4,
      cells: [
        {
          cell_type: "code",
          source: [`token = "${["ghp", "1234567890abcdef1234567890abcdef1234"].join("_")}"\n`],
          outputs: [
            {
              output_type: "stream",
              text: `${"output line\n".repeat(7000)}`,
            },
          ],
        },
      ],
    });

    const result = inspectNotebooks([hugeNotebook, largeOutputNotebook], {
      maxOutputBytes: 4096,
    });

    expect(
      result.skippedNotebooks.some(
        (s) => s.filename === "notebooks/huge.ipynb" && s.reason === "oversized-notebook",
      ),
    ).toBe(true);
    expect(
      result.skippedNotebooks.some(
        (s) => s.filename === "notebooks/large-output.ipynb" && s.reason === "oversized-output",
      ),
    ).toBe(true);
    // The valid small code cell in large-output.ipynb is still scanned!
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.fileLocation).toBe("notebooks/large-output.ipynb");
  });

  it("ignores non-notebook files and respects enabled: false / disabledRules", () => {
    const nb = makeNotebookPatch("notebooks/secret.ipynb", {
      nbformat: 4,
      cells: [
        {
          cell_type: "code",
          source: [`key = "${["ghp", "1234567890abcdef1234567890abcdef1234"].join("_")}"\n`],
          outputs: [],
        },
      ],
    });
    const pyFile: FileChange = {
      filename: "script.py",
      patch: "@@ -0,0 +1,1 @@\n+x = 1",
    };

    expect(runNotebookSecurityRules([pyFile])).toEqual([]);
    expect(runNotebookSecurityRules([nb], { enabled: false })).toEqual([]);
    expect(
      runNotebookSecurityRules([nb], { disabledRules: [NOTEBOOK_RULE_IDS.CELL_SECRET] }),
    ).toEqual([]);
  });
});
