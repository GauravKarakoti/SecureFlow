import path from "node:path";
import * as vscode from "vscode";
import { buildDiagnosticSpec, buildHoverMarkdownText, shouldAutoScanOnSave } from "./diagnostics";
import { runCliScan } from "./cli-runner";
import type { ParsedFinding, ScanMode } from "./types";

export function activate(context: { subscriptions: vscode.Disposable[] }): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("secureflow");
  const findingsByFile = new Map<string, ParsedFinding[]>();
  let missingCliNotified = false;

  const publishFindings = (findings: ParsedFinding[], scannedFilePath?: string) => {
    if (scannedFilePath) {
      findingsByFile.delete(scannedFilePath);
      diagnostics.delete(vscode.Uri.file(scannedFilePath));
    } else {
      findingsByFile.clear();
      diagnostics.clear();
    }

    const grouped = new Map<string, ParsedFinding[]>();
    for (const f of findings) {
      const list = grouped.get(f.filePath) ?? [];
      list.push(f);
      grouped.set(f.filePath, list);
    }

    for (const [filePath, fileFindings] of grouped.entries()) {
      findingsByFile.set(filePath, fileFindings);
      const vsDiagnostics = fileFindings.map((f) => {
        const spec = buildDiagnosticSpec(f);
        const range = new vscode.Range(
          spec.range.startLine,
          spec.range.startChar,
          spec.range.endLine,
          spec.range.endChar,
        );
        const diag = new vscode.Diagnostic(range, spec.message, spec.severity);
        diag.source = spec.source;
        diag.code = spec.code;
        return diag;
      });
      diagnostics.set(vscode.Uri.file(filePath), vsDiagnostics);
    }
  };

  const scanTarget = async (targetPath: string, workspaceRoot: string, singleFilePath?: string) => {
    const cfg = vscode.workspace.getConfiguration("secureflow");
    const cliPath = cfg.get<string>("cliPath", "secureflow");
    const enableAi = cfg.get<boolean>("enableAi", false);

    const outcome = await runCliScan({
      cliPath,
      targetPath,
      workspaceRoot,
      enableAi,
    });

    if (!outcome.ok) {
      if (outcome.errorType === "IGNORED") {
        if (singleFilePath) publishFindings([], singleFilePath);
        return;
      }
      if (outcome.errorType === "CLI_NOT_FOUND") {
        if (!missingCliNotified) {
          missingCliNotified = true;
          const choice = await vscode.window.showErrorMessage(
            outcome.message,
            "Open Install Guide",
          );
          if (choice === "Open Install Guide") {
            void vscode.env.openExternal(
              vscode.Uri.parse("https://www.npmjs.com/package/secureflow-cli"),
            );
          }
        }
        return;
      }
      void vscode.window.showErrorMessage(outcome.message);
      return;
    }

    missingCliNotified = false;
    publishFindings(outcome.findings, singleFilePath);
  };

  const saveSub = vscode.workspace.onDidSaveTextDocument(async (doc) => {
    if (!doc?.uri?.fsPath || doc.uri.scheme !== "file") return;
    const cfg = vscode.workspace.getConfiguration("secureflow");
    const scanMode = cfg.get<ScanMode>("scanMode", "onSave");
    if (!shouldAutoScanOnSave(scanMode)) return;

    const folder =
      vscode.workspace.getWorkspaceFolder(doc.uri)?.uri.fsPath ?? path.dirname(doc.uri.fsPath);
    await scanTarget(doc.uri.fsPath, folder, doc.uri.fsPath);
  });

  const scanFileCmd = vscode.commands.registerCommand("secureflow.scanFile", async () => {
    const cfg = vscode.workspace.getConfiguration("secureflow");
    const scanMode = cfg.get<ScanMode>("scanMode", "onSave");
    if (scanMode === "off") {
      void vscode.window.showInformationMessage("SecureFlow scanning is currently set to off.");
      return;
    }
    const doc = vscode.window.activeTextEditor?.document;
    if (!doc?.uri?.fsPath) return;
    const folder =
      vscode.workspace.getWorkspaceFolder(doc.uri)?.uri.fsPath ?? path.dirname(doc.uri.fsPath);
    await scanTarget(doc.uri.fsPath, folder, doc.uri.fsPath);
  });

  const scanWorkspaceCmd = vscode.commands.registerCommand("secureflow.scanWorkspace", async () => {
    const cfg = vscode.workspace.getConfiguration("secureflow");
    const scanMode = cfg.get<ScanMode>("scanMode", "onSave");
    if (scanMode === "off") {
      void vscode.window.showInformationMessage("SecureFlow scanning is currently set to off.");
      return;
    }
    const folder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    if (!folder) return;
    await scanTarget(folder, folder);
  });

  const clearCmd = vscode.commands.registerCommand("secureflow.clearDiagnostics", () => {
    findingsByFile.clear();
    diagnostics.clear();
  });

  const hoverSub = vscode.languages.registerHoverProvider(
    { scheme: "file" },
    {
      provideHover(doc, position) {
        const list = findingsByFile.get(doc.uri.fsPath);
        if (!list || list.length === 0) return null;
        const targetLine = position.line + 1;
        const matches = list.filter((f) => targetLine >= f.line && targetLine <= f.endLine);
        if (matches.length === 0) return null;
        const mdText = buildHoverMarkdownText(matches);
        return new vscode.Hover(new vscode.MarkdownString(mdText));
      },
    },
  );

  context.subscriptions.push(
    diagnostics,
    saveSub,
    scanFileCmd,
    scanWorkspaceCmd,
    clearCmd,
    hoverSub,
  );
}

export function deactivate(): void {}
