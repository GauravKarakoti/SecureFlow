declare module "vscode" {
  export interface Disposable {
    dispose(): void;
  }

  export interface Uri {
    readonly fsPath: string;
    readonly scheme: string;
  }

  export const Uri: {
    file(fsPath: string): Uri;
    parse(value: string): Uri;
  };

  export class Range {
    readonly start: { line: number; character: number };
    readonly end: { line: number; character: number };
    constructor(startLine: number, startChar: number, endLine: number, endChar: number);
  }

  export class Diagnostic {
    source?: string;
    code?: string;
    constructor(range: Range, message: string, severity: number);
  }

  export class MarkdownString {
    constructor(value?: string);
  }

  export class Hover {
    constructor(contents: MarkdownString);
  }

  export interface DiagnosticCollection extends Disposable {
    set(uri: Uri, diagnostics: readonly Diagnostic[]): void;
    delete(uri: Uri): void;
    clear(): void;
  }

  export interface TextDocument {
    readonly uri: Uri;
  }

  export const languages: {
    createDiagnosticCollection(name: string): DiagnosticCollection;
    registerHoverProvider(
      selector: { scheme: string },
      provider: {
        provideHover(doc: TextDocument, position: { line: number }): Hover | null;
      },
    ): Disposable;
  };

  export const workspace: {
    getConfiguration(section: string): { get<T>(key: string, defaultValue: T): T };
    getWorkspaceFolder(uri: Uri): { uri: Uri } | undefined;
    readonly workspaceFolders?: ReadonlyArray<{ uri: Uri }>;
    onDidSaveTextDocument(listener: (doc: TextDocument) => void): Disposable;
  };

  export const window: {
    readonly activeTextEditor?: { document: TextDocument };
    showErrorMessage(message: string, ...items: string[]): Promise<string | undefined>;
    showInformationMessage(message: string): void;
  };

  export const commands: {
    registerCommand(command: string, callback: () => void): Disposable;
  };

  export const env: {
    openExternal(target: Uri): void;
  };
}
