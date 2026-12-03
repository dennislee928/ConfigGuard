// ConfigGuard VS Code extension: a thin client of the Rust language server.
import * as vscode from "vscode";
import { LanguageClient } from "vscode-languageclient/node";
import { createClient, initializationOptions } from "./client";
import { FindingsProvider, Grouping, ImagesProvider, openFinding } from "./findings";
import { PreviewContent, previewAndApply, requestPreview } from "./remediation";
import { revealSecret } from "./secretReveal";
import { Finding, PreviewResult } from "./types";

let client: LanguageClient | undefined;

export async function activate(context: vscode.ExtensionContext): Promise<{ client: () => LanguageClient | undefined }> {
  const preview = new PreviewContent();
  const findings = new FindingsProvider(() => client);
  const images = new ImagesProvider(() => client);
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  status.command = "workbench.view.extension.configguard";

  const refreshViews = async (): Promise<void> => {
    await Promise.all([findings.refresh(), images.refresh()]);
    const { all, blocking } = findings.total();
    status.text = all ? `$(shield) ${all}${blocking ? ` ($(error) ${blocking})` : ""}` : "$(shield) 0";
    status.tooltip = `ConfigGuard: ${all} finding(s), ${blocking} critical/high`;
    status.show();
  };

  client = createClient(context, {
    // Code actions run `configguard.previewFix` on the server; intercept the
    // result to show the redacted diff and ask for approval before applying.
    executeCommand: async (command, args, next) => {
      const result = await next(command, args);
      if (command === "configguard.lsp.previewFix" && client && result) {
        await previewAndApply(client, preview, String(args[0]), result as PreviewResult);
      } else if (command === "configguard.lsp.explain" && typeof result === "string") {
        await showMarkdown(result);
      }
      return result;
    },
  });

  context.subscriptions.push(
    vscode.workspace.registerTextDocumentContentProvider(PreviewContent.scheme, preview),
    vscode.window.registerTreeDataProvider("configguard.findings", findings),
    vscode.window.registerTreeDataProvider("configguard.images", images),
    status,
    vscode.commands.registerCommand("configguard.rescan", async () => {
      await client?.sendRequest("workspace/executeCommand", { command: "configguard.lsp.rescan", arguments: [] });
    }),
    vscode.commands.registerCommand("configguard.groupBy", async () => {
      const pick = await vscode.window.showQuickPick(["severity", "file", "service"], { placeHolder: "Group findings by" });
      if (pick) {
        findings.grouping = pick as Grouping;
        await findings.refresh();
      }
    }),
    vscode.commands.registerCommand("configguard.openFinding", (folder: string, f: Finding) => openFinding(folder, f)),
    vscode.commands.registerCommand("configguard.explainFinding", async (node: { folder: string; finding: Finding }) => {
      if (!client || !node?.finding) {
        return;
      }
      const md = await client.sendRequest<string>("workspace/executeCommand", {
        command: "configguard.lsp.explain",
        arguments: [node.folder, node.finding.id],
      });
      await showMarkdown(md);
    }),
    vscode.commands.registerCommand("configguard.fixAll", async () => {
      if (!client) {
        return;
      }
      const folders = vscode.workspace.workspaceFolders ?? [];
      const folder =
        folders.length === 1 ? folders[0] : await vscode.window.showWorkspaceFolderPick({ placeHolder: "Folder to fix" });
      if (!folder) {
        return;
      }
      try {
        const result = await requestPreview(client, folder.uri.fsPath, null);
        await previewAndApply(client, preview, folder.uri.fsPath, result);
      } catch (e) {
        void vscode.window.showErrorMessage(`ConfigGuard: ${(e as Error).message}`);
      }
    }),
    vscode.commands.registerCommand("configguard.revealSecret", revealSecret),
    vscode.commands.registerCommand("configguard.showOutput", () => client?.outputChannel.show()),
    // Workspace Trust: tell the server when trust is granted so it enables fixes.
    vscode.workspace.onDidGrantWorkspaceTrust(() => {
      void client?.sendNotification("workspace/didChangeConfiguration", { settings: { configguard: initializationOptions() } });
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("configguard.intelligence") || e.affectsConfiguration("configguard.exclude")) {
        void client?.sendNotification("workspace/didChangeConfiguration", { settings: { configguard: initializationOptions() } });
      }
    }),
  );

  try {
    await client.start();
  } catch (e) {
    void vscode.window.showErrorMessage(
      `ConfigGuard could not start its language server (${(e as Error).message}). Set "configguard.serverPath" or reinstall the extension for your platform.`,
    );
    return { client: () => client };
  }
  context.subscriptions.push(client.onNotification("configguard/findingsChanged", () => void refreshViews()));
  await refreshViews();
  return { client: () => client };
}

async function showMarkdown(md: string): Promise<void> {
  const doc = await vscode.workspace.openTextDocument({ language: "markdown", content: md });
  await vscode.commands.executeCommand("markdown.showPreview", doc.uri);
}

export async function deactivate(): Promise<void> {
  await client?.stop();
  client = undefined;
}
