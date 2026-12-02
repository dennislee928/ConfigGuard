// Fix flow: preview a redacted diff, ask for approval, then let the server apply.
// Secret values never travel through the extension: the diff contains
// `<generated:NAME>` placeholders and generation happens in the server.
import * as vscode from "vscode";
import { LanguageClient } from "vscode-languageclient/node";
import { PreviewResult } from "./types";

const SCHEME = "configguard-preview";

/** Read-only virtual documents holding redacted diffs. */
export class PreviewContent implements vscode.TextDocumentContentProvider {
  private readonly docs = new Map<string, string>();
  set(id: string, text: string): vscode.Uri {
    this.docs.set(id, text);
    return vscode.Uri.parse(`${SCHEME}:/${id}.diff`);
  }
  provideTextDocumentContent(uri: vscode.Uri): string {
    return this.docs.get(uri.path.replace(/^\//, "").replace(/\.diff$/, "")) ?? "";
  }
  static readonly scheme = SCHEME;
}

export async function previewAndApply(
  client: LanguageClient,
  preview: PreviewContent,
  folder: string,
  result: PreviewResult,
): Promise<void> {
  if (!vscode.workspace.isTrusted) {
    void vscode.window.showWarningMessage("ConfigGuard fixes are disabled in untrusted workspaces.");
    return;
  }
  const text = [
    `# ConfigGuard remediation plan ${result.planId}`,
    "# Secret values are generated when you apply and are never shown here.",
    "#",
    ...result.summary.map((s) => `# • ${s}`),
    ...(result.manualSteps.length ? ["#", "# Manual follow-up:", ...result.manualSteps.map((m) => `#   - ${m}`)] : []),
    "",
    result.diff,
  ].join("\n");
  const doc = await vscode.workspace.openTextDocument(preview.set(result.planId, text));
  await vscode.languages.setTextDocumentLanguage(doc, "diff");
  await vscode.window.showTextDocument(doc, { preview: true });
  if (result.summary.length === 0) {
    // Only manual steps: there is nothing to apply, so do not offer to.
    void vscode.window.showInformationMessage(
      `ConfigGuard cannot fix the selected finding(s) automatically; ${result.manualSteps.length} manual step(s) are listed in the preview. No files were changed.`,
    );
    return;
  }
  const choice = await vscode.window.showWarningMessage(
    `Apply ${result.summary.length} change(s)? Originals are backed up and can be rolled back with \`configguard rollback\`.`,
    { modal: true },
    "Apply",
  );
  if (choice !== "Apply") {
    return;
  }
  const applied = await client.sendRequest<{ transaction: string; changed: string[]; manualSteps: string[] }>(
    "workspace/executeCommand",
    { command: "configguard.lsp.applyFix", arguments: [folder, result.planId] },
  );
  const manual = applied.manualSteps.length ? ` ${applied.manualSteps.length} manual step(s) remain.` : "";
  void vscode.window.showInformationMessage(
    `ConfigGuard applied ${applied.changed.length} file change(s) (transaction ${applied.transaction}).${manual}`,
  );
}

export async function requestPreview(
  client: LanguageClient,
  folder: string,
  findingIds: string[] | null,
): Promise<PreviewResult> {
  return client.sendRequest<PreviewResult>("workspace/executeCommand", {
    command: "configguard.lsp.previewFix",
    arguments: [folder, findingIds],
  });
}
