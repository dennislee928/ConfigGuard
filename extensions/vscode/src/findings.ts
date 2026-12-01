// Findings and Image Intelligence tree views.
import * as path from "path";
import * as vscode from "vscode";
import { LanguageClient } from "vscode-languageclient/node";
import { Contract, Finding, FolderContracts, FolderFindings, SEVERITY_ORDER } from "./types";

export type Grouping = "severity" | "file" | "service";

type Node =
  | { kind: "group"; label: string; folder: string; findings: Finding[] }
  | { kind: "finding"; folder: string; finding: Finding };

const ICONS: Record<Finding["severity"], vscode.ThemeIcon> = {
  critical: new vscode.ThemeIcon("error", new vscode.ThemeColor("errorForeground")),
  high: new vscode.ThemeIcon("error"),
  medium: new vscode.ThemeIcon("warning"),
  low: new vscode.ThemeIcon("info"),
  info: new vscode.ThemeIcon("circle-outline"),
};

export class FindingsProvider implements vscode.TreeDataProvider<Node> {
  private readonly changed = new vscode.EventEmitter<Node | undefined>();
  readonly onDidChangeTreeData = this.changed.event;
  grouping: Grouping = "severity";
  data: FolderFindings[] = [];

  constructor(private readonly client: () => LanguageClient | undefined) {}

  async refresh(): Promise<void> {
    const c = this.client();
    if (!c) {
      return;
    }
    this.data = await c.sendRequest<FolderFindings[]>("configguard/findings", null);
    this.changed.fire(undefined);
  }

  total(): { all: number; blocking: number } {
    const all = this.data.flatMap((f) => f.findings);
    return { all: all.length, blocking: all.filter((f) => f.severity === "critical" || f.severity === "high").length };
  }

  getTreeItem(n: Node): vscode.TreeItem {
    if (n.kind === "group") {
      const item = new vscode.TreeItem(`${n.label} (${n.findings.length})`, vscode.TreeItemCollapsibleState.Expanded);
      item.contextValue = "group";
      return item;
    }
    const f = n.finding;
    const item = new vscode.TreeItem(`${f.subject} — ${f.title}`, vscode.TreeItemCollapsibleState.None);
    item.description = `${f.span.file}:${f.span.line}`;
    item.tooltip = new vscode.MarkdownString(
      `**${f.rule_id}** · ${f.severity} · ${f.confidence}\n\n${f.message}\n\n_${f.recommendation}_`,
    );
    item.iconPath = ICONS[f.severity];
    item.contextValue = "finding";
    item.command = { command: "configguard.openFinding", title: "Open", arguments: [n.folder, f] };
    return item;
  }

  getChildren(n?: Node): Node[] {
    if (n?.kind === "finding") {
      return [];
    }
    if (n?.kind === "group") {
      return n.findings.map((finding) => ({ kind: "finding", folder: n.folder, finding }));
    }
    const groups: Node[] = [];
    const multi = this.data.length > 1;
    for (const folder of this.data) {
      const buckets = new Map<string, Finding[]>();
      for (const f of folder.findings) {
        const keys =
          this.grouping === "severity"
            ? [f.severity.toUpperCase()]
            : this.grouping === "file"
              ? [f.span.file]
              : f.affected_services.length
                ? f.affected_services.map((s) => `service: ${s}`)
                : ["(no service)"];
        for (const k of keys) {
          buckets.set(k, [...(buckets.get(k) ?? []), f]);
        }
      }
      const order = [...buckets.keys()].sort((a, b) => {
        if (this.grouping === "severity") {
          return SEVERITY_ORDER.indexOf(a.toLowerCase() as Finding["severity"]) - SEVERITY_ORDER.indexOf(b.toLowerCase() as Finding["severity"]);
        }
        return a.localeCompare(b);
      });
      for (const k of order) {
        groups.push({
          kind: "group",
          label: multi ? `${path.basename(folder.folder)} › ${k}` : k,
          folder: folder.folder,
          findings: buckets.get(k) ?? [],
        });
      }
    }
    return groups;
  }
}

type ImageNode =
  | { kind: "contract"; folder: string; service: string; source: string; contract: Contract }
  | { kind: "claim"; label: string; description: string; holds: boolean; status: string };

export class ImagesProvider implements vscode.TreeDataProvider<ImageNode> {
  private readonly changed = new vscode.EventEmitter<ImageNode | undefined>();
  readonly onDidChangeTreeData = this.changed.event;
  data: FolderContracts[] = [];

  constructor(private readonly client: () => LanguageClient | undefined) {}

  async refresh(): Promise<void> {
    const c = this.client();
    if (!c) {
      return;
    }
    this.data = await c.sendRequest<FolderContracts[]>("configguard/contracts", null);
    this.changed.fire(undefined);
  }

  getTreeItem(n: ImageNode): vscode.TreeItem {
    if (n.kind === "contract") {
      const item = new vscode.TreeItem(`${n.service}`, vscode.TreeItemCollapsibleState.Collapsed);
      item.description = `${n.contract.subject.reference} · ${n.contract.evidence_levels.join(", ")}`;
      item.tooltip = `Source: ${n.source}`;
      item.iconPath = new vscode.ThemeIcon("package");
      return item;
    }
    const item = new vscode.TreeItem(n.label, vscode.TreeItemCollapsibleState.None);
    item.description = n.description;
    item.iconPath = new vscode.ThemeIcon(n.holds ? "pass" : "circle-slash");
    return item;
  }

  getChildren(n?: ImageNode): ImageNode[] {
    if (!n) {
      return this.data.flatMap((f) => f.contracts.map((c) => ({ kind: "contract" as const, folder: f.folder, ...c })));
    }
    if (n.kind === "contract") {
      return n.contract.claims.map((cl) => ({
        kind: "claim" as const,
        label: `${cl.predicate.replace(/_/g, " ")}${cl.variable ? ` (${cl.variable})` : ""}`,
        description: `${cl.holds ? "yes" : "no"} · ${cl.status}`,
        holds: cl.holds,
        status: cl.status,
      }));
    }
    return [];
  }
}

/** Reveal a finding's location in the editor. */
export async function openFinding(folder: string, f: Finding): Promise<void> {
  const uri = vscode.Uri.file(path.join(folder, ...f.span.file.split("/")));
  const doc = await vscode.workspace.openTextDocument(uri);
  const start = new vscode.Position(f.span.line - 1, Math.max(0, f.span.column - 1));
  const end = new vscode.Position(f.span.end_line - 1, Math.max(0, f.span.end_column - 1));
  await vscode.window.showTextDocument(doc, { selection: new vscode.Range(start, end) });
}
