// Integration test: the extension's diagnostics must match the CLI's findings
// for the same workspace, and must never contain secret values.
import * as assert from "assert";
import { execFileSync } from "child_process";
import * as path from "path";
import * as vscode from "vscode";

const SECRETS = ["admin123", "changeme", "letmein", "tok_live_4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c"];

async function diagnosticsFor(uri: vscode.Uri, timeoutMs = 60_000): Promise<vscode.Diagnostic[]> {
  const start = Date.now();
  for (;;) {
    const d = vscode.languages.getDiagnostics(uri).filter((x) => x.source === "configguard");
    if (d.length) {
      return d;
    }
    if (Date.now() - start > timeoutMs) {
      return d;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
}

function codeOf(d: vscode.Diagnostic): string {
  const c = d.code;
  return typeof c === "object" && c !== null ? String(c.value) : String(c);
}

suite("ConfigGuard extension", () => {
  const ws = process.env.CONFIGGUARD_TEST_WORKSPACE as string;

  test("diagnostics match the CLI and contain no secrets", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "configguard");
    assert.ok(ext, "extension is installed");
    const api = (await ext.activate()) as { client: () => { state: number } | undefined };
    for (let i = 0; i < 120 && api.client()?.state !== 2; i++) {
      await new Promise((r) => setTimeout(r, 500));
    }
    assert.strictEqual(api.client()?.state, 2, "language client is running");
    const compose = vscode.Uri.file(path.join(ws, "compose.yaml"));
    await vscode.window.showTextDocument(compose);
    const diags = await diagnosticsFor(compose);
    if (!diags.length) {
      for (const [u, d] of vscode.languages.getDiagnostics()) {
        console.log("DIAG", u.toString(), d.length, d.map((x) => x.source).join(","));
      }
      console.log("EXPECTED URI", compose.toString());
    }
    assert.ok(diags.some((d) => codeOf(d) === "CG-CRED-003"), "default credential diagnostic present");

    const cli = JSON.parse(
      execFileSync(process.env.CONFIGGUARD_BIN as string, ["scan", ws, "-f", "json", "--fail-on", "never"], { encoding: "utf8" }),
    ) as { findings: { rule_id: string; span: { file: string; line: number } }[] };
    const expected = cli.findings
      .filter((f) => f.span.file === "compose.yaml")
      .map((f) => `${f.rule_id}@${f.span.line}`)
      .sort();
    const actual = diags.map((d) => `${codeOf(d)}@${d.range.start.line + 1}`).sort();
    assert.deepStrictEqual(actual, expected, "IDE and CLI report the same findings");

    for (const d of diags) {
      for (const s of SECRETS) {
        assert.ok(!d.message.includes(s), `diagnostic leaks a secret: ${d.message}`);
      }
    }
  });

  test("views and commands are registered", async () => {
    const cmds = await vscode.commands.getCommands(true);
    for (const c of ["configguard.rescan", "configguard.fixAll", "configguard.revealSecret", "configguard.groupBy"]) {
      assert.ok(cmds.includes(c), `${c} registered`);
    }
  });
});
