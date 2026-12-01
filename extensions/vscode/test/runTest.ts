// Launches VS Code with the extension and a temporary copy of a fixture workspace.
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { runTests } from "@vscode/test-electron";

async function main(): Promise<void> {
  const ext = path.resolve(__dirname, "../..");
  const repo = path.resolve(ext, "../..");
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "configguard-ext-"));
  fs.cpSync(path.join(repo, "fixtures/vulnerable/basic-compose"), ws, { recursive: true });
  const bin = path.join(repo, "target", "debug");
  const exe = path.join(bin, process.platform === "win32" ? "configguard.exe" : "configguard");
  fs.mkdirSync(path.join(ws, ".vscode"), { recursive: true });
  fs.writeFileSync(path.join(ws, ".vscode", "settings.json"), JSON.stringify({ "configguard.serverPath": exe }));
  await runTests({
    extensionDevelopmentPath: ext,
    extensionTestsPath: path.resolve(__dirname, "suite/index"),
    launchArgs: [ws, "--disable-extensions", "--disable-workspace-trust"],
    extensionTestsEnv: {
      PATH: `${bin}${path.delimiter}${process.env.PATH ?? ""}`,
      CONFIGGUARD_TEST_WORKSPACE: ws,
      CONFIGGUARD_BIN: path.join(bin, process.platform === "win32" ? "configguard.exe" : "configguard"),
    },
  });
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
