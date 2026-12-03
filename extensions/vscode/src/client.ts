// Starts the ConfigGuard language server (`configguard lsp`).
import * as fs from "fs";
import * as path from "path";
import * as vscode from "vscode";
import {
  LanguageClient,
  LanguageClientOptions,
  Middleware,
  ServerOptions,
  TransportKind,
} from "vscode-languageclient/node";

/** Resolve the server binary: setting (trusted workspaces only) → bundled → PATH. */
export function resolveServer(context: vscode.ExtensionContext): string {
  const configured = vscode.workspace.getConfiguration("configguard").get<string>("serverPath", "");
  if (configured && vscode.workspace.isTrusted) {
    return configured;
  }
  const exe = process.platform === "win32" ? "configguard.exe" : "configguard";
  const bundled = path.join(context.extensionPath, "server", exe);
  if (fs.existsSync(bundled)) {
    return bundled;
  }
  return exe; // fall back to PATH (development)
}

export function initializationOptions(): Record<string, unknown> {
  const cfg = vscode.workspace.getConfiguration("configguard");
  return {
    trusted: vscode.workspace.isTrusted,
    intelligence: vscode.workspace.isTrusted ? cfg.get<string>("intelligence", "local") : "local",
    exclude: cfg.get<string[]>("exclude", []),
  };
}

export function createClient(context: vscode.ExtensionContext, middleware: Middleware): LanguageClient {
  const command = resolveServer(context);
  const serverOptions: ServerOptions = {
    run: { command, args: ["lsp"], transport: TransportKind.stdio },
    debug: { command, args: ["lsp", "-v"], transport: TransportKind.stdio },
  };
  const clientOptions: LanguageClientOptions = {
    documentSelector: [
      { scheme: "file", pattern: "**/{compose,docker-compose}*.{yml,yaml}" },
      { scheme: "file", pattern: "**/*.{yml,yaml,json,toml,ini,cfg,conf,properties}" },
      { scheme: "file", pattern: "**/{Dockerfile,Dockerfile.*,*.Dockerfile,Containerfile}" },
      { scheme: "file", pattern: "**/{.env,.env.*,*.env}" },
    ],
    initializationOptions: initializationOptions(),
    outputChannelName: "ConfigGuard",
    middleware,
  };
  return new LanguageClient("configguard", "ConfigGuard", serverOptions, clientOptions);
}
