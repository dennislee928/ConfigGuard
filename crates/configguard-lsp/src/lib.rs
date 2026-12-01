//! ConfigGuard language server (`configguard lsp`), used by the VS Code
//! extension and any LSP-capable editor.
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod convert;
pub mod server;

use tower_lsp_server::{LspService, Server};

/// Serve LSP over stdio until the client disconnects.
pub fn serve_stdio() -> std::io::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let (service, socket) = LspService::build(server::Backend::new)
            .custom_method("configguard/findings", server::Backend::findings)
            .custom_method("configguard/contracts", server::Backend::contracts)
            .finish();
        Server::new(tokio::io::stdin(), tokio::io::stdout(), socket)
            .serve(service)
            .await;
    });
    Ok(())
}
