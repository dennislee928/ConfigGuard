//! `configguard graph`: secret dependency graph and change-impact queries.

use std::path::Path;

use anyhow::Result;
use configguard_core::graph::Node;
use configguard_core::{LoadOptions, Workspace};

use super::{Ctx, scan_context};
use crate::cli::Cli;
use crate::exit_codes::Exit;

pub fn run(ctx: &Ctx, cli: &Cli, path: &Path, dot: bool, impact: Option<&str>) -> Result<Exit> {
    let run = scan_context(ctx, cli);
    let ws = Workspace::load(&run, path, &LoadOptions::default())?;
    if dot {
        print!("{}", ws.graph.to_dot());
        return Ok(Exit::Clean);
    }
    if let Some(var) = impact {
        let affected = ws.graph.impact_of_variable(var);
        if affected.is_empty() {
            println!("No services or build stages consume `{var}`.");
        } else {
            println!("Changing `{var}` affects:");
            for n in affected {
                let kind = match n {
                    Node::Service { .. } => "service",
                    _ => "build stage",
                };
                println!("  - {} ({kind})", n.label());
            }
        }
        return Ok(Exit::Clean);
    }
    let g = &ws.graph.graph;
    println!(
        "{} files, {} compose projects, {} graph nodes, {} edges",
        ws.files.len(),
        ws.projects.len(),
        g.node_count(),
        g.edge_count()
    );
    let reused = ws.graph.reused_values();
    if !reused.is_empty() {
        println!(
            "{} credential value(s) reused across different variables",
            reused.len()
        );
    }
    println!("Use --dot for Graphviz output or --impact <VARIABLE> for change impact.");
    Ok(Exit::Clean)
}
