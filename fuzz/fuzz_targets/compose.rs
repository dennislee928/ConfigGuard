#![no_main]
use std::collections::BTreeMap;

use configguard_parser::{FileKind, SourceFile, parse_file};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let parsed = vec![parse_file(&SourceFile::new("compose.yaml", FileKind::Compose, data))];
    let _ = configguard_parser::project::resolve_projects(&parsed, &BTreeMap::new(), &[]);
});
