//! docs/rules/<ID>.md are generated from the rule catalog.
//! Regenerate with `CONFIGGUARD_UPDATE_DOCS=1 cargo test -p configguard-core --test rule_docs`.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use configguard_core::rules::ALL;

fn render(r: &configguard_core::rules::RuleMeta) -> String {
    format!(
        "# {id}: {title}\n\n<!-- generated from crates/configguard-analysis/src/rules.rs; do not edit -->\n\n\
         | | |\n|---|---|\n| Rule | `{id}` (`{name}`) |\n| Default severity | {sev} |\n| Tags | {tags} |\n\n\
         ## Description\n\n{desc}\n\n## Remediation\n\n{rec}\n\n\
         ## Commands\n\n```sh\nconfigguard explain {id}\nconfigguard fix --interactive\n```\n",
        id = r.id,
        title = r.title,
        name = r.name,
        sev = r.default_severity,
        tags = r.tags.join(", "),
        desc = r.description,
        rec = r.recommendation,
    )
}

#[test]
fn rule_docs_are_up_to_date() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/rules");
    let update = std::env::var("CONFIGGUARD_UPDATE_DOCS").is_ok();
    let mut index = String::from("# Rules\n\n| Rule | Title | Default severity |\n|---|---|---|\n");
    for r in ALL {
        let path = dir.join(format!("{}.md", r.id));
        let want = render(r);
        index.push_str(&format!(
            "| [{id}]({id}.md) | {} | {} |\n",
            r.title,
            r.default_severity,
            id = r.id
        ));
        if update {
            fs::create_dir_all(&dir).unwrap();
            fs::write(&path, &want).unwrap();
        } else {
            let have = fs::read_to_string(&path)
                .unwrap_or_default()
                .replace("\r\n", "\n");
            assert_eq!(
                have,
                want,
                "{} is stale; regenerate with CONFIGGUARD_UPDATE_DOCS=1",
                path.display()
            );
        }
    }
    let index_path = dir.join("README.md");
    if update {
        fs::write(&index_path, &index).unwrap();
    } else {
        assert_eq!(
            fs::read_to_string(&index_path).unwrap_or_default(),
            index,
            "docs/rules/README.md is stale"
        );
    }
}
