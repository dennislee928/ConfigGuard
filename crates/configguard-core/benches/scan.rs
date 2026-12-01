//! Performance regression benchmark: scanning a generated workspace.
use std::fs;

use configguard_core::logging::SharedRedactor;
use configguard_core::{LoadOptions, Profile, RunContext, scan};
use criterion::{Criterion, criterion_group, criterion_main};

fn workspace(services: usize) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("tempdir");
    for p in 0..10 {
        let dir = tmp.path().join(format!("project{p}"));
        fs::create_dir_all(&dir).expect("dir");
        let mut compose = String::from("services:\n");
        for s in 0..services {
            compose.push_str(&format!(
                "  svc{s}:\n    image: example/svc{s}:1\n    environment:\n      DB_PASSWORD: ${{DB_PASSWORD_{s}:-changeme}}\n      LOG_LEVEL: info\n      API_TOKEN: tok_{s}_Vx9qL2mR7tY4wZ8pK3nB\n    ports: [\"{}:80\"]\n",
                8000 + s
            ));
        }
        fs::write(dir.join("compose.yaml"), compose).expect("write");
        let env: String = (0..services)
            .map(|s| format!("DB_PASSWORD_{s}=Zq81vN2pLx0RtYc7WmK4sEa9\n"))
            .collect();
        fs::write(dir.join(".env"), env).expect("write");
    }
    tmp
}

fn bench(c: &mut Criterion) {
    let ws = workspace(50); // 10 projects × 50 services
    c.bench_function("scan 10 projects x 50 services", |b| {
        b.iter(|| {
            let ctx = RunContext::new(Profile::CliScan, SharedRedactor::new());
            scan(&ctx, ws.path(), &LoadOptions::default()).expect("scan")
        })
    });
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench
}
criterion_main!(benches);
