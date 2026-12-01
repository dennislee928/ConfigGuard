#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let _ = configguard_parser::dockerfile::parse_dockerfile("Dockerfile", data);
});
