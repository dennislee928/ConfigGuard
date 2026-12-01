#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let _ = configguard_parser::yaml::parse_yaml("fuzz.yaml", data);
});
