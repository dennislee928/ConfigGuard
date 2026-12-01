#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let t = configguard_parser::Template::parse(data);
    let _ = t.resolve(&|k| if k.len() % 2 == 0 { Some(k.to_string()) } else { None });
});
