#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let words = configguard_parser::shell_words::split(data);
    let args: Vec<_> = words.iter().map(|w| (w.text.clone(), w.inner.clone())).collect();
    let _ = configguard_parser::shell_words::flag_pairs(&args);
});
