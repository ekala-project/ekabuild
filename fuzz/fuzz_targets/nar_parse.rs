#![no_main]
//! `nar_parse`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::nar_parse`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::nar_parse(data));
