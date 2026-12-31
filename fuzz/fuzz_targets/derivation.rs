#![no_main]
//! `derivation`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::derivation`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::derivation(data));
