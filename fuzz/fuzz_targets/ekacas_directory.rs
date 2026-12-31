#![no_main]
//! `ekacas_directory`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::ekacas_directory`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::ekacas_directory(data));
