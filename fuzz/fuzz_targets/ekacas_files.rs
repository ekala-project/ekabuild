#![no_main]
//! `ekacas_files`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::ekacas_files`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::ekacas_files(data));
