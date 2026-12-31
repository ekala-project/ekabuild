#![no_main]
//! `stage_results`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::stage_results`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::stage_results(data));
