#![no_main]
//! `ekacas_delta`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::ekacas_delta`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::ekacas_delta(data));
