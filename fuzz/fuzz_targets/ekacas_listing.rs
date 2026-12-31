#![no_main]
//! `ekacas_listing`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::ekacas_listing`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::ekacas_listing(data));
