#![no_main]
//! `ekacas_pack`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::ekacas_pack`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::ekacas_pack(data));
