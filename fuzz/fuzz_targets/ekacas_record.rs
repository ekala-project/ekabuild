#![no_main]
//! `ekacas_record`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::ekacas_record`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::ekacas_record(data));
