#![no_main]
//! `ekacas_manifest_v2`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::ekacas_manifest_v2`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::ekacas_manifest_v2(data));
